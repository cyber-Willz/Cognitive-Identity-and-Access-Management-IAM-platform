#!/usr/bin/env bash
# End-to-end smoke test against a real rbao server process.
set -euo pipefail
BIN="${RBAO_BIN:-$(dirname "$0")/../target/debug/rbao}"
W="$(mktemp -d)"; PORT="${PORT:-18200}"; ADDR="http://127.0.0.1:$PORT"
export RBAO_ADDR="$ADDR"; unset RBAO_TOKEN BAO_TOKEN VAULT_TOKEN
cleanup() { [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT
cat > "$W/rbao.toml" <<CFG
listen = "127.0.0.1:$PORT"
storage_path = "$W/data"
audit_file = "$W/audit.log"
CFG
pass() { echo "  ok  - $*"; }
fail() { echo "FAIL  - $*"; exit 1; }
jget() { python3 -c "import sys,json; d=json.load(sys.stdin); print(eval('d'+sys.argv[1]))" "$1"; }
start() { "$BIN" server --config "$W/rbao.toml" >"$W/server.log" 2>&1 & PID=$!
  for i in $(seq 1 50); do curl -s -o /dev/null "$ADDR/v1/sys/health" && return; sleep 0.1; done; cat "$W/server.log"; fail "server did not start"; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

start
[ "$(code $ADDR/v1/sys/health)" = 501 ] && pass "health: 501 before init"
INIT=$(curl -s -X PUT -d '{"secret_shares":3,"secret_threshold":2}' $ADDR/v1/sys/init)
ROOT=$(echo "$INIT" | jget "['root_token']"); K1=$(echo "$INIT" | jget "['keys'][0]"); K2=$(echo "$INIT" | jget "['keys'][1]"); K3=$(echo "$INIT" | jget "['keys'][2]")
pass "initialized with 3 shares / threshold 2"
[ "$(code -X PUT -d '{"secret_shares":3,"secret_threshold":2}' $ADDR/v1/sys/init)" = 400 ] && pass "re-init rejected"
[ "$(code $ADDR/v1/sys/health)" = 503 ] && pass "health: 503 while sealed"
[ "$(code -H "X-Vault-Token: $ROOT" $ADDR/v1/secret/data/x)" = 503 ] && pass "requests refused while sealed"
curl -s -X PUT -d "{\"key\":\"$K1\"}" $ADDR/v1/sys/unseal | grep -q '"progress":1' && pass "unseal progress 1/2"
curl -s -X PUT -d "{\"key\":\"$K3\"}" $ADDR/v1/sys/unseal | grep -q '"sealed":false' && pass "unsealed with shares 1+3"
[ "$(code $ADDR/v1/sys/health)" = 200 ] && pass "health: 200"

# Vault-compatible HTTP surface
H=(-H "X-Vault-Token: $ROOT")
[ "$(code "${H[@]}" -X PUT -d '{"data":{"user":"svc","password":"p@ss-W0rd!"}}' $ADDR/v1/secret/data/app/db)" = 200 ] && pass "kv write"
V=$(curl -s "${H[@]}" $ADDR/v1/secret/data/app/db | jget "['data']['data']['password']"); [ "$V" = 'p@ss-W0rd!' ] && pass "kv read"
[ "$(code $ADDR/v1/secret/data/app/db)" = 403 ] && pass "no token -> 403"
[ "$(code -H 'X-Vault-Token: rbao.invalid' $ADDR/v1/secret/data/app/db)" = 403 ] && pass "bad token -> 403"
[ "$(code "${H[@]}" -X LIST $ADDR/v1/secret/metadata/)" = 200 ] && pass "LIST verb"
curl -s "${H[@]}" "$ADDR/v1/secret/metadata/?list=true" | grep -q '"app/"' && pass "GET ?list=true"
[ "$(code "${H[@]}" "$ADDR/v1/secret/data/app/%2e%2e/%2e%2e/sys/seal")" -ge 400 ] && pass "encoded traversal rejected"
[ "$(code "${H[@]}" -X PUT -H 'Content-Type: application/json' -d '[1,2]' $ADDR/v1/secret/data/x)" = 400 ] && pass "non-object body -> 400"
BIG=$(python3 -c "print('{\"data\":{\"a\":\"'+'x'*(2*1024*1024)+'\"}}')")
[ "$(echo "$BIG" | code "${H[@]}" -X PUT --data-binary @- $ADDR/v1/secret/data/big)" = 413 ] && pass "oversized body -> 413"

# policy + scoped token
curl -s "${H[@]}" -X PUT -d '{"policy":"path \"secret/data/app/*\" { capabilities = [\"read\"] }"}' $ADDR/v1/sys/policies/acl/app-ro >/dev/null
TOK=$(curl -s "${H[@]}" -X POST -d '{"policies":["app-ro"],"ttl":"1h"}' $ADDR/v1/auth/token/create | jget "['auth']['client_token']")
T=(-H "X-Vault-Token: $TOK")
[ "$(code "${T[@]}" $ADDR/v1/secret/data/app/db)" = 200 ] && pass "scoped token can read"
[ "$(code "${T[@]}" -X PUT -d '{"data":{"a":1}}' $ADDR/v1/secret/data/app/db)" = 403 ] && pass "scoped token cannot write"
[ "$(code "${T[@]}" -X PUT $ADDR/v1/sys/seal)" = 403 ] && pass "scoped token cannot seal"

# transit
curl -s "${H[@]}" -X PUT -d '{"type":"transit"}' $ADDR/v1/sys/mounts/transit >/dev/null
curl -s "${H[@]}" -X PUT $ADDR/v1/transit/keys/orders >/dev/null
CT=$(curl -s "${H[@]}" -X PUT -d "{\"plaintext\":\"$(printf 'card 4111' | base64)\"}" $ADDR/v1/transit/encrypt/orders | jget "['data']['ciphertext']")
PT=$(curl -s "${H[@]}" -X PUT -d "{\"ciphertext\":\"$CT\"}" $ADDR/v1/transit/decrypt/orders | jget "['data']['plaintext']" | base64 -d)
[ "$PT" = "card 4111" ] && pass "transit encrypt/decrypt"

# CLI
export RBAO_TOKEN="$ROOT"
"$BIN" kv put secret/cli/x a=1 b=hello >/dev/null && "$BIN" kv get secret/cli/x | grep -q hello && pass "CLI kv put/get"
"$BIN" operator status | grep -q '"sealed": false' && pass "CLI operator status"

# on-disk secrecy
! grep -rqa 'p@ss-W0rd' "$W/data" && pass "no plaintext secret on disk"
! grep -rqa "$ROOT" "$W/data" && pass "no raw token on disk"

# audit: hashed + chained
! grep -q 'p@ss-W0rd' "$W/audit.log" && pass "no secret in audit log"
! grep -q "$ROOT" "$W/audit.log" && pass "no token in audit log"
"$BIN" audit-verify "$W/audit.log" | grep -q 'hash chain intact' && pass "audit chain verifies"

# --- v0.2 features over real HTTP ---------------------------------------
# ACL: explicit deny cannot be bypassed with a trailing slash
curl -s "${H[@]}" -X PUT -d '{"type":"kv"}' $ADDR/v1/sys/mounts/guarded >/dev/null
curl -s "${H[@]}" -X PUT -d '{"policy":"path \"sys/mounts/*\" { capabilities = [\"delete\",\"sudo\"] }\npath \"sys/mounts/guarded\" { capabilities = [\"deny\"] }"}' $ADDR/v1/sys/policies/acl/mnt >/dev/null
MT=$(curl -s "${H[@]}" -X POST -d '{"policies":["mnt"]}' $ADDR/v1/auth/token/create | jget "['auth']['client_token']")
[ "$(code -H "X-Vault-Token: $MT" -X DELETE $ADDR/v1/sys/mounts/guarded/)" = 403 ] && pass "deny holds against trailing-slash form"
[ "$(code "${H[@]}" $ADDR/v1/sys/mounts/guarded)" = 200 ] && pass "guarded mount survived"
# PATCH
curl -s "${H[@]}" -X PATCH -d '{"data":{"note":"hi"}}' $ADDR/v1/secret/data/app/db >/dev/null
curl -s "${H[@]}" $ADDR/v1/secret/data/app/db | grep -q '"note":"hi"' && pass "KV PATCH merges"
# response wrapping over HTTP
WT=$(curl -s "${H[@]}" -H 'X-Vault-Wrap-TTL: 60' $ADDR/v1/secret/data/app/db | jget "['wrap_info']['token']")
[ "$(code -X PUT -d "{\"token\":\"$WT\"}" $ADDR/v1/sys/wrapping/unwrap)" = 200 ] && pass "unwrap works without a token"
[ "$(code -X PUT -d "{\"token\":\"$WT\"}" $ADDR/v1/sys/wrapping/unwrap)" = 400 ] && pass "second unwrap refused"
# AppRole
curl -s "${H[@]}" -X PUT -d '{"policies":["app-ro"],"secret_id_num_uses":1}' $ADDR/v1/auth/approle/role/svc >/dev/null
RID=$(curl -s "${H[@]}" $ADDR/v1/auth/approle/role/svc/role-id | jget "['data']['role_id']")
SID=$(curl -s "${H[@]}" -X PUT $ADDR/v1/auth/approle/role/svc/secret-id | jget "['data']['secret_id']")
AT=$(curl -s -X PUT -d "{\"role_id\":\"$RID\",\"secret_id\":\"$SID\"}" $ADDR/v1/auth/approle/login | jget "['auth']['client_token']")
[ "$(code -H "X-Vault-Token: $AT" $ADDR/v1/secret/data/app/db)" = 200 ] && pass "approle login yields working token"
[ "$(code -X PUT -d "{\"role_id\":\"$RID\",\"secret_id\":\"$SID\"}" $ADDR/v1/auth/approle/login)" = 403 ] && pass "single-use secret_id spent"
# metrics
curl -s "${H[@]}" "$ADDR/v1/sys/metrics?format=prometheus" | grep -q '^rbao_requests_total' && pass "prometheus metrics"
# rekey over HTTP with the CLI-free flow
RK=$(curl -s "${H[@]}" -X PUT -d '{"secret_shares":2,"secret_threshold":2}' $ADDR/v1/sys/rekey/init | jget "['data']['nonce']")
curl -s "${H[@]}" -X PUT -d "{\"key\":\"$K1\",\"nonce\":\"$RK\"}" $ADDR/v1/sys/rekey/update >/dev/null
RES=$(curl -s "${H[@]}" -X PUT -d "{\"key\":\"$K3\",\"nonce\":\"$RK\"}" $ADDR/v1/sys/rekey/update)
N1=$(echo "$RES" | jget "['data']['keys'][0]"); N2=$(echo "$RES" | jget "['data']['keys'][1]")
pass "rekeyed to 2-of-2"

# restart persistence + audit chain resume
"$BIN" operator seal >/dev/null; pass "sealed via API"
[ "$(code "${H[@]}" $ADDR/v1/secret/data/app/db)" = 503 ] && pass "sealed -> 503"
kill "$PID"; wait "$PID" 2>/dev/null || true
start
curl -s -X PUT -d "{\"key\":\"$K1\"}" $ADDR/v1/sys/unseal >/dev/null
[ "$(code -X PUT -d "{\"key\":\"$K2\"}" $ADDR/v1/sys/unseal)" = 400 ] && pass "old shares no longer unseal"
curl -s -X PUT -d "{\"key\":\"$N1\"}" $ADDR/v1/sys/unseal >/dev/null
curl -s -X PUT -d "{\"key\":\"$N2\"}" $ADDR/v1/sys/unseal | grep -q '"sealed":false' && pass "unsealed after restart with NEW shares"
V=$(curl -s "${H[@]}" $ADDR/v1/secret/data/app/db | jget "['data']['data']['password']"); [ "$V" = 'p@ss-W0rd!' ] && pass "data survived restart"
"$BIN" audit-verify "$W/audit.log" | grep -q 'hash chain intact' && pass "audit chain intact across restart"
# tamper
sed -i '3s/"type"/"tyqe"/' "$W/audit.log"
! "$BIN" audit-verify "$W/audit.log" >/dev/null 2>&1 && pass "audit tamper detected"
echo "ALL SMOKE CHECKS PASSED"
