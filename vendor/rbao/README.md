# rbao

A secrets manager in safe Rust, redesigned from an analysis of [OpenBao](https://github.com/openbao/openbao).
HTTP-API compatible with Vault/OpenBao clients for the supported surface. See **ANALYSIS.md** for the design and honest gap list.

```
crates/rbao-crypto   AEAD (XChaCha20-Poly1305 / AES-256-GCM), Shamir (GF(256)), HKDF, Argon2id, zeroized keys
crates/rbao-core     storage backends, barrier+keyring, seal, ACL policy, tokens, audit, KV v2, Transit, userpass, vault pipeline
crates/rbao          server (axum) + CLI
```

## Quick start

```bash
cargo build --release            # -> target/release/rbao (≈5 MiB)

# Dev (in-memory, auto-unsealed, prints root token)
rbao server --dev

# Production-style
cat > rbao.toml <<'CFG'
listen = "127.0.0.1:8200"
storage_path = "/var/lib/rbao"
audit_file = "/var/log/rbao/audit.log"
# require_mlock = true
# [seal]                       # optional auto-unseal
# type = "static"
# key_file = "/etc/rbao/seal.key"   # 64 hex chars, mode 0600
CFG
rbao server --config rbao.toml &
export RBAO_ADDR=http://127.0.0.1:8200
rbao operator init -n 5 -t 3     # prints 5 shares + root token. Store them separately!
rbao operator unseal             # x3 (prompts, keeps shares out of shell history)
export RBAO_TOKEN=rbao.xxxxx
rbao kv put secret/app user=svc pass=s3cret
rbao kv get secret/app
rbao audit-verify /var/log/rbao/audit.log
```

Plain HTTP works too (also accepts `X-Vault-Token` / `X-Bao-Token` / `Authorization: Bearer`):

```bash
curl -H "X-Vault-Token: $RBAO_TOKEN" -X PUT -d '{"data":{"a":"b"}}' $RBAO_ADDR/v1/secret/data/foo
curl -H "X-Vault-Token: $RBAO_TOKEN" -X LIST $RBAO_ADDR/v1/secret/metadata/
```

## Supported API

| Area | Paths |
|---|---|
| Wrapping | `sys/wrapping/{wrap,lookup,unwrap,rewrap}`, header `X-Vault-Wrap-TTL`; per-token `cubbyhole/*` |
| AppRole | `auth/approle/role/<n>[/role-id\|/secret-id[/lookup\|/destroy]\|/secret-id-accessor/{lookup,destroy}]`, `auth/approle/login` |
| Ceremonies | `sys/rekey/{init,update}` (sudo + share quorum), `sys/generate-root/{attempt,update}` (share quorum only) |
| Ops | `sys/metrics[?format=prometheus]` |
| Lifecycle | `sys/init`, `sys/unseal`, `sys/seal`, `sys/seal-status`, `sys/health`, `sys/rotate`, `sys/rewrap`, `sys/key-status` |
| Policies | `sys/policies/acl[/name]` (HCL or JSON), `sys/capabilities-self` |
| Mounts | `sys/mounts[/path]` (types: `kv`, `transit`) |
| Tokens | `auth/token/{create,lookup-self,lookup,lookup-accessor,renew-self,revoke-self,revoke,revoke-accessor,accessors}` |
| Userpass | `auth/userpass/users/<n>`, `auth/userpass/login/<n>` |
| KV v2 | `<mount>/{data,metadata,delete,undelete,destroy,subkeys}/…`, `PATCH data/…` (merge-patch), `config` (CAS, max_versions, delete_version_after) |
| Transit | `keys/<n>[/rotate\|/config]`, `encrypt`, `decrypt`, `rewrap`, `datakey/{plaintext,wrapped}`, `hmac`, `sign`, `verify`, `random` |

## Config additions (rbao.toml)

```toml
trusted_proxies = ["10.0.0.0/8"]   # only these peers may set X-Forwarded-For
rate_limit_per_sec = 50            # per client IP; 0/absent = off
rate_limit_burst = 100
login_rate_limit_per_sec = 5       # login, wrapping, generate-root, unseal
```

## Policy semantics

HCL `path "secret/data/app/*" { capabilities = ["read","list"] }`. `+` = one segment, trailing `*` = suffix glob.
The most specific matching rule wins (exact > longer literal prefix > fewer `+`); equal-specificity rules union; `deny` in the winning
set denies (and an explicit deny also fires for the trailing-slash form of its path).
Rules may add `allowed_parameters`, `denied_parameters`, `required_parameters`, `min_wrapping_ttl`, `max_wrapping_ttl`; `patch` is its own capability. `sys/seal`, `sys/rotate`, `sys/rewrap`, `sys/mounts/*` additionally need `sudo`.

## Testing

```bash
cargo test --workspace
./scripts/smoke.sh        # live end-to-end against the built binary
```
