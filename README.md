# Cognitive IAM — the Security Brain (v0.1)

A graph-native, cognitive identity-and-access platform assembled from three of your systems:

| Box in the architecture | Implemented by | Where |
|---|---|---|
| Connectome Knowledge Graph (Identity / Device / Resource graphs) | **NexGraph** hypergraph DB (MVCC, `AS OF`, `cyber.*` procedures) | `crates/iam_graph` |
| Threat Intelligence lanes + correlation | lane design from the **NSM/NDR/SIEM** stack (`correlation_engine` semantics, honey lane) | `crates/iam_lanes` |
| Cognitive layer | **NexCortex** (heat diffusion + spectral structure + `human_connectome_rnn` working memory) on bounded case subgraphs | `crates/iam_cognition` |
| Cognitive Decision Layer | **rl_decision** (risk model, sandbox look-ahead, policy net, shield, Shadow/Advisory/Active) + **review_queue** gate | `crates/iam_brain` |
| Enforcement / credentials | **rbao** vault embedded as library: AppRole, tokens, ACLs, Transit signing | `crates/iam_enforce` |
| Continuous learning | honey ground truth + analyst verdicts -> `rl_decision` guarded training; repeat/known-incident features | `crates/iam_brain` |
| AI layer | NexCortex template explainer (grounded); LLM explainers disabled in this build | `crates/iam_cognition` |

The three archives are vendored unmodified under `vendor/` and used as path dependencies.

## Run

```
cargo test --workspace            # 23 tests
./run_demo.sh                     # or .\run_demo.ps1 on Windows: replay + console on :8088
```
`iam_sim` writes `out/REDTEAM_REPORT.md` (the committed copy is in `reports/`).
`iam_server --demo` serves the analyst console at `/` and the API under `/v1` (Bearer `IAM_ADMIN_TOKEN`, loopback only).

## Design rules that are enforced in code (and tested)

* **Monotonic restriction.** The brain can only raise a posture (StepUp < Constrained < Suspended) or lengthen it; only `Gateway::lift` (a human operation) lowers one.
* **Fail static.** With no posture set, rbao's own ACLs decide exactly as before.
* **Corroboration before consequence.** A verdict needs two independent lanes, or a honey touch. One weak lane yields at most a reversible step-up, and only for humans (a workload cannot answer MFA).
* **Protected (Tier-0) identities are human-decision only.** No autonomous action, ever; an interim reversible step-up is applied while the item waits.
* **Blast-radius circuit breaker.** At most `breaker_cap` autonomous suspensions per hour; beyond that suspensions downgrade (honey touch -> RevokeSession, otherwise Escalate).
* **Rotate on suspend.** Suspension revokes tokens and destroys the AppRole secret-id; a fresh one is issued only after the hold lapses or a human lifts it.
* **Signed decision journal.** Every enforcement is hash-chained and signed with rbao Transit (ed25519); `verify_journal` detects edits.
* **Authority ladder.** Shadow decides and logs only; Advisory routes everything to humans; Active may act autonomously above the review gate's confidence floor.
* **Poisoning resistance.** Entities flagged in a window do not update their own baselines; baselines are learned in a separate learning phase.
* Entity names are validated before reaching NQL; decisions are never written into the analytical graph (they would leak into spectral features).

## Red-team replay (`reports/REDTEAM_REPORT.md`)

Same timeline, two arms, every read through a real embedded rbao: attacker reads that succeeded **44/45 with rbao ACLs only vs 4/45 with the brain** — the 4 are an *evasive* low-and-slow scenario (A6) that the system does **not** detect. No legitimate operation was refused, one legitimate user was asked for MFA, no benign identity was suspended, and no Tier-0 identity was acted on autonomously.

## Honest limits

* **Synthetic evidence only.** The enterprise, traffic and attacks are generated and the scenarios are non-adaptive; they were written alongside the detectors. Treat the numbers as a regression harness, not a performance claim. Real tuning needs your telemetry in Shadow mode first.
* **rl_decision was pre-trained in its own synthetic sandbox** and then fed identity features mapped onto its 13 inputs (see `Brain::state_vector`). Its calibration on real identity data is unknown. It is IP-keyed upstream, so entities are mapped to stable synthetic addresses.
* **Behaviour lane is a per-identity rate/novelty baseline**, not the `siem-ml` autoencoder. NexCortex's learned readout is not retrained here (cases are ephemeral); only `rl_decision` learns from labels.
* **MFA is simulated** (`complete_step_up`); there is no IdP connector, no OIDC/SAML ingest and no cloud-IAM/MDM connectors yet — events arrive normalised via `POST /v1/events`.
* **rbao is embedded in-memory, single node, dev unseal (1 share), no TLS.** Production needs a durable backend (the storage trait is four methods), HA and TLS termination. The posture check lives in the gateway in front of rbao rather than inside rbao's own request pipeline.
* **Scale:** NexCortex's reservoir memory grows ~n²; the brain only analyses bounded k-hop case subgraphs (<=220 entities). The graph is in-memory NexGraph; the PostgreSQL backend from your other work is not wired in.
* **UI** is a single static console page, not Yew/WASM. **Device containment** is address blocking in memory; the `rustwall` adapter is not wired in.
* **An attacker who reuses the victim's own address and token and moves slowly evades every lane** (scenario A6).

## Windows build note (v0.1.1)
`vendor/nsm_stack/nsm` was changed so live capture is an optional `capture` feature (default on for the
standalone `nsm` binary). `correlation_engine` depends on `nsm` with `default-features = false`, and
`nsm::packet` now uses `pnet_packet` (pure Rust). The IAM workspace therefore no longer pulls
`pnet_datalink`, so MSVC builds need neither Npcap nor `Packet.lib`.
Only the vendored files `nsm/Cargo.toml`, `nsm/src/lib.rs`, `nsm/src/packet.rs` and `correlation_engine/Cargo.toml` changed.
