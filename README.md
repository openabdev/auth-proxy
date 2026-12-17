# OAB Sentinel

**The policy gate every agent call passes through.** OAB Sentinel sits between AI agents and upstream APIs: agents use credentials without ever holding them, every outbound call is checked against per-identity policy, and the actions that matter — a merge, a release, a settings change — wait for a human decision that is actually informed. Everything else flows.

> Formerly **auth-proxy**. Renamed 2026-12-16: the project outgrew the name. It is not only about authentication, and not merely a proxy — it is the standing checkpoint for agent egress.

![OAB Sentinel architecture: the agent holds only a surrogate; Sentinel swaps in the real credential; ap-egress handles allowlisted CONNECT egress; the agent registers surrogates through the runtime, which registers them with Sentinel over the session plane; per-UID netfilter rules and a self-check confine the agent. Passthrough mode is described in a note in the image.](docs/images/architecture.svg)

## What problem it solves

- **Real credentials stay out of the agent.** In sidecar credential-swap mode, a compromised agent process or prompt holds only a caller key and a session-scoped surrogate — never the upstream API key or bot token. Sentinel verifies the caller, enforces policy, swaps in the real credential over TLS, and writes the audit trail.
- **Approval that means something.** Agent platforms today offer an all-or-nothing gate: every write pops an approval card, or nothing is gated at all. The cards show almost nothing — a PR number, no title, no content — so approval degenerates into a reflex, and work stalls when nobody taps. That is approval fatigue, and it protects no one. Sentinel replaces per-call cards with **policy the user defines**: routine work (issue edits, comments, labels) passes silently; irreversible actions (merges, releases) always gate — and when a gate fires, it carries the context needed to decide: title, author, CI state, content summary.
- **Custom connectors get a gate at all.** A custom connector otherwise has *no* enforcement point — its writes are bounded by agent behaviour alone. Routing connector egress through Sentinel makes the gate mandatory infrastructure: Muse, Grok Bot, and any future connector pass the same checkpoint, under the same policy, with the same audit.

## How it works

Sentinel runs in two modes that share the same core — caller check, canonicalization, per-identity fail-closed policy, and audit written before the action:

- **Gated passthrough** (the connector path): Sentinel does not store or swap credentials. It forwards the caller's own `Authorization` header after policy evaluation — allow, deny, or **hold** for human approval (Telegram Approve/Deny with a read-only view link; blocking or async polling). Discord is the first gated upstream; GitHub is next (see Roadmap). Details: [docs/gated-passthrough-for-muse.md](docs/gated-passthrough-for-muse.md).
- **Sidecar credential-swap** (in-cluster): an agent sends requests to a loopback proxy with a caller key and a surrogate; Sentinel checks both, applies the one real credential, and forwards over TLS. A runtime registers each session's surrogate over a Unix socket, proving its identity with an Ed25519 signature only it can make.

```mermaid
flowchart LR
    agent["Agent CLI<br/>caller key + surrogate only"]
    runtime["Runtime<br/>ap-runtime-shim, holds the hello proof"]
    egress["ap-egress<br/>CONNECT allowlist"]
    git["git, registries"]
    upstream["Model API<br/>over TLS"]

    subgraph proxy["OAB Sentinel (loopback)"]
        direction TB
        check["Caller check<br/>and canonicalize"]
        lookup["Per-identity policy<br/>and surrogate lookup"]
        swap["Credential swap"]
        audit["Audit line"]
        check --> lookup --> swap --> audit
    end

    subgraph broker["ap-broker"]
        registry["Session registry<br/>lease, resync, revoke"]
        expiry[("Expiry store<br/>durable volume, fail closed")]
        store[("Credential files<br/>proxy-only mount")]
    end

    agent -- "runtime.sock<br/>register, revoke, status" --> runtime
    runtime -- "session.sock<br/>hello with proof, register, renew" --> registry
    registry --> expiry
    agent -- "base URL on loopback" --> check
    lookup --> registry
    swap --> store
    swap -- "TLS" --> upstream
    agent -- "CONNECT" --> egress
    egress --> git
```

## Deployment models

```mermaid
flowchart LR
    subgraph SIDE["Sidecar mode — in-cluster (Phase 1, implemented)"]
        RT["Runtime<br/>registrar · Ed25519 session proof"]
        POD["Agent session + Sentinel sidecar<br/>same pod · loopback only"]
        UP1["Upstream APIs"]
        RT -->|"register / revoke<br/>bound to the session lifecycle"| POD
        POD -->|"credential swap<br/>Sentinel in the data path"| UP1
    end

    UP1 ~~~ TP

    subgraph STAND["Single-host service — third-party callers (Muse gated passthrough pilot implemented)"]
        TP["Third-party caller<br/>Muse / Grok · pre-provisioned caller key"]
        GATE["OAB Sentinel<br/>single-host service<br/>on a user-controlled host"]
        UP2["Upstream APIs<br/>Discord is the first consumer"]
        TP -->|"no registrar — caller key<br/>provisioned out of band"| GATE
        GATE -->|"platform vault path (proposed, not built): approval proof only"| UP2
        GATE -->|"gate-held path (not built): gate holds & swaps credential"| UP2
    end
```

- **Sidecar mode (in-cluster, Phase 1):** Runs as a same-pod sidecar next to runtime-managed agents (`openab-pty` / OpenAB). Per-UID iptables rules (`netinit` + `netcheck`/`netprobe`) isolate the agent to loopback ports `18080`/`18081`; surrogates have a 12 h absolute TTL, lease renewal, and synchronous revocation. See [docs/kubernetes-deployment.md](docs/kubernetes-deployment.md).
- **Single-host service deployment (Muse gated passthrough pilot):** Serves external callers (such as Muse) with out-of-band caller keys (revoked by removing the identity from policy and hot-reloading). **Stage 1** enforces allow/deny prefix rules in passthrough mode (refusing non-granted writes with `423 no_grant`). **Stage 2** adds a `hold` verdict for human approval on Telegram (blocking or `hold_mode = "async"` polling) with optional fail-closed file audit (`[audit] mode = "fail_closed"`). See [docs/gated-passthrough-for-muse.md](docs/gated-passthrough-for-muse.md) and the stage runbooks below.

## Features

- **Caller-key routing & surrogate swap** with per-identity fail-closed TOML policy ([design](docs/design/phase1.md))
- **Ed25519 runtime proof & session plane** with 12 h absolute TTL, lease renewal, persistent expiry store, and synchronous revoke ([session plane](docs/session-plane.md))
- **URL/path canonicalization** refusing ambiguous hosts and paths
- **Allowlisting `ap-egress` `CONNECT` proxy** with proxy-side DNS resolution and private/IP-literal refusal
- **File-backed credential store** with atomic-swap reload on change
- **Gated passthrough (`hold` + Telegram approval)** with optional `async` polling and fail-closed `fsync` audit ([durable audit](docs/design/durable-audit.md))
- **Kubernetes Option A pod** with per-UID `iptables` isolation and manifest validator ([deploy/k8s/pod.yaml](deploy/k8s/pod.yaml), [docs/kubernetes-deployment.md](docs/kubernetes-deployment.md))
- **59-row fail-closed test matrix** (41 original + canonicalization/netfilter extensions) ([tests/matrix/matrix.py](tests/matrix/matrix.py))

## Roadmap

- **GitHub as a gated upstream** ([#66](https://github.com/openabdev/openab-sentinel/issues/66)): per-action policy for GitHub writes — merges always gate with an informed approval card (title, author, CI, content summary); issue work, comments, labels, and reviews pass. Body predicates (issue close) and GraphQL operation classification included.
- **Durable audit, later stages** ([#58](https://github.com/openabdev/openab-sentinel/issues/58), [#59](https://github.com/openabdev/openab-sentinel/issues/59)): heartbeat and audit metrics, then an optional hash chain over the audit trail.
- **Passkey approval** ([#37](https://github.com/openabdev/openab-sentinel/issues/37)): WebAuthn-bound approval for held requests, tied to the request hash.

## Documentation

| Document | Covers |
| --- | --- |
| [docs/kubernetes-deployment.md](docs/kubernetes-deployment.md) | Option A pod topology, runtime container hardening, credential Secret at-rest / etcd / RBAC requirements, and pre-release checklist |
| [docs/session-plane.md](docs/session-plane.md) | `runtime.sock` / `session.sock` protocol, Ed25519 `hello` proof, TTL, resync, and revocation |
| [docs/gated-passthrough-for-muse.md](docs/gated-passthrough-for-muse.md) | Muse passthrough overview (Stage 1 allow/deny and Stage 2 `hold` approval gate) |
| [docs/runbooks/muse-stage1.md](docs/runbooks/muse-stage1.md) | Stage 1 Muse passthrough operations |
| [docs/runbooks/muse-stage2.md](docs/runbooks/muse-stage2.md) | Stage 2 gated passthrough operations (`hold`, Telegram buttons, `hold_mode = "async"`) |
| [docs/runbooks/muse-key-rotation.md](docs/runbooks/muse-key-rotation.md) | Caller key rotation runbook |
| [docs/runbooks/netfilter-selfcheck.md](docs/runbooks/netfilter-selfcheck.md) | Per-UID netfilter rules, `netcheck`, and `netprobe` |
| [docs/recipes/kiro-cli.md](docs/recipes/kiro-cli.md) | Per-upstream credential scope recipe (Kiro CLI) |
| [docs/design/](docs/design/) | Architecture & design docs (`phase1.md`, `credsd-lessons.md`, `muse-gated-passthrough.md`, `muse-async-poll.md`, `durable-audit.md`, `runtime-split.md`, `webauthn-approval.md`) |
| [docs/status/phase1.md](docs/status/phase1.md) | Phase 1 implementation status |
| [docs/evidence/runtime-split.md](docs/evidence/runtime-split.md) | Cluster verification evidence for the runtime split |

## Todos

- ECS / Fargate deployment (Option C) and Secrets Manager store (S2): deferred to a later phase
- Phase 2 TLS interception (`CONNECT` with CA): no current CLI needs it
- 12 h absolute TTL configurability (expiry records are intentionally never pruned so a re-registered key cannot reset its 12 h cap; see [docs/design/phase1.md](docs/design/phase1.md)), and aligning `unavailable` vs `broker_unavailable` hello 503 codes
- Live K8s cluster run in CI (currently manifest validator only) and constant-time runtime-proof signature check review
