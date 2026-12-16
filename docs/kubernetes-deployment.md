# Kubernetes deployment (Option A)

**Applying the manifests:** Fill in [deploy/k8s/secrets.template.yaml](../deploy/k8s/secrets.template.yaml) and [deploy/k8s/identity-configmap.yaml](../deploy/k8s/identity-configmap.yaml), validate from the repo root with `python3 deploy/k8s/validate_manifests.py` (pre-apply check), and apply [deploy/k8s/pod.yaml](../deploy/k8s/pod.yaml).

One pod runs four app containers (agent, runtime, proxy, egress), two checker containers
(netcheck, netprobe) and three init containers (volume-prep, netinit, expiry-store-bootstrap). The agent reaches the proxy and egress over
loopback, and the runtime over its own Unix socket. It has no path to the session socket, and it
cannot read the proxy's credential Secret or the runtime's proof seed.

Measured: the runtime split ran on an OrbStack cluster (arm64) and on a second k3s node (amd64).
Both runs used `pod.yaml` with a mock upstream and dummy credentials, with these caveats: the proxy was a test-only build with the `matrix-upstream` feature, which prints a TEST BUILD banner; the images were test-tagged; and checks A(i-b) and A(iii) used a test-only overlay pod with a shell wrapper. Not run: the real upstream, real credentials, the 12 h lapse on a cluster, and ECS. These checks passed on both:
all init containers exited 0 and all app containers became ready; the netinit rules for UID 1002
were in place; the agent reached the proxy and egress on loopback; direct TCP and DNS from the
agent were blocked; register and revoke worked through `runtime.sock`; the upstream saw the
real credential and never the surrogate or the caller key; no secret appeared in container logs;
the expiry store survived a pod delete and recreate; and the agent could not read the runtime key
or open `session.sock`. The proxy accepted the runtime's signed `hello`, and `runtime.sock`
refused `hello` for the agent. With the runtime killed, `session.sock` stayed unreachable to the
agent in all 60 samples over about 4 minutes.

Not measured: a real upstream with real credentials; the 12 h TTL lapse on a cluster (unit tests
only); NetworkPolicy, which Phase 1 does not use; and ECS, which is not started.

The evidence record for the runtime split is [docs/evidence/runtime-split.md](evidence/runtime-split.md).

```mermaid
flowchart TB
    subgraph pod["Pod auth-proxy-phase1, shareProcessNamespace false"]
        volprep["init volume-prep<br/>root, CHOWN + FSETID (init only)<br/>sets socket directory owners"]
        netinit["init netinit<br/>root, NET_ADMIN only<br/>per-UID iptables and ip6tables"]
        bootstrap["init expiry-store-bootstrap<br/>UID 1001"]
        agent["agent<br/>UID 1000, read-only root fs"]
        runtime["runtime<br/>UID 1002, ap-runtime-shim, no network"]
        proxy["proxy<br/>UID 1001, loopback port 18080"]
        egress["egress<br/>UID 1003, loopback port 18081"]
        netcheck["netcheck<br/>root, NET_ADMIN only<br/>rule presence"]
        netprobe["netprobe<br/>UID 1000, no capability<br/>functional probe"]
        agentrt[("agent-runtime emptyDir<br/>runtime.sock, agent and runtime")]
        session[("session-plane emptyDir<br/>session.sock, proxy and runtime")]
        proof[("Secret auth-proxy-runtime-key<br/>runtime only, read-only")]
        tokens[("proxy-tokens emptyDir<br/>proxy only")]
        store[("expiry-store PVC<br/>proxy only")]
        kiro[("Secret auth-proxy-kiro<br/>proxy only")]
        callerkey[("Secret auth-proxy-caller<br/>agent, read-only")]
        cfg[("ConfigMap auth-proxy-identity<br/>proxy and egress, read-only")]
    end
    model["Model API<br/>over TLS"]
    git["git, registries<br/>allowlist"]

    volprep -. "owners and modes" .-> agentrt
    volprep -. "owners and modes" .-> session
    netinit -. "rules for UID 1000 and 1002" .-> agent
    netcheck -- "status file, read-only in proxy" --> proxy
    netprobe -- "status file, read-only in proxy" --> proxy
    bootstrap -- "creates store file once" --> store
    agent -- "loopback 18080" --> proxy
    agent -- "loopback 18081" --> egress
    agent -- "register, revoke, status" --> agentrt
    runtime --- agentrt
    runtime -- "hello with proof, register, renew" --> session
    proof --- runtime
    proxy --- session
    proxy --- tokens
    store --- proxy
    kiro --- proxy
    callerkey --- agent
    cfg --- proxy
    cfg --- egress
    proxy -- "one credential swapped" --> model
    egress -- "CONNECT" --> git
```

- **Loopback rules:** netinit lets UID 1000 reach only ports 18080 and 18081 on loopback. Any other
  packet from that UID that leaves loopback is rejected. Replies on established connections stay
  allowed. The rules repeat for IPv6. Without them, the agent could reach the sidecar's internal
  ports and read the real credential, which the k3s run measured. UID 1002 (the runtime) gets
  replies on established connections and nothing else, since its sockets are all Unix sockets.
- **Netfilter self-check:** the proxy serves only while the per-UID rules are in force. `netcheck`
  (root, `NET_ADMIN` only) compares the live rules with the snapshot `netinit` took, and `netprobe`
  (the agent UID, no capability) checks that direct egress, DNS and other loopback ports are
  refused. If either check fails or stops reporting, the proxy fails readiness and answers every
  request with a 503 until the rules are back. The proxy container gets no capability. See
  [docs/runbooks/netfilter-selfcheck.md](runbooks/netfilter-selfcheck.md).
- **Runtime split:** the agent holds no hello proof and no route to `session.sock`. Its one
  session-plane path is `runtime.sock`, which serves register, revoke and status. The socket
  directories are owned by the proxy and runtime UIDs and setgid, so the agent is in neither group
  that can connect to `session.sock` (mode 0660).
- **shareProcessNamespace is false:** the agent container cannot list or read the proxy's processes
  through `/proc`.
- **DNS is blocked for UID 1000:** the same reject rule drops the agent's DNS queries. Names resolve
  in the egress container.
- **NetworkPolicy alone is not enough:** containers in one pod share a network namespace, so a
  NetworkPolicy sees one pod address and cannot tell agent traffic from proxy traffic. The per-UID
  iptables owner match is what separates them.
- **Names come from `deploy/k8s/pod.yaml`:** container, volume and port names match that file.
  Image references are placeholders until a release pins digests.

## Runtime container hardening

The runtime container holds the Ed25519 proof seed, so its surface is the smallest in the pod
(issue #24). The settings below are in `deploy/k8s/pod.yaml`. `deploy/k8s/validate_manifests.py`
fails on each rule, and each rule has a bad-manifest test. Evidence:
[docs/evidence/runtime-hardening.md](evidence/runtime-hardening.md).

| Setting | Value | Why it is safe |
|---|---|---|
| Seccomp | pod-level `RuntimeDefault`, inherited by every init and app container; no container overrides it | The shim started, said `hello`, registered and revoked a session under it, with no denial. A custom profile is not needed, and a `Localhost` profile would need a file on every node. |
| Root filesystem | `readOnlyRootFilesystem: true` | The shim writes only `runtime.sock`. No `/tmp` and no other path. Measured: `touch` fails on `/`, on the seed directory and on `session-plane`. |
| Writable mounts | `agent-runtime` only | `session-plane` is mounted `readOnly: true`: connecting to `session.sock` needs write permission on the socket file, not on its directory. Measured: `hello`, register and renew work with the read-only mount. |
| Privileges | `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, no `add`, not privileged | `CapEff` and `CapBnd` are all zero, `NoNewPrivs` is 1. |
| User | UID and GID 1002, `runAsNonRoot: true` | Fixed, distinct from the agent (1000), the proxy (1001) and egress (1003). |
| Seed file | Secret volume, `defaultMode` 0444, owned by root, mounted read-only into `runtime` only | The kubelet writes Secret files as root, and the validator forbids `fsGroup`, so 0444 is the only mode UID 1002 can read. The agent cannot read it because it does not mount the volume and shares no process namespace. Measured: the file is absent in the agent container. Not a mode protection: any process in the runtime container can read the seed. |
| Env, ports | none | The seed is never in an env var. |
| PID namespace | `shareProcessNamespace: false` | Other containers cannot reach the runtime's `/proc/<pid>/root`. |
| Service account | `automountServiceAccountToken: false` | A compromised runtime has no API token. |
| Termination | `terminationGracePeriodSeconds: 10` | The binaries run as PID 1 without a SIGTERM handler, so deletion takes about the full grace period (10.8 s measured, 30 s by default). |
| AppArmor | not set in the manifest | A node without AppArmor refuses a pod that names a profile. containerd applies its default profile (`cri-containerd.apparmor.d`, enforce) on a node that has AppArmor, with or without a field. To pin it, add `appArmorProfile: {type: RuntimeDefault}` to the container. The validator accepts `RuntimeDefault` or `Localhost` and refuses `Unconfined`. |

Validator rules added for this (names as printed): `every-container-has-an-enforcing-seccomp-profile`,
`apparmor-profile-if-set-is-not-unconfined`, `every-container-drops-all-and-is-read-only-root`
(no capability beyond `CHOWN` and `FSETID` for `volume-prep` and `NET_ADMIN` for `netinit` and
`netcheck`; no privileged, no hostPort, no non-default procMount),
`only-volume-prep-netinit-netcheck-run-as-root`, `non-root-containers-have-a-fixed-uid-and-gid`,
`runtime-only-writable-mount-is-the-agent-socket-dir`, `runtime-has-no-env-port-or-envfrom`,
`runtime-seed-flag-is-the-secret-item`, `runtime-key-not-in-any-other-container-list` (init and
ephemeral containers included), `runtime-key-not-referenced-by-env`,
`termination-grace-period-is-short` (1 to 15 s) and
`no-service-account-token-and-no-service-links`. The existing seed rules still apply: mode 0444,
one Secret volume, mounted only into `runtime`, read-only, no `fsGroup`.

**Residual risk.** A compromised runtime container can still sign `hello` and session calls with
the seed for as long as that container runs, and it can read the seed. Hardening limits what the attacker can do from there: no
network (netinit gives UID 1002 no route), no writable filesystem, no capability, no API token, no
view of the other containers. It does not stop forged proofs from inside the container. Threshold
shares and per-start derived seeds are out of scope.

## Credential Secret at-rest requirements

The real credential lives in the Secret `auth-proxy-kiro`. The file the proxy reads is not a plain
file on a persistent volume, but the Secret's protection at rest is the cluster's, so these are
deployment requirements. Evidence tags: **[doc]** is stated by the linked Kubernetes or k3s page,
**[M]** was measured in this repo, **[untested]** is the repo's own rule that nothing here has
verified against a cluster.

**Mount**

- The Secret is mounted only into the `proxy` container, as a `secret` volume, `readOnly: true`
  (`deploy/k8s/validate_manifests.py` enforces this). **[M]** manifest checks, **[untested]** on a
  live cluster beyond the runs in the section above.
- For a Secret mounted into a Pod, the kubelet keeps the copy in a tmpfs, so the data is not
  written to durable storage ([Secrets][k8s-secret]). **[doc]**
- Never a PVC, and never a volume the agent mounts. The validator fails on a PVC, projected or any
  other non-`secret` volume that names the Secret, on any mount outside `proxy` (including init
  containers and ephemeral containers), and on `env` or `envFrom` references to the Secret from
  any init, regular or ephemeral container. It also fails on any `hostPath` volume in the Pod
  and on a `subPath` or `subPathExpr` on the proxy's credential mount (a `subPath` mount does not
  receive Secret updates, which would stop the rotation by atomic swap that S1 relies on; no
  design need for it, so it is forbidden). **[M]**
- Known gaps of the static check: it cannot stop an ephemeral container being added after
  deployment (see the RBAC bullet), and it cannot see volumes that reach the credential without
  naming it (for example a CSI volume), privileged Pods elsewhere in the namespace, or node
  access. **[untested]**
- `defaultMode` is `0444` (decimal 292), with no `fsGroup`. This is the measured rule from the k3s
  validation ([docs/design/phase1.md](design/phase1.md), store backend S1). **[M]**
- "Mode 0400 owned by the proxy UID" is **not achievable** with a Kubernetes Secret volume in
  this design. Group ownership of volume files is set by the Pod's `fsGroup`, which the design
  forbids, and user ownership of `secret` volume files is an alpha feature (gate
  `AtomicWriteVolumeUserFields`, Kubernetes v1.37, off by default) ([Volumes][k8s-volumes]). **[doc]**
  Mode 0400 without that ownership would make the file unreadable by the proxy. Access is
  limited instead by mounting the volume only into `proxy`, with one UID per container and
  `shareProcessNamespace: false`. The mode check in the validator pins `0444` for `defaultMode` and for every `items[].mode`; a deployment that
  enables the alpha feature and moves to 0400 must change the manifest, the validator and a k3s
  re-run together. **[untested]** (the alpha feature has not been tried here)

**Cluster**

- Enable encryption at rest for Secrets in etcd. Kubernetes stores Secrets unencrypted in etcd by
  default ([Secrets][k8s-secret]). **[doc]**
  - Mechanism: an `EncryptionConfiguration` for the API server with a `kms` (v2) or `secretbox`
    provider for the `secrets` resource; the `identity` provider does not encrypt
    ([Encrypting Confidential Data at Rest][k8s-encrypt]). **[doc]**
  - k3s, new server: start it with `--secrets-encryption`. The k3s default provider is `aescbc`
    ([k3s Secrets Encryption][k3s-sec]), which the Kubernetes page classes as weak and not
    recommended ([Encrypting Confidential Data at Rest][k8s-encrypt]). So also pass
    `--secrets-encryption-provider=secretbox` (needs k3s v1.30.12+k3s1, v1.31.8+k3s1,
    v1.32.4+k3s1 or v1.33.0+k3s1 or later). Accepting `aescbc` instead is a deliberate
    exception to the recommendation above, not the default of this repo. **[doc]**
  - k3s, existing cluster started without the flag (needs v1.33.10+k3s1, v1.34.6+k3s1,
    v1.35.3+k3s1 or later; single server shown, HA differs, see the page) ([k3s secrets-encrypt][k3s-enc]):
    1. `k3s secrets-encrypt status` shows `Encryption Status: Disabled`.
    2. `k3s secrets-encrypt enable`.
    3. Add `--secrets-encryption` to the server args or config and restart the server.
    4. `status` shows `Disabled` at rotation stage `start`.
    5. `k3s secrets-encrypt rotate-keys`, then restart the server with the same arguments.
    6. `status` shows `Encryption Status: Enabled` and stage `reencrypt_finished`.
    **[doc]** (the steps and the status output are from the page; its example shows only the
    default provider, so it does not cover choosing `secretbox` here). To get `secretbox`, also
    pass `--secrets-encryption-provider=secretbox` in step 3: that flag is documented on the
    [k3s Secrets Encryption][k3s-sec] page, not on the secrets-encrypt page, and combining it
    with this procedure is **[untested]**. Check the active key in `status` (the page's
    example shows type `AES-CBC` for `aescbc`; the label for `secretbox` is not shown, read it
    from your own output). On a version below those gates the page gives no procedure for an
    existing cluster. **[untested]**
  - Rewrite after enabling: encryption applies on write, so existing Secrets stay unencrypted
    until rewritten. The Kubernetes page's command is
    `kubectl get secrets --all-namespaces -o json | kubectl replace -f -`, run as an
    administrator, safe to repeat ([Encrypting Confidential Data at Rest][k8s-encrypt]). **[doc]**
    The k3s `rotate-keys` stage `reencrypt_finished` covers the re-encryption on k3s
    ([k3s secrets-encrypt][k3s-enc]); rewriting `auth-proxy-kiro` explicitly is still cheap.
  - Illustrative verification (most clusters require `--endpoints`, `--cacert`, `--cert`, and `--key` flags): read the Secret out of etcd with `etcdctl get /registry/secrets/auth-proxy/auth-proxy-kiro [...] | hexdump -C` and confirm the stored value
    starts with `k8s:enc:<provider>:v1:<keyname>` and not with plain JSON or protobuf; then
    `kubectl get secret` must still decode ([Encrypting Confidential Data at Rest][k8s-encrypt]).
    **[doc]** On k3s, `k3s secrets-encrypt status` is the cluster-level check. The page's
    example uses the `aescbc` prefix; the `secretbox` prefix is the analogous form and was not
    observed. **[untested]**
  - Managed clusters: use the provider's setting. This repo names no provider setting.
    **[untested]**
  - Not verified here: that a cluster has it on. Check it per cluster before real credentials go in.
    **[untested]**
- RBAC on `secrets`: `get`, `list` and `watch` on Secrets each let a subject read Secret contents
  ([RBAC good practices][k8s-rbac]), and `list` or `watch` reach every Secret in the namespace, not
  only the ones a Pod references ([Secrets][k8s-secret]). **[doc]** So:
  - Grant `get` on `auth-proxy-kiro` only, using `resourceNames`, to the minimum set of principals.
    Grant `list` and `watch` on `secrets` in the `auth-proxy` namespace to nobody who is not already
    trusted with every Secret there. **[untested]** (the `resourceNames` form is not in the repo's
    manifests.)
  - No wildcard verbs, resources or roles on `secrets`; the RBAC page advises against wildcard
    permissions ([RBAC good practices][k8s-rbac]). **[doc]**
  - Anyone who can create a Pod, or a workload resource that manages Pods (Deployment, Job and so
    on), in the namespace can mount the Secret, so keep that equally restricted
    ([Secrets][k8s-secret], [RBAC good practices][k8s-rbac]). **[doc]**
  - Reading a mounted Secret does not need `get` on `secrets`. These also reach it at run time,
    and the validator cannot see them. **[doc]** for the first two facts, repo policy for the
    guidance:
    - `create` on `pods/exec` or `pods/attach` in `auth-proxy` runs commands in or attaches to the
      `proxy` container, where the file is readable.
    - `create`/`update` on `pods/ephemeralcontainers` lets a principal add a container to the Pod
      that mounts the Secret volume or references it from `env`. The manifest validator checks
      only the manifest, so this must be closed by RBAC or an admission policy.
    - `get` on `nodes/proxy` gives rights to the kubelet API, including exec and attach on every
      Pod on the node, bypasses audit logging and admission control, and `get` is enough
      ([RBAC good practices][k8s-rbac]).
    Minimum principal: grant none of `pods/exec`, `pods/attach`, `pods/ephemeralcontainers` and
    `nodes/proxy` in `auth-proxy` (or on its node, for `nodes/proxy`) to anyone, apart from a
    named break-glass administrator, and treat each like `get` on `auth-proxy-kiro`.
    The seed has the same run-time exposure: a principal that can create a `pods/ephemeralcontainers`
    entry with `targetContainerName: runtime` (or run `kubectl debug --target=runtime`) can read it
    through the shared process namespace, so treat that verb like `get` on `auth-proxy-runtime-key`
    too. **[untested]**
- Backups and snapshots: etcd snapshots, Velero-style namespace backups and node disk snapshots
  must be encrypted, or must exclude `auth-proxy-kiro`. This is repo policy and no cited page
  states it. **[untested]**

**Upstream credential scope**

- Issue each upstream credential with the smallest permission set that serves the grants in the
  identity file, one credential per upstream, and rotate it on suspected exposure. Per-upstream
  guidance lives in the recipes (for example [docs/recipes/kiro-cli.md](recipes/kiro-cli.md)).
  Repo policy. **[untested]**

**Before release**

- [ ] `python3 deploy/k8s/validate_manifests.py` passes (credential mount, volume type, mode,
      read-only and env rules).
- [ ] The same run passes the runtime-hardening rules listed under "Runtime container hardening":
      seccomp on every container, read-only root filesystems, no capability beyond the three
      allowed, fixed UID and GID, the runtime's only writable mount is `agent-runtime`, the seed
      mounted only into `runtime`, a short grace period.
- [ ] On the target node, `kubectl exec` into the agent container shows `CapEff` zero, `Seccomp: 2`
      and a read-only root, and the seed path does not exist there. If the node has AppArmor,
      `/proc/<pid>/attr/current` of the runtime shows an enforcing profile.
- [ ] Etcd encryption at rest is on for `secrets` in the target cluster with a provider that is
      not `identity` and not `aescbc` (`secretbox` or `kms` v2), `k3s secrets-encrypt status`
      shows `Enabled`, and `auth-proxy-kiro` was written or rewritten after it was enabled and
      read back from etcd as encrypted.
- [ ] RBAC on `secrets` in `auth-proxy` reviewed: no wildcard, `get` on the credential limited to
      named principals, Pod and workload creation in the namespace restricted, and
      `pods/exec`, `pods/attach`, `pods/ephemeralcontainers` and `nodes/proxy` granted to nobody
      outside the named administrators.
- [ ] Backup and snapshot targets for the cluster are encrypted, or exclude the Secret.
- [ ] The upstream credential carries the smallest permission set for its grants.

[k8s-secret]: https://kubernetes.io/docs/concepts/configuration/secret/
[k8s-volumes]: https://kubernetes.io/docs/concepts/storage/volumes/
[k8s-encrypt]: https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/
[k8s-rbac]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/
[k3s-enc]: https://docs.k3s.io/cli/secrets-encrypt
[k3s-sec]: https://docs.k3s.io/security/secrets-encryption
