# Design lessons from AWS Credential Daemon (credsd)

Status: design note, recorded 2026-12-01. Not a decision record; it collects design ideas
OAB Sentinel can borrow from credsd, for use in future issues and design work (notably the
`require_approval` work in #5).

## Background

On 2026-12-01 AWS announced the preview of AWS Credential Daemon (credsd, open source,
Apache 2.0): long-term credentials are sealed in a hardware-backed keystore on the host
(Secure Enclave / data-protection keychain on macOS, TPM 2.0 on Linux), and other processes
can only *borrow* short-lived, scope-down session credentials from the daemon. Nothing
long-lived sits in the local file system any more.

credsd and OAB Sentinel operate at different layers and are complementary, not competing:

- **credsd** is a host-layer vault/issuer: AWS credentials only, hardware-backed, answers
  "where does the real secret live, and who may borrow it".
- **OAB Sentinel** is an egress-layer policy/approval/audit point: any upstream, answers
  "which agent, under which policy, with whose approval, may send this out".

## Six lessons for OAB Sentinel

### 1. Caller identity should be kernel-backed, not self-asserted

credsd authenticates callers by the kernel-confirmed uid; a process cannot impersonate
another. OAB Sentinel currently authenticates callers by caller key + Ed25519 surrogate,
i.e. possession of a credential, which can be stolen and replayed.

Borrow: on the loopback path, additionally verify the connecting process with peer
credentials (SO_PEERCRED-style), so identity = "holds the key" **and** "is the OS-attested
process". Both must match before the request proceeds.

### 2. Scope down by minting at issuance time, not by checking at use time

credsd hands out credentials that are *already* the reduced version; downstream does not
need to re-check them.

Borrow: credential swap should mint, on the spot, a minimal-permission credential for this
caller and this task, instead of passing through a broadly-scoped real credential and
relying on policy to intercept at the gate. Interception can miss; minting cannot leak
what was never created.

### 3. Put approval on the mutation point, not the use point

credsd's everyday borrowing is fully automatic; only *changing a stored secret* requires
Touch ID / sudo.

Borrow (directly into the #5 `require_approval` design): place human friction on
low-frequency, high-value actions — policy changes, adding a credential, widening scope —
not on every request. Approving everything leads to approval fatigue and reflexive
"Allow". The line credsd draws is: borrowing is automatic, writing requires a human.

### 4. Private keys belong in a hardware keystore

credsd seals its master key in the Secure Enclave / TPM.

Borrow: OAB Sentinel's vault master key and the surrogate signing keys should not live at
file level only; at minimum the signing key should be hardware-sealed where the platform
offers it.

### 5. Audit is a product feature, not a debug by-product

Every issuance in credsd is written to a local audit log, and only the daemon can write it.

Borrow: OAB Sentinel's audit log should be append-only, writable only by the proxy, neither
readable nor modifiable by agents. In an incident, the log's trustworthiness is its value.

### 6. Degradation must be explicit

credsd's documentation states plainly that the file backend has no hardware protection.

Borrow: when OAB Sentinel is deployed without a hardware keystore, startup and status output
must state the current protection level instead of silently degrading. For a security
product, honesty about degradation is part of the design.

## What OAB Sentinel has that credsd does not (sharing back)

- The `require_approval` human-in-the-loop flow: pending-approval queue, approval UI,
  deferred execution and result delivery.
- "What you see is what you sign": the approval surface renders the canonical payload in
  human-readable form, bound to its hash.
- Multi-upstream credential schemes (e.g. Discord requires a `Bot <token>` prefix; a
  forwarder must not hard-code `Bearer`).

## Caveats

- credsd is a preview: its socket API and on-disk format may change. Any integration must
  sit behind an adapter and must not be welded into the proxy core.
- credsd identifies callers by OS uid; several agents sharing one uid are indistinguishable
  to it. OAB Sentinel's own caller check remains necessary and is not replaced by credsd.

## References

- AWS What's New, 2026-12-01: AWS announces preview of AWS Credential Daemon for on-host
  credentials management — https://aws.amazon.com/about-aws/whats-new/2026/12/aws-credential-daemon/
- aws/credential-daemon (GitHub, Apache 2.0)
- Longer write-up: "credentials 再也不存本地了：credsd 的密封、縮權限與稽核",
  Pahud Notes #50 — https://notes.pahud.dev/credsd/
