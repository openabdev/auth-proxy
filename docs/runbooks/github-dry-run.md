# GitHub Route Dry-Run (Phase 2)

> **WARNING — `dry_run` defaults to `false` (enforce):**
> If you add a new `[[route]]` with `hold` grants and omit `dry_run = true`, Sentinel will **immediately block and hold matching traffic** instead of running in dry-run mode. Always set `dry_run = true` explicitly during Phase 2 observation.

## Configuration

Enable `dry_run = true` on the `github` passthrough route to evaluate holds (default profile: `merge = hold`, everything else `allow`) and emit `would_hold` audit events without blocking traffic:

```toml
version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1048576

[passthrough]
public_authority = "gate.example.test"

[[identity]]
name = "muse"
caller_key_sha256 = "<64 lowercase hex, sha256 of the issued apk_ key>"

[[route]]
name = "github"
host = "api.github.com"
mode = "passthrough"
dry_run = true

[[grant]]
identity = "muse"
route = "github"
methods = ["GET", "POST", "PUT", "PATCH", "DELETE"]
paths = ["/"]
decision = "allow"

[[grant]]
identity = "muse"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"

[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "hold"
graphql_mutations = ["mergePullRequest"]
```

## Enrichment & Credential Scope

- Caller `Authorization` headers are **never** used or forwarded for PR enrichment.
- Until a proxy-owned read-only credential is configured, merge `would_hold` events degrade explicitly to `enrichment_status = "no_credential"` (with `pr_title`, `pr_author`, and `ci_state` as `null`), or `"no_id"` when no PR identifier is present in a GraphQL `mergePullRequest` payload, and `"not_applicable"` for non-merge holds.
- `ci_state` (when populated) is normalized across both REST and GraphQL to lowercase `success | failure | pending | error | none`.

## Dry-Run Exit-Criteria Audit Query

Query the `ap-proxy` JSONL audit stream with `jq`:

```bash
# List all would_hold events with PR context and enrichment status
jq -c 'select(.event == "would_hold") | {route, method, path, action_class, org_repo, pr_number, pr_title, pr_author, ci_state, enrichment_status}' /var/log/ap-proxy/audit.jsonl

# Summary counts (allow vs would_hold by action_class)
jq -s '{
  total_allow: ([.[] | select(.decision == "allow")] | length),
  total_would_hold: ([.[] | select(.event == "would_hold")] | length),
  by_action_class: (group_by(.action_class // "allow") | map({key: (.[0].action_class // "allow"), value: length}) | from_entries)
}' /var/log/ap-proxy/audit.jsonl
```
