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

- For `would_hold` events on merge actions, Sentinel performs a single read-only background lookup (`GET /repos/{owner}/{repo}/pulls/{n}` + commit status/check-runs for REST, or `POST /graphql` `node(id:)` with `statusCheckRollup` for GraphQL `mergePullRequest`) within a 2s timeout against the exact configured route upstream.
- The caller's `Authorization` header is forwarded solely to that configured upstream for this lookup (marked sensitive, never retained, logged, or sent elsewhere).
- `ci_state` is normalized across both REST and GraphQL to lowercase `success | failure | pending | error | none`. Incomplete REST evidence never reports `success`.
- `enrichment_status` is recorded explicitly on every `would_hold` event: `"resolved"`, `"partial"`, `"no_id"`, `"lookup_failed"`, or `"not_applicable"`.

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
