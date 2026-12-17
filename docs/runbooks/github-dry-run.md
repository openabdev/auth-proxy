# GitHub Route Dry-Run (Phase 2)

## Configuration

Enable `dry_run = true` on the `github` passthrough route to evaluate holds (default profile: `merge = hold`, everything else `allow`) and emit `would_hold` audit events without blocking traffic:

```toml
[[route]]
name = "github"
host = "api.github.com"
mode = "passthrough"
dry_run = true

[[grant]]
identity = "muse"
route = "github"
methods = ["GET", "POST", "PATCH", "DELETE"]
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

## Dry-Run Exit-Criteria Audit Query

Query the `ap-proxy` JSONL audit stream with `jq`:

```bash
# List all would_hold events with PR context
jq -c 'select(.event == "would_hold") | {route, method, path, action_class, org_repo, pr_number, pr_title, pr_author, ci_state}' /var/log/ap-proxy/audit.jsonl

# Summary counts (allow vs would_hold by action_class)
jq -s '{
  total_allow: ([.[] | select(.decision == "allow")] | length),
  total_would_hold: ([.[] | select(.event == "would_hold")] | length),
  by_action_class: (group_by(.action_class // "allow") | map({key: (.[0].action_class // "allow"), value: length}) | from_entries)
}' /var/log/ap-proxy/audit.jsonl
```
