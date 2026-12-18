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
# Optional proxy-owned read-only token file (mode 0600) for PR enrichment:
# enrichment_token_file = "/etc/ap/github-readonly-token"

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

## Enrichment & Credential Scope (F4 Option A)

- Caller `Authorization` headers are **never** used or forwarded for PR enrichment.
- To enable background PR metadata & CI enrichment (`pr_title`, `pr_author`, `ci_state`), configure `enrichment_token_file` on the `[[route]]` block pointing to a mode-`0600` regular file owned by the proxy service user:

  ```bash
  sudo install -m 0600 -o ap-proxy -g ap-proxy /dev/null /etc/ap/github-readonly-token
  # Write a fine-grained GitHub PAT (read-only: Metadata, Pull requests, Commit statuses, Checks).
  # `read -rs` disables echo and keeps the token out of shell history; bash's builtin `printf`
  # never spawns a subprocess or exposes the token in `/proc/<pid>/cmdline`.
  sudo bash -c 'umask 077; IFS= read -rs -p "GitHub PAT: " tok; printf "\n" >&2; printf "%s\n" "$tok" > /etc/ap/github-readonly-token; unset tok'
  ```

  Then uncomment `enrichment_token_file = "/etc/ap/github-readonly-token"` on `[[route]]` and restart `ap-proxy`.

- **Token file requirements, rotation, and expiry**:
  - **File type, mode, and owner**: The file must be a regular file (symlinks and special files such as FIFOs are rejected at open time with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`), mode `0600` (refused if any group/other permission bits are set), owned by the `ap-proxy` service user (`ap-proxy:ap-proxy`).
  - **Read once at startup & rotation**: `enrichment_token_file` is read **once at startup** — editing the file has no effect on a running `ap-proxy` process. To rotate the token, write the new token to a staging file in the same directory with mode `0600` and owner `ap-proxy:ap-proxy`, atomically replace the target (`mv`), and restart `ap-proxy`.
  - **Expiry / revocation**: If the proxy-owned token expires or is revoked, upstream enrichment lookups receive `401`/`403` and emit `enrichment_status = "lookup_failed"` on `would_hold` audit events. Dry-run request forwarding is unaffected, and Sentinel **never** falls back to the caller's `Authorization` header.
- Explicit `enrichment_status` values:
  - `"resolved"`: PR metadata and CI status were fetched using the proxy-owned credential.
  - `"partial"`: PR metadata was fetched, but CI status is `none` or unavailable.
  - `"no_credential"`: no `enrichment_token_file` is configured on the route.
  - `"no_id"`: no PR identifier is present (e.g. a GraphQL `mergePullRequest` payload without `pullRequestId`).
  - `"lookup_failed"`: the proxy-owned credential lacked access (e.g. 401/403) or upstream failed/timed out.
  - `"not_applicable"`: non-merge holds.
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
