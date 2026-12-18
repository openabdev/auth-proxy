//! Shared GitHub REST/GraphQL enrichment for dry-run `would_hold` audit records and Phase 3
//! informed approval cards.
//!
//! Security invariant (F4 Option A): enrichment requests use ONLY the proxy-owned read-only
//! credential configured on the route (`enrichment_token_file`). Caller `Authorization` headers
//! are NEVER used or forwarded for enrichment.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ap_core::config::Route;
use ap_core::github::{
    classify_card_base, format_body_excerpt, format_diff_stat, CiState, GitHubCard,
};
use http::header;

use super::PtApp;
use crate::forward;

const ENRICH_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CHECK_RUN_PAGES: usize = 10;

/// Maximum number of concurrent background dry-run enrichment lookups.
pub(crate) const MAX_CONCURRENT_ENRICHMENTS: usize = 4;

/// Maximum upstream response body size read for any single enrichment call (1 MiB).
pub(crate) const MAX_ENRICHMENT_BODY_BYTES: usize = 1024 * 1024;

/// Removes an in-flight enrichment key on drop (normal completion, timeout, cancellation, or panic).
pub(super) struct InflightGuard {
    inflight: Arc<Mutex<HashSet<(String, String)>>>,
    key: (String, String),
}

impl InflightGuard {
    pub(super) fn new(
        inflight: Arc<Mutex<HashSet<(String, String)>>>,
        key: (String, String),
    ) -> Self {
        Self { inflight, key }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.inflight.lock() {
            set.remove(&self.key);
        }
    }
}

/// Read an upstream enrichment response body up to `max_bytes`. Returns `None` if reading
/// fails or the body exceeds `max_bytes`.
async fn read_bounded_body(mut resp: reqwest::Response, max_bytes: usize) -> Option<Vec<u8>> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return None;
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
}

/// Build a GitHub enrichment request with standard headers and the proxy-owned credential.
fn enrichment_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    enrichment_auth: &http::HeaderValue,
) -> reqwest::RequestBuilder {
    client
        .request(method, url)
        .header(header::AUTHORIZATION, enrichment_auth.clone())
        .header(header::USER_AGENT, "oab-sentinel-enrichment")
        .header(header::ACCEPT, "application/vnd.github+json")
}

/// Resolve a pagination `Link: rel="next"` URL only if it is relative or matches the configured
/// route upstream's exact origin (scheme, case-insensitive host, and effective port via
/// `port_or_known_default`), preventing `Authorization` leakage to foreign hosts or ports.
fn resolve_next_check_runs_url(route: &Route, raw_next: &str) -> Option<String> {
    if raw_next.starts_with('/') {
        return Some(forward::upstream_url(route, raw_next));
    }
    let base_url = reqwest::Url::parse(&forward::upstream_url(route, "")).ok()?;
    let next_url = reqwest::Url::parse(raw_next).ok()?;
    if next_url.scheme().eq_ignore_ascii_case(base_url.scheme())
        && next_url
            .host_str()
            .zip(base_url.host_str())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && next_url.port_or_known_default() == base_url.port_or_known_default()
    {
        Some(next_url.to_string())
    } else {
        None
    }
}

/// Enrich a [`GitHubCard`] using only the route's proxy-owned `enrichment_token_file`.
pub(super) async fn enrich_card(
    app: &PtApp,
    route: &Route,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> GitHubCard {
    let mut card = classify_card_base(method, path, body);
    let wants_enrich = matches!(
        card.action_class.as_str(),
        "github.pull_request.merge"
            | "github.pull_request.update"
            | "github.issue.update"
            | "github.graphql.mutation"
    ) && (card.pull_request_id.is_some()
        || (card.org_repo.is_some() && (card.pr_number.is_some() || card.issue_number.is_some())));

    if !wants_enrich {
        return card;
    }

    let Some(enrichment_auth) = app.enrichment_tokens.get(&route.name).cloned() else {
        return card;
    };

    card.enrichment_status = "lookup_failed".to_string();

    if let Some(pr_id) = card.pull_request_id.clone() {
        enrich_graphql_node(&app.client, route, &enrichment_auth, &pr_id, &mut card).await;
        return card;
    }

    let Some(org_repo) = card.org_repo.clone() else {
        return card;
    };

    if card.action_class == "github.issue.update" {
        if let Some(issue_num) = card.issue_number {
            enrich_rest_issue(
                &app.client,
                route,
                &enrichment_auth,
                &org_repo,
                issue_num,
                &mut card,
            )
            .await;
        }
        return card;
    }

    if let Some(pr_number) = card.pr_number {
        let include_ci = card.action_class == "github.pull_request.merge";
        enrich_rest_pr(
            &app.client,
            route,
            &enrichment_auth,
            &org_repo,
            pr_number,
            include_ci,
            &mut card,
        )
        .await;
    }

    card
}

/// Revalidate the live PR head SHA for a held merge card using only the route's proxy-owned
/// read-only credential. Returns `None` if the credential is absent, the request fails, or the
/// response does not contain a head SHA (callers must fail closed).
pub(super) async fn fetch_current_head_sha(
    app: &PtApp,
    route: &Route,
    card: &GitHubCard,
) -> Option<String> {
    let enrichment_auth = app.enrichment_tokens.get(&route.name)?;
    if let Some(pr_id) = card.pull_request_id.as_deref() {
        let gql_url = forward::upstream_url(route, "/graphql");
        let query = serde_json::json!({
            "query": "query($id: ID!) { node(id: $id) { ... on PullRequest { headRefOid commits(last: 1) { nodes { commit { oid } } } } } }",
            "variables": { "id": pr_id }
        });
        let req = enrichment_request(
            &app.client,
            reqwest::Method::POST,
            &gql_url,
            enrichment_auth,
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(query.to_string());
        let resp = tokio::time::timeout(ENRICH_TIMEOUT, req.send())
            .await
            .ok()?
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let bytes = tokio::time::timeout(
            ENRICH_TIMEOUT,
            read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES),
        )
        .await
        .ok()??;
        let val = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
        let node = val.get("data")?.get("node")?;
        return node
            .get("headRefOid")
            .and_then(|v| v.as_str())
            .or_else(|| {
                node.get("commits")
                    .and_then(|c| c.get("nodes"))
                    .and_then(|n| n.get(0))
                    .and_then(|n| n.get("commit"))
                    .and_then(|c| c.get("oid"))
                    .and_then(|v| v.as_str())
            })
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }

    let (org_repo, pr_number) = (card.org_repo.as_deref()?, card.pr_number?);
    let pr_url = forward::upstream_url(route, &format!("/repos/{org_repo}/pulls/{pr_number}"));
    let req = enrichment_request(&app.client, reqwest::Method::GET, &pr_url, enrichment_auth);
    let resp = tokio::time::timeout(ENRICH_TIMEOUT, req.send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = tokio::time::timeout(
        ENRICH_TIMEOUT,
        read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES),
    )
    .await
    .ok()??;
    let pr_json = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    pr_json
        .get("head")
        .and_then(|h| h.get("sha"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

async fn enrich_graphql_node(
    client: &reqwest::Client,
    route: &Route,
    enrichment_auth: &http::HeaderValue,
    pr_id: &str,
    card: &mut GitHubCard,
) {
    let gql_url = forward::upstream_url(route, "/graphql");
    let _ = tokio::time::timeout(ENRICH_TIMEOUT, async {
        let query = serde_json::json!({
            "query": "query($id: ID!) { node(id: $id) { ... on PullRequest { number title body headRefOid additions deletions changedFiles author { login } repository { nameWithOwner } commits(last: 1) { nodes { commit { oid statusCheckRollup { state } } } } } } }",
            "variables": { "id": pr_id }
        });
        let req = enrichment_request(client, reqwest::Method::POST, &gql_url, enrichment_auth)
            .header(header::CONTENT_TYPE, "application/json")
            .body(query.to_string());
        let Ok(resp) = req.send().await else {
            return;
        };
        if !resp.status().is_success() {
            return;
        }
        let Some(bytes) = read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES).await else {
            return;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return;
        };
        let Some(node) = val.get("data").and_then(|d| d.get("node")) else {
            return;
        };
        if node.is_null() {
            return;
        }
        card.org_repo = node
            .get("repository")
            .and_then(|r| r.get("nameWithOwner"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        card.pr_number = node.get("number").and_then(|v| v.as_u64());
        card.pr_title = node.get("title").and_then(|v| v.as_str()).map(str::to_string);
        card.pr_author = node
            .get("author")
            .and_then(|a| a.get("login"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        card.head_sha = node
            .get("headRefOid")
            .and_then(|v| v.as_str())
            .or_else(|| {
                node.get("commits")
                    .and_then(|c| c.get("nodes"))
                    .and_then(|n| n.get(0))
                    .and_then(|n| n.get("commit"))
                    .and_then(|c| c.get("oid"))
                    .and_then(|v| v.as_str())
            })
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        card.diff_stat = format_diff_stat(
            node.get("changedFiles").and_then(|v| v.as_u64()),
            node.get("additions").and_then(|v| v.as_u64()),
            node.get("deletions").and_then(|v| v.as_u64()),
        );
        card.body_excerpt = format_body_excerpt(node.get("body").and_then(|v| v.as_str()));
        let rollup_state = node
            .get("commits")
            .and_then(|c| c.get("nodes"))
            .and_then(|n| n.get(0))
            .and_then(|n| n.get("commit"))
            .and_then(|c| c.get("statusCheckRollup"))
            .and_then(|s| s.get("state"))
            .and_then(|v| v.as_str());
        card.ci_state = Some(CiState::from_graphql_rollup(rollup_state));
        if card.org_repo.is_some() || card.pr_title.is_some() {
            card.enrichment_status = if matches!(card.ci_state, Some(CiState::None) | None) {
                "partial".to_string()
            } else {
                "resolved".to_string()
            };
        }
    })
    .await;
}

async fn enrich_rest_issue(
    client: &reqwest::Client,
    route: &Route,
    enrichment_auth: &http::HeaderValue,
    org_repo: &str,
    issue_number: u64,
    card: &mut GitHubCard,
) {
    let issue_url =
        forward::upstream_url(route, &format!("/repos/{org_repo}/issues/{issue_number}"));
    let _ = tokio::time::timeout(ENRICH_TIMEOUT, async {
        let req = enrichment_request(client, reqwest::Method::GET, &issue_url, enrichment_auth);
        let Ok(resp) = req.send().await else {
            return;
        };
        if !resp.status().is_success() {
            return;
        }
        let Some(bytes) = read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES).await else {
            return;
        };
        let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return;
        };
        card.pr_title = json
            .get("title")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        card.pr_author = json
            .get("user")
            .and_then(|u| u.get("login"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        card.body_excerpt = format_body_excerpt(json.get("body").and_then(|v| v.as_str()));
        if card.pr_title.is_some() || card.pr_author.is_some() {
            card.enrichment_status = "resolved".to_string();
        }
    })
    .await;
}

async fn enrich_rest_pr(
    client: &reqwest::Client,
    route: &Route,
    enrichment_auth: &http::HeaderValue,
    org_repo: &str,
    pr_number: u64,
    include_ci: bool,
    card: &mut GitHubCard,
) {
    let pr_url = forward::upstream_url(route, &format!("/repos/{org_repo}/pulls/{pr_number}"));
    let _ = tokio::time::timeout(ENRICH_TIMEOUT, async {
        let req = enrichment_request(client, reqwest::Method::GET, &pr_url, enrichment_auth);
        let Ok(resp) = req.send().await else {
            return;
        };
        if !resp.status().is_success() {
            return;
        }
        let Some(pr_bytes) = read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES).await else {
            return;
        };
        let Ok(pr_json) = serde_json::from_slice::<serde_json::Value>(&pr_bytes) else {
            return;
        };
        card.pr_title = pr_json
            .get("title")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        card.pr_author = pr_json
            .get("user")
            .and_then(|u| u.get("login"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        card.head_sha = pr_json
            .get("head")
            .and_then(|h| h.get("sha"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        card.diff_stat = format_diff_stat(
            pr_json.get("changed_files").and_then(|v| v.as_u64()),
            pr_json.get("additions").and_then(|v| v.as_u64()),
            pr_json.get("deletions").and_then(|v| v.as_u64()),
        );
        card.body_excerpt = format_body_excerpt(pr_json.get("body").and_then(|v| v.as_str()));

        if include_ci {
            if let Some(sha) = card.head_sha.as_deref() {
                let status_url = forward::upstream_url(
                    route,
                    &format!("/repos/{org_repo}/commits/{sha}/status"),
                );
                let sreq =
                    enrichment_request(client, reqwest::Method::GET, &status_url, enrichment_auth);
                let status_json = match sreq.send().await {
                    Ok(sresp) if sresp.status().is_success() => {
                        read_bounded_body(sresp, MAX_ENRICHMENT_BODY_BYTES)
                            .await
                            .and_then(|b| serde_json::from_slice(&b).ok())
                    }
                    _ => None,
                };

                let mut next_url = Some(forward::upstream_url(
                    route,
                    &format!("/repos/{org_repo}/commits/{sha}/check-runs?per_page=100"),
                ));
                let mut all_runs: Vec<serde_json::Value> = Vec::new();
                let mut cr_ok = true;
                let mut truncated = false;
                let mut expected_total: Option<usize> = None;

                for page_idx in 0..MAX_CHECK_RUN_PAGES {
                    let Some(url) = next_url.take() else {
                        break;
                    };
                    let creq =
                        enrichment_request(client, reqwest::Method::GET, &url, enrichment_auth);
                    let Ok(cresp) = creq.send().await else {
                        cr_ok = false;
                        truncated = true;
                        break;
                    };
                    if !cresp.status().is_success() {
                        cr_ok = false;
                        truncated = true;
                        break;
                    }
                    let link_next = cresp
                        .headers()
                        .get(header::LINK)
                        .and_then(|v| v.to_str().ok())
                        .and_then(CiState::parse_next_link);
                    let Some(cbytes) = read_bounded_body(cresp, MAX_ENRICHMENT_BODY_BYTES).await
                    else {
                        cr_ok = false;
                        truncated = true;
                        break;
                    };
                    let Ok(cjson) = serde_json::from_slice::<serde_json::Value>(&cbytes) else {
                        cr_ok = false;
                        truncated = true;
                        break;
                    };
                    if let Some(tc) = cjson.get("total_count").and_then(|v| v.as_u64()) {
                        expected_total = Some(tc as usize);
                    }
                    if let Some(runs) = cjson.get("check_runs").and_then(|r| r.as_array()) {
                        all_runs.extend(runs.iter().cloned());
                    } else {
                        cr_ok = false;
                        truncated = true;
                        break;
                    }
                    if let Some(raw_next) = link_next {
                        if page_idx + 1 >= MAX_CHECK_RUN_PAGES {
                            truncated = true;
                            break;
                        }
                        if let Some(resolved) = resolve_next_check_runs_url(route, &raw_next) {
                            next_url = Some(resolved);
                        } else {
                            truncated = true;
                            break;
                        }
                    }
                }
                if expected_total.is_some_and(|tc| tc > all_runs.len()) {
                    truncated = true;
                }

                card.ci_state = Some(CiState::from_rest_checks_paginated(
                    status_json.as_ref(),
                    if cr_ok { Some(&all_runs) } else { None },
                    truncated,
                ));
            }
        }

        if card.pr_title.is_some() || card.pr_author.is_some() {
            card.enrichment_status =
                if include_ci && matches!(card.ci_state, Some(CiState::None) | None) {
                    "partial".to_string()
                } else {
                    "resolved".to_string()
                };
        }
    })
    .await;
}
