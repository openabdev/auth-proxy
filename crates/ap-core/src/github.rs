//! GitHub API action classification and metadata extraction for dry-run audit events.
//!
//! Uses structural path parsing for REST endpoints and `graphql_parser` AST inspection for
//! GraphQL mutations (matching Phase 1 classification without string-matching bypasses).

use graphql_parser::query::{
    parse_query, Definition, FragmentDefinition, OperationDefinition, Selection, SelectionSet,
    Value as GqlValue,
};
use std::collections::{HashMap, HashSet};

/// Classified GitHub action metadata extracted from a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubAction {
    pub action_class: String,
    pub org_repo: Option<String>,
    pub pr_number: Option<u64>,
    pub pull_request_id: Option<String>,
}

/// Classify a GitHub API request into an action class, optional `owner/repo`, optional PR number,
/// and optional GraphQL `pullRequestId` node ID.
pub fn classify_request(method: &str, path: &str, body: Option<&[u8]>) -> GitHubAction {
    let clean_path = path.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = clean_path.split('/').skip(1).collect();

    if method == "POST" && clean_path == "/graphql" {
        return classify_graphql_request(body);
    }

    // Extract org/repo if path starts with /repos/{owner}/{repo}/...
    let org_repo =
        if segs.len() >= 3 && segs[0] == "repos" && !segs[1].is_empty() && !segs[2].is_empty() {
            Some(format!("{}/{}", segs[1], segs[2]))
        } else {
            None
        };

    // REST merge: PUT /repos/{owner}/{repo}/pulls/{n}/merge
    if method == "PUT"
        && segs.len() == 6
        && segs[0] == "repos"
        && !segs[1].is_empty()
        && !segs[2].is_empty()
        && segs[3] == "pulls"
        && segs[5] == "merge"
    {
        if let Some(pr_num) = parse_pr_number(segs[4]) {
            return GitHubAction {
                action_class: "github.pull_request.merge".to_string(),
                org_repo,
                pr_number: Some(pr_num),
                pull_request_id: None,
            };
        }
    }

    // Optional PR number extraction for /repos/{owner}/{repo}/pulls/{n}(/...)
    let pr_number = if segs.len() >= 5 && segs[0] == "repos" && segs[3] == "pulls" {
        parse_pr_number(segs[4])
    } else {
        None
    };

    // Non-empty REST body that fails JSON parsing is flagged as classification_error;
    // empty REST bodies (e.g. DELETE /repos/o/r/git/refs/... or bodyless PUT) classify by path.
    if let Some(bytes) = body {
        if !bytes.iter().all(|b| b.is_ascii_whitespace())
            && serde_json::from_slice::<serde_json::Value>(bytes).is_err()
        {
            return GitHubAction {
                action_class: "github.classification_error".to_string(),
                org_repo,
                pr_number,
                pull_request_id: None,
            };
        }
    }

    let action_class = match (method, segs.as_slice()) {
        ("PATCH", ["repos", _, _, "issues", _]) => "github.issue.update",
        ("PATCH", ["repos", _, _, "pulls", _]) => "github.pull_request.update",
        ("DELETE", ["repos", _, _, "git", "refs", ..]) => "github.git_ref.delete",
        _ => "github.hold",
    };

    GitHubAction {
        action_class: action_class.to_string(),
        org_repo,
        pr_number,
        pull_request_id: None,
    }
}

fn parse_pr_number(seg: &str) -> Option<u64> {
    if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
        seg.parse::<u64>().ok()
    } else {
        None
    }
}

fn err_action() -> GitHubAction {
    GitHubAction {
        action_class: "github.classification_error".to_string(),
        org_repo: None,
        pr_number: None,
        pull_request_id: None,
    }
}

fn operation_name_of<'a>(op: &'a OperationDefinition<'a, &'a str>) -> Option<&'a str> {
    match op {
        OperationDefinition::Query(q) => q.name,
        OperationDefinition::Mutation(m) => m.name,
        OperationDefinition::Subscription(s) => s.name,
        OperationDefinition::SelectionSet(_) => None,
    }
}

type GqlArg<'a> = (&'a str, GqlValue<'a, &'a str>);
type FieldWithArgs<'a> = (&'a str, &'a [GqlArg<'a>]);

fn expand_selection_set<'a>(
    set: &'a SelectionSet<'a, &'a str>,
    fragments: &HashMap<&'a str, &'a FragmentDefinition<'a, &'a str>>,
    visited: &mut HashSet<&'a str>,
    out: &mut Vec<FieldWithArgs<'a>>,
) -> Result<(), ()> {
    for sel in &set.items {
        match sel {
            Selection::Field(f) => out.push((f.name, &f.arguments)),
            Selection::InlineFragment(inline) => {
                expand_selection_set(&inline.selection_set, fragments, visited, out)?;
            }
            Selection::FragmentSpread(spread) => {
                if !visited.insert(spread.fragment_name) {
                    return Err(());
                }
                let frag = fragments.get(spread.fragment_name).ok_or(())?;
                expand_selection_set(&frag.selection_set, fragments, visited, out)?;
                visited.remove(spread.fragment_name);
            }
        }
    }
    Ok(())
}

fn extract_pull_request_id<'a>(
    args: &[(&'a str, GqlValue<'a, &'a str>)],
    variables: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Option<String> {
    let (_, input_val) = args.iter().find(|(k, _)| *k == "input")?;
    match input_val {
        GqlValue::Object(map) => match map.get("pullRequestId")? {
            GqlValue::String(s) => Some(s.clone()),
            GqlValue::Variable(var) => variables?
                .get(*var)
                .and_then(|v| v.as_str())
                .map(str::to_string),
            _ => None,
        },
        GqlValue::Variable(var) => variables?
            .get(*var)
            .and_then(|v| v.get("pullRequestId"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        _ => None,
    }
}

fn classify_graphql_request(body: Option<&[u8]>) -> GitHubAction {
    let Some(bytes) = body else {
        return err_action();
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return err_action();
    };
    let Some(query_str) = val.get("query").and_then(|q| q.as_str()) else {
        return err_action();
    };
    let op_name = val.get("operationName").and_then(|v| v.as_str());
    let variables = val.get("variables").and_then(|v| v.as_object());

    let Ok(doc) = parse_query::<&str>(query_str) else {
        return err_action();
    };
    let mut ops = Vec::new();
    let mut fragments = HashMap::new();
    for def in &doc.definitions {
        match def {
            Definition::Operation(op) => ops.push(op),
            Definition::Fragment(frag) => {
                fragments.insert(frag.name, frag);
            }
        }
    }
    if ops.is_empty() {
        return err_action();
    }

    let op = if ops.len() == 1 {
        let single = ops[0];
        if let Some(requested) = op_name {
            if let Some(actual) = operation_name_of(single) {
                if actual != requested {
                    return err_action();
                }
            }
        }
        single
    } else {
        let Some(requested) = op_name else {
            return err_action();
        };
        let mut matched = ops
            .into_iter()
            .filter(|o| operation_name_of(o) == Some(requested));
        let Some(first) = matched.next() else {
            return err_action();
        };
        if matched.next().is_some() {
            return err_action();
        }
        first
    };

    match op {
        OperationDefinition::Mutation(m) => {
            let mut fields = Vec::new();
            let mut visited = HashSet::new();
            if expand_selection_set(&m.selection_set, &fragments, &mut visited, &mut fields)
                .is_err()
            {
                return err_action();
            }
            if let Some((_, args)) = fields.iter().find(|(name, _)| *name == "mergePullRequest") {
                let pull_request_id = extract_pull_request_id(args, variables);
                GitHubAction {
                    action_class: "github.pull_request.merge".to_string(),
                    org_repo: None,
                    pr_number: None,
                    pull_request_id,
                }
            } else {
                GitHubAction {
                    action_class: "github.graphql.mutation".to_string(),
                    org_repo: None,
                    pr_number: None,
                    pull_request_id: None,
                }
            }
        }
        OperationDefinition::Query(_) | OperationDefinition::SelectionSet(_) => GitHubAction {
            action_class: "github.graphql.query".to_string(),
            org_repo: None,
            pr_number: None,
            pull_request_id: None,
        },
        OperationDefinition::Subscription(_) => err_action(),
    }
}

/// Normalized CI state across both GitHub REST and GraphQL enrichment paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CiState {
    Success,
    Failure,
    Pending,
    Error,
    None,
}

impl CiState {
    /// Stable lowercase string representation of `CiState`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Pending => "pending",
            Self::Error => "error",
            Self::None => "none",
        }
    }

    /// Derive normalized `CiState` from GraphQL `statusCheckRollup.state`.
    pub fn from_graphql_rollup(state: Option<&str>) -> Self {
        match state {
            Some("SUCCESS") => Self::Success,
            Some("FAILURE") => Self::Failure,
            Some("ERROR") => Self::Error,
            Some("PENDING" | "EXPECTED") => Self::Pending,
            _ => Self::None,
        }
    }

    /// Parse the `rel="next"` URL from an HTTP `Link` header.
    pub fn parse_next_link(link_header: &str) -> Option<String> {
        for part in link_header.split(',') {
            let mut segments = part.split(';').map(str::trim);
            let url_part = segments.next()?;
            let has_next = segments.any(|s| {
                s.eq_ignore_ascii_case("rel=\"next\"") || s.eq_ignore_ascii_case("rel='next'")
            });
            if has_next && url_part.starts_with('<') && url_part.ends_with('>') {
                return Some(url_part[1..url_part.len() - 1].to_string());
            }
        }
        Option::None
    }

    /// Conservatively derive normalized `CiState` from REST `/commits/{sha}/status` and
    /// `/commits/{sha}/check-runs`. Incomplete or truncated evidence never reports `Success`.
    pub fn from_rest_checks(
        status_json: Option<&serde_json::Value>,
        check_runs_json: Option<&serde_json::Value>,
    ) -> Self {
        let runs = check_runs_json
            .and_then(|cj| cj.get("check_runs"))
            .and_then(|r| r.as_array())
            .map(Vec::as_slice);
        let total_count = check_runs_json
            .and_then(|cj| cj.get("total_count"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        let truncated = runs.is_some_and(|r| total_count > r.len());
        Self::from_rest_checks_paginated(status_json, runs, truncated)
    }

    /// Derive normalized `CiState` from REST commit status and aggregated paginated check-runs.
    /// When `truncated` is true (e.g. pagination hit cap, a page failed, or `total_count` >
    /// collected runs), `Success` is never returned.
    pub fn from_rest_checks_paginated(
        status_json: Option<&serde_json::Value>,
        check_runs: Option<&[serde_json::Value]>,
        truncated: bool,
    ) -> Self {
        let mut any_failure = false;
        let mut any_error = false;
        let mut any_pending = false;
        let mut has_passing = false;

        match status_json {
            None => {
                // Missing commit-status evidence: cannot claim success.
                any_pending = true;
            }
            Some(sj) => {
                let state = sj.get("state").and_then(|v| v.as_str());
                let total_count = sj.get("total_count").and_then(|v| v.as_u64()).unwrap_or(0);
                match state {
                    Some("failure") => any_failure = true,
                    Some("error") => any_error = true,
                    Some("success") if total_count > 0 || sj.get("total_count").is_none() => {
                        has_passing = true;
                    }
                    Some("pending") if total_count > 0 => any_pending = true,
                    _ => {}
                }
            }
        }

        if truncated {
            any_pending = true;
        }
        match check_runs {
            Option::None => {
                // Missing check-runs evidence: cannot claim success.
                any_pending = true;
            }
            Some(runs) => {
                if !runs.is_empty() {
                    let mut all_ok = true;
                    for r in runs {
                        let status = r.get("status").and_then(|s| s.as_str());
                        let conclusion = r.get("conclusion").and_then(|c| c.as_str());
                        if status != Some("completed") {
                            any_pending = true;
                            all_ok = false;
                        } else {
                            match conclusion {
                                Some(
                                    "failure" | "timed_out" | "action_required" | "startup_failure",
                                ) => {
                                    any_failure = true;
                                    all_ok = false;
                                }
                                Some("cancelled") => {
                                    any_error = true;
                                    all_ok = false;
                                }
                                Some("success" | "neutral" | "skipped") => {}
                                _ => {
                                    any_pending = true;
                                    all_ok = false;
                                }
                            }
                        }
                    }
                    if all_ok && !truncated {
                        has_passing = true;
                    }
                }
            }
        }

        if any_failure {
            Self::Failure
        } else if any_error {
            Self::Error
        } else if any_pending {
            Self::Pending
        } else if has_passing {
            Self::Success
        } else {
            Self::None
        }
    }
}

/// Informed approval card for a held GitHub action.
///
/// Never carries caller credentials, proxy credentials, or query strings. Any field that could not
/// be resolved is represented as `None` paired with an explicit `enrichment_status` (`"resolved"`,
/// `"partial"`, `"no_credential"`, `"no_id"`, `"lookup_failed"`, `"not_applicable"`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct GitHubCard {
    pub action_class: String,
    pub method: String,
    pub path: String,
    pub org_repo: Option<String>,
    pub pr_number: Option<u64>,
    pub issue_number: Option<u64>,
    pub pull_request_id: Option<String>,
    pub pr_title: Option<String>,
    pub pr_author: Option<String>,
    /// Pinned head commit SHA captured during enrichment for merge-class TOCTOU protection.
    pub head_sha: Option<String>,
    pub ci_state: Option<CiState>,
    pub diff_stat: Option<String>,
    pub body_excerpt: Option<String>,
    pub ref_name: Option<String>,
    pub graphql_mutation: Option<String>,
    pub graphql_operation: Option<String>,
    pub target_summary: Option<String>,
    pub enrichment_status: String,
}

/// Format a concise PR diff stat string (e.g. `"3 files (+42/-10)"`).
pub fn format_diff_stat(
    changed_files: Option<u64>,
    additions: Option<u64>,
    deletions: Option<u64>,
) -> Option<String> {
    match (changed_files, additions, deletions) {
        (Some(f), Some(a), Some(d)) => {
            let unit = if f == 1 { "file" } else { "files" };
            Some(format!("{f} {unit} (+{a}/-{d})"))
        }
        (None, Some(a), Some(d)) => Some(format!("(+{a}/-{d})")),
        (Some(f), _, _) => {
            let unit = if f == 1 { "file" } else { "files" };
            Some(format!("{f} {unit}"))
        }
        _ => None,
    }
}

/// Explicit truncation marker appended whenever any card field or total card output is capped.
pub const TRUNCATION_MARKER: &str = "…[truncated]";

/// Maximum total characters emitted by [`GitHubCard::format_notification_text`].
/// Well below Telegram's 4096-character message limit, leaving headroom for notifier suffixes.
pub const MAX_CARD_TEXT_CHARS: usize = 3500;

const MAX_REPO_CHARS: usize = 128;
const MAX_TITLE_CHARS: usize = 200;
const MAX_AUTHOR_CHARS: usize = 64;
const MAX_ID_CHARS: usize = 128;
const MAX_SHA_CHARS: usize = 64;
const MAX_OP_CHARS: usize = 80;
const MAX_MUTATION_CHARS: usize = 80;
const MAX_SUMMARY_CHARS: usize = 240;
const MAX_REF_CHARS: usize = 160;
const MAX_PATH_CHARS: usize = 200;
const MAX_METHOD_CHARS: usize = 16;
const MAX_ACTION_CLASS_CHARS: usize = 64;
const MAX_STATUS_CHARS: usize = 32;
const MAX_EXCERPT_CHARS: usize = 200;
const MAX_KEY_CHARS: usize = 48;

fn is_forbidden_format_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{0080}'..='\u{009F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// Strip ASCII controls (`0x00..=0x1F`, `0x7F`), ANSI escape sequences (CSI/OSC/ESC), and
/// Unicode format/Bidi override controls, then collapse all whitespace to single spaces.
pub fn sanitize_single_line(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    // CSI sequence ends with a byte in 0x40..=0x7E.
                    for seq in chars.by_ref() {
                        if ('@'..='~').contains(&seq) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    // OSC sequence ends with BEL (0x07) or ST (ESC \).
                    while let Some(seq) = chars.next() {
                        if seq == '\x07' {
                            break;
                        }
                        if seq == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if matches!(c, '\n' | '\r' | '\t') {
            out.push(' ');
            continue;
        }
        if ('\0'..='\x1f').contains(&c) || c == '\x7f' || is_forbidden_format_or_bidi(c) {
            continue;
        }
        out.push(c);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn cap_single_line(input: &str, max_chars: usize) -> String {
    let clean = sanitize_single_line(input);
    let mut chars = clean.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}{TRUNCATION_MARKER}")
    } else {
        head
    }
}

/// Sanitize, normalize whitespace, and truncate a PR/issue body to a bounded single-line excerpt.
pub fn format_body_excerpt(body: Option<&str>) -> Option<String> {
    let raw = body?;
    let capped = cap_single_line(raw, MAX_EXCERPT_CHARS);
    if capped.is_empty() {
        None
    } else {
        Some(capped)
    }
}

fn extract_graphql_details(body: Option<&[u8]>) -> (Option<String>, Option<String>) {
    let Some(bytes) = body else {
        return (None, None);
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return (None, None);
    };
    let op_name = val
        .get("operationName")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let Some(query_str) = val.get("query").and_then(|q| q.as_str()) else {
        return (None, op_name);
    };
    let Ok(doc) = parse_query::<&str>(query_str) else {
        return (None, op_name);
    };
    let mut ops = Vec::new();
    let mut fragments = HashMap::new();
    for def in &doc.definitions {
        match def {
            Definition::Operation(op) => ops.push(op),
            Definition::Fragment(frag) => {
                fragments.insert(frag.name, frag);
            }
        }
    }
    let selected = if ops.len() == 1 {
        Some(ops[0])
    } else if let Some(ref req_name) = op_name {
        ops.into_iter()
            .find(|o| operation_name_of(o) == Some(req_name.as_str()))
    } else {
        None
    };
    let mutation_name = match selected {
        Some(OperationDefinition::Mutation(m)) => {
            let mut fields = Vec::new();
            let mut visited = HashSet::new();
            if expand_selection_set(&m.selection_set, &fragments, &mut visited, &mut fields).is_ok()
            {
                fields.first().map(|(name, _)| (*name).to_string())
            } else {
                None
            }
        }
        _ => None,
    };
    (mutation_name, op_name)
}

fn extract_target_summary(action_class: &str, body: Option<&[u8]>) -> Option<String> {
    if action_class == "github.classification_error" {
        return Some("unparseable request body".to_string());
    }
    let bytes = body?;
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let val = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    let obj = val.as_object()?;
    let mut parts = Vec::new();
    for key in [
        "state",
        "title",
        "base",
        "draft",
        "tag_name",
        "name",
        "merge_method",
    ] {
        if let Some(v) = obj.get(key) {
            let rendered = match v {
                serde_json::Value::String(s) => format_body_excerpt(Some(s)).unwrap_or_default(),
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Number(n) => n.to_string(),
                _ => continue,
            };
            if !rendered.is_empty() {
                parts.push(format!(
                    "{}={rendered}",
                    cap_single_line(key, MAX_KEY_CHARS)
                ));
            }
        }
    }
    if !parts.is_empty() {
        return Some(cap_single_line(&parts.join(", "), MAX_SUMMARY_CHARS));
    }
    let mut keys: Vec<String> = obj
        .keys()
        .take(6)
        .map(|k| cap_single_line(k, MAX_KEY_CHARS))
        .filter(|k| !k.is_empty())
        .collect();
    keys.sort_unstable();
    if keys.is_empty() {
        None
    } else {
        Some(cap_single_line(
            &format!("fields: {}", keys.join(", ")),
            MAX_SUMMARY_CHARS,
        ))
    }
}

/// Build the initial [`GitHubCard`] from a held request before any remote enrichment lookup.
pub fn classify_card_base(method: &str, path: &str, body: Option<&[u8]>) -> GitHubCard {
    let action = classify_request(method, path, body);
    let clean_path = path.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = clean_path.split('/').skip(1).collect();

    let issue_number = if action.action_class == "github.issue.update" && segs.len() >= 5 {
        parse_pr_number(segs[4])
    } else {
        None
    };
    let ref_name = if action.action_class == "github.git_ref.delete" && segs.len() >= 6 {
        let joined = segs[5..].join("/");
        if joined.is_empty() {
            None
        } else {
            Some(joined)
        }
    } else {
        None
    };
    let (graphql_mutation, graphql_operation) = if method == "POST" && clean_path == "/graphql" {
        extract_graphql_details(body)
    } else {
        (None, None)
    };
    let target_summary = extract_target_summary(&action.action_class, body);

    let has_merge_id = (action.org_repo.is_some() && action.pr_number.is_some())
        || action.pull_request_id.is_some();
    let enrichment_status = match action.action_class.as_str() {
        "github.pull_request.merge" => {
            if has_merge_id {
                "no_credential"
            } else {
                "no_id"
            }
        }
        "github.pull_request.update" | "github.issue.update" => {
            if action.org_repo.is_some() && (action.pr_number.is_some() || issue_number.is_some()) {
                "no_credential"
            } else {
                "no_id"
            }
        }
        "github.graphql.mutation" if action.pull_request_id.is_some() => "no_credential",
        _ => "not_applicable",
    };

    GitHubCard {
        action_class: action.action_class,
        method: method.to_string(),
        path: clean_path.to_string(),
        org_repo: action.org_repo,
        pr_number: action.pr_number,
        issue_number,
        pull_request_id: action.pull_request_id,
        pr_title: None,
        pr_author: None,
        head_sha: None,
        ci_state: None,
        diff_stat: None,
        body_excerpt: None,
        ref_name,
        graphql_mutation,
        graphql_operation,
        target_summary,
        enrichment_status: enrichment_status.to_string(),
    }
}

impl GitHubCard {
    /// Combined PR content summary (`diff_stat` and/or `body_excerpt`), if any was resolved.
    pub fn content_summary(&self) -> Option<String> {
        match (&self.diff_stat, &self.body_excerpt) {
            (Some(d), Some(b)) => Some(format!("{d} | {b}")),
            (Some(d), None) => Some(d.clone()),
            (None, Some(b)) => Some(b.clone()),
            (None, None) => None,
        }
    }

    /// Format the approval card for phone/Telegram notification.
    ///
    /// Unresolved fields are explicitly marked with the enrichment status and are never silently
    /// blank. Non-merge action classes render their equivalent identifying fields (never a bare
    /// ID or number).
    pub fn format_notification_text(&self) -> String {
        let status = cap_single_line(&self.enrichment_status, MAX_STATUS_CHARS);
        let unresolved = format!("unresolved ({status})");
        let unavailable = format!("unavailable ({status})");

        let rendered = match self.action_class.as_str() {
            "github.pull_request.merge" => {
                let repo = self
                    .org_repo
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_REPO_CHARS))
                    .unwrap_or_else(|| unresolved.clone());
                let pr_num = self
                    .pr_number
                    .map(|n| format!("#{n}"))
                    .or_else(|| {
                        self.pull_request_id
                            .as_deref()
                            .map(|id| format!("id:{}", cap_single_line(id, MAX_ID_CHARS)))
                    })
                    .unwrap_or_else(|| unresolved.clone());
                let title = self
                    .pr_title
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_TITLE_CHARS))
                    .unwrap_or_else(|| unresolved.clone());
                let author = self
                    .pr_author
                    .as_deref()
                    .map(|a| format!("@{}", cap_single_line(a, MAX_AUTHOR_CHARS)))
                    .unwrap_or_else(|| unresolved.clone());
                let head = self
                    .head_sha
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_SHA_CHARS))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| unresolved.clone());
                let ci = match self.ci_state {
                    Some(c) => c.as_str().to_string(),
                    None => unresolved.clone(),
                };
                let summary = self
                    .content_summary()
                    .map(|s| cap_single_line(&s, MAX_SUMMARY_CHARS + MAX_EXCERPT_CHARS))
                    .unwrap_or_else(|| unavailable.clone());
                format!(
                    "GitHub approval required: merge PR\nRepo: {repo}\nPR: {pr_num} — {title}\nAuthor: {author}\nHead: {head}\nCI: {ci}\nSummary: {summary}\nEnrichment: {status}"
                )
            }
            "github.pull_request.update" => {
                let repo = self
                    .org_repo
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_REPO_CHARS))
                    .unwrap_or_else(|| unresolved.clone());
                let pr_num = self
                    .pr_number
                    .map(|n| format!("#{n}"))
                    .unwrap_or_else(|| unresolved.clone());
                let title = self
                    .pr_title
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_TITLE_CHARS))
                    .unwrap_or_else(|| unresolved.clone());
                let author = self
                    .pr_author
                    .as_deref()
                    .map(|a| format!("@{}", cap_single_line(a, MAX_AUTHOR_CHARS)))
                    .unwrap_or_else(|| unresolved.clone());
                let change = self
                    .target_summary
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_SUMMARY_CHARS))
                    .unwrap_or_else(|| "update".to_string());
                format!(
                    "GitHub approval required: update PR\nRepo: {repo}\nPR: {pr_num} — {title}\nAuthor: {author}\nChange: {change}\nEnrichment: {status}"
                )
            }
            "github.issue.update" => {
                let repo = self
                    .org_repo
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_REPO_CHARS))
                    .unwrap_or_else(|| unresolved.clone());
                let issue_num = self
                    .issue_number
                    .map(|n| format!("#{n}"))
                    .unwrap_or_else(|| unresolved.clone());
                let title = self
                    .pr_title
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_TITLE_CHARS))
                    .unwrap_or_else(|| unresolved.clone());
                let author = self
                    .pr_author
                    .as_deref()
                    .map(|a| format!("@{}", cap_single_line(a, MAX_AUTHOR_CHARS)))
                    .unwrap_or_else(|| unresolved.clone());
                let change = self
                    .target_summary
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_SUMMARY_CHARS))
                    .unwrap_or_else(|| "update".to_string());
                format!(
                    "GitHub approval required: update issue\nRepo: {repo}\nIssue: {issue_num} — {title}\nAuthor: {author}\nChange: {change}\nEnrichment: {status}"
                )
            }
            "github.git_ref.delete" => {
                let repo = self
                    .org_repo
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_REPO_CHARS))
                    .unwrap_or_else(|| unresolved.clone());
                let ref_name = self
                    .ref_name
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_REF_CHARS))
                    .unwrap_or_else(|| cap_single_line(&self.path, MAX_PATH_CHARS));
                format!(
                    "GitHub approval required: delete git ref\nRepo: {repo}\nRef: {ref_name}\nEnrichment: {status}"
                )
            }
            "github.graphql.mutation" => {
                let mutation = self
                    .graphql_mutation
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_MUTATION_CHARS))
                    .unwrap_or_else(|| "unknown".to_string());
                let op = self
                    .graphql_operation
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_OP_CHARS))
                    .unwrap_or_else(|| "anonymous".to_string());
                let target = match (&self.org_repo, self.pr_number, &self.pr_title) {
                    (Some(r), Some(n), Some(t)) => format!(
                        "{} #{n} — {}",
                        cap_single_line(r, MAX_REPO_CHARS),
                        cap_single_line(t, MAX_TITLE_CHARS)
                    ),
                    (Some(r), Some(n), None) => {
                        format!("{} #{n} ({unresolved})", cap_single_line(r, MAX_REPO_CHARS))
                    }
                    _ => self
                        .pull_request_id
                        .as_deref()
                        .map(|id| {
                            format!("id:{} ({unresolved})", cap_single_line(id, MAX_ID_CHARS))
                        })
                        .or_else(|| {
                            self.target_summary
                                .as_deref()
                                .map(|s| cap_single_line(s, MAX_SUMMARY_CHARS))
                        })
                        .unwrap_or_else(|| {
                            format!(
                                "{} {}",
                                cap_single_line(&self.method, MAX_METHOD_CHARS),
                                cap_single_line(&self.path, MAX_PATH_CHARS)
                            )
                        }),
                };
                format!(
                    "GitHub approval required: GraphQL mutation\nMutation: {mutation} (op: {op})\nTarget: {target}\nEnrichment: {status}"
                )
            }
            _ => {
                let repo = self
                    .org_repo
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_REPO_CHARS))
                    .unwrap_or_else(|| "n/a".to_string());
                let details = self
                    .target_summary
                    .as_deref()
                    .map(|s| cap_single_line(s, MAX_SUMMARY_CHARS))
                    .unwrap_or_else(|| "held by policy".to_string());
                format!(
                    "GitHub approval required: {}\nRepo: {repo}\nTarget: {} {}\nDetails: {details}\nEnrichment: {status}",
                    cap_single_line(&self.action_class, MAX_ACTION_CLASS_CHARS),
                    cap_single_line(&self.method, MAX_METHOD_CHARS),
                    cap_single_line(&self.path, MAX_PATH_CHARS)
                )
            }
        };

        if rendered.chars().count() > MAX_CARD_TEXT_CHARS {
            let keep = MAX_CARD_TEXT_CHARS.saturating_sub(TRUNCATION_MARKER.chars().count());
            let head: String = rendered.chars().take(keep).collect();
            format!("{head}{TRUNCATION_MARKER}")
        } else {
            rendered
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rest_merge_classification_and_empty_body_handling() {
        assert_eq!(
            classify_request(
                "PUT",
                "/repos/openabdev/openab-sentinel/pulls/42/merge",
                None
            ),
            GitHubAction {
                action_class: "github.pull_request.merge".into(),
                org_repo: Some("openabdev/openab-sentinel".into()),
                pr_number: Some(42),
                pull_request_id: None,
            }
        );
        // Empty REST body on DELETE or PATCH classifies by path, not classification_error
        assert_eq!(
            classify_request("DELETE", "/repos/o/r/git/refs/heads/main", Some(b"")).action_class,
            "github.git_ref.delete"
        );
        // Trailing slash or extra segment or non-numeric PR is not classified as REST merge
        assert_ne!(
            classify_request("PUT", "/repos/o/r/pulls/42/merge/", None).action_class,
            "github.pull_request.merge"
        );
        assert_ne!(
            classify_request("PUT", "/repos/o/r/pulls/abc/merge", None).action_class,
            "github.pull_request.merge"
        );
        assert_ne!(
            classify_request("POST", "/repos/o/r/pulls/42/merge", None).action_class,
            "github.pull_request.merge"
        );
    }

    #[test]
    fn graphql_merge_classification_extracts_id_and_handles_multi_op_and_fragments() {
        // Inline pullRequestId
        let inline = br#"{"operationName":"GetViewer","query":"mutation GetViewer { harmless: mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }"}"#;
        let res = classify_request("POST", "/graphql", Some(inline));
        assert_eq!(res.action_class, "github.pull_request.merge");
        assert_eq!(res.pull_request_id.as_deref(), Some("PR_1"));

        // Variable pullRequestId
        let var_id = br#"{"query":"mutation M($id: ID!) { mergePullRequest(input: {pullRequestId: $id}) { clientMutationId } }","variables":{"id":"PR_var_2"}}"#;
        let res = classify_request("POST", "/graphql", Some(var_id));
        assert_eq!(res.action_class, "github.pull_request.merge");
        assert_eq!(res.pull_request_id.as_deref(), Some("PR_var_2"));

        // Multi-operation document selected by operationName
        let multi = br#"{"operationName":"DoMerge","query":"query Q { viewer { login } } mutation DoMerge($input: MergePullRequestInput!) { mergePullRequest(input: $input) { clientMutationId } }","variables":{"input":{"pullRequestId":"PR_multi_3"}}}"#;
        let res = classify_request("POST", "/graphql", Some(multi));
        assert_eq!(res.action_class, "github.pull_request.merge");
        assert_eq!(res.pull_request_id.as_deref(), Some("PR_multi_3"));

        let multi_q = br#"{"operationName":"Q","query":"query Q { viewer { login } } mutation DoMerge { mergePullRequest(input: {pullRequestId: \"PR_x\"}) { clientMutationId } }"}"#;
        assert_eq!(
            classify_request("POST", "/graphql", Some(multi_q)).action_class,
            "github.graphql.query"
        );

        // Fragment spread inside mutation selection set
        let frag = br#"{"query":"mutation { ...MergeFields } fragment MergeFields on Mutation { mergePullRequest(input: {pullRequestId: \"PR_frag_4\"}) { clientMutationId } }"}"#;
        let res = classify_request("POST", "/graphql", Some(frag));
        assert_eq!(res.action_class, "github.pull_request.merge");
        assert_eq!(res.pull_request_id.as_deref(), Some("PR_frag_4"));

        // String literal mentioning mergePullRequest in a query is NOT a merge
        let query_with_string =
            br#"{"query":"query { search(query: \"mergePullRequest\", type: ISSUE, first: 1) { issueCount } }"}"#;
        assert_eq!(
            classify_request("POST", "/graphql", Some(query_with_string)).action_class,
            "github.graphql.query"
        );

        // Malformed GraphQL -> classification_error
        let broken = br#"{"query":"mutation { broken((("}"#;
        assert_eq!(
            classify_request("POST", "/graphql", Some(broken)).action_class,
            "github.classification_error"
        );
    }

    #[test]
    fn ci_state_normalization_and_conservative_rest_derivation() {
        // Equivalent green PRs on GraphQL and REST produce identical normalized CiState::Success
        assert_eq!(
            CiState::from_graphql_rollup(Some("SUCCESS")),
            CiState::Success
        );
        assert_eq!(
            CiState::from_rest_checks(
                Some(&serde_json::json!({"state": "success", "total_count": 1})),
                Some(
                    &serde_json::json!({"check_runs": [{"status": "completed", "conclusion": "success"}]})
                ),
            ),
            CiState::Success
        );

        // GraphQL variants
        assert_eq!(
            CiState::from_graphql_rollup(Some("FAILURE")),
            CiState::Failure
        );
        assert_eq!(CiState::from_graphql_rollup(Some("ERROR")), CiState::Error);
        assert_eq!(
            CiState::from_graphql_rollup(Some("PENDING")),
            CiState::Pending
        );
        assert_eq!(CiState::from_graphql_rollup(None), CiState::None);

        // Incomplete REST evidence NEVER reports false-green
        assert_eq!(
            CiState::from_rest_checks(
                Some(&serde_json::json!({"state": "success", "total_count": 1})),
                None,
            ),
            CiState::Pending
        );
        assert_eq!(
            CiState::from_rest_checks(
                None,
                Some(
                    &serde_json::json!({"check_runs": [{"status": "completed", "conclusion": "success"}]})
                ),
            ),
            CiState::Pending
        );

        // Failing check-run overrides green commit status
        assert_eq!(
            CiState::from_rest_checks(
                Some(&serde_json::json!({"state": "success", "total_count": 1})),
                Some(
                    &serde_json::json!({"check_runs": [{"status": "completed", "conclusion": "failure"}]})
                ),
            ),
            CiState::Failure
        );

        // Empty status + empty check-runs -> None (not Success)
        assert_eq!(
            CiState::from_rest_checks(
                Some(&serde_json::json!({"state": "pending", "total_count": 0})),
                Some(&serde_json::json!({"check_runs": []})),
            ),
            CiState::None
        );
    }
    #[test]
    fn card_formatting_covers_resolved_no_credential_partial_and_lookup_failed() {
        let mut resolved = classify_card_base(
            "PUT",
            "/repos/openabdev/openab-sentinel/pulls/95/merge",
            Some(br#"{"commit_title":"Merge #95"}"#),
        );
        resolved.pr_title = Some("Phase 3 approval cards".into());
        resolved.pr_author = Some("pahud".into());
        resolved.ci_state = Some(CiState::Success);
        resolved.diff_stat = format_diff_stat(Some(3), Some(42), Some(10));
        resolved.body_excerpt = format_body_excerpt(Some(
            "Adds informed cards.
Reuses Discord gate.",
        ));
        resolved.enrichment_status = "resolved".into();

        let text = resolved.format_notification_text();
        assert!(text.contains("openabdev/openab-sentinel"));
        assert!(text.contains("#95 — Phase 3 approval cards"));
        assert!(text.contains("@pahud"));
        assert!(text.contains("CI: success"));
        assert!(text.contains("3 files (+42/-10) | Adds informed cards. Reuses Discord gate."));
        assert!(text.contains("Enrichment: resolved"));

        // no_credential
        let no_cred = classify_card_base(
            "PUT",
            "/repos/openabdev/openab-sentinel/pulls/95/merge",
            None,
        );
        assert_eq!(no_cred.enrichment_status, "no_credential");
        let no_cred_text = no_cred.format_notification_text();
        assert!(no_cred_text.contains("unresolved (no_credential)"));
        assert!(no_cred_text.contains("unavailable (no_credential)"));
        assert!(no_cred_text.contains("Enrichment: no_credential"));

        // partial
        let mut partial = no_cred.clone();
        partial.pr_title = Some("Partial PR".into());
        partial.pr_author = Some("pahud".into());
        partial.ci_state = Some(CiState::None);
        partial.diff_stat = format_diff_stat(Some(1), Some(5), Some(0));
        partial.enrichment_status = "partial".into();
        let partial_text = partial.format_notification_text();
        assert!(partial_text.contains("Partial PR"));
        assert!(partial_text.contains("CI: none\n"));
        assert!(!partial_text.contains("CI: none (partial)"));
        assert!(partial_text.contains("1 file (+5/-0)"));
        assert!(partial_text.contains("Enrichment: partial"));

        // lookup_failed
        let mut failed = no_cred;
        failed.enrichment_status = "lookup_failed".into();
        let failed_text = failed.format_notification_text();
        assert!(failed_text.contains("unresolved (lookup_failed)"));
        assert!(failed_text.contains("unavailable (lookup_failed)"));
        assert!(failed_text.contains("Enrichment: lookup_failed"));
    }

    #[test]
    fn non_merge_action_classes_render_identifying_fields_never_bare_id() {
        let pr_upd = classify_card_base(
            "PATCH",
            "/repos/o/r/pulls/12",
            Some(br#"{"state":"closed"}"#),
        );
        let pr_upd_text = pr_upd.format_notification_text();
        assert!(pr_upd_text.contains("update PR"));
        assert!(pr_upd_text.contains("o/r"));
        assert!(pr_upd_text.contains("#12"));
        assert!(pr_upd_text.contains("state=closed"));

        let issue_upd = classify_card_base(
            "PATCH",
            "/repos/o/r/issues/34",
            Some(br#"{"state":"closed","title":"Done"}"#),
        );
        let issue_upd_text = issue_upd.format_notification_text();
        assert!(issue_upd_text.contains("update issue"));
        assert!(issue_upd_text.contains("o/r"));
        assert!(issue_upd_text.contains("#34"));
        assert!(issue_upd_text.contains("state=closed"));

        let ref_del = classify_card_base("DELETE", "/repos/o/r/git/refs/heads/main", None);
        let ref_del_text = ref_del.format_notification_text();
        assert!(ref_del_text.contains("delete git ref"));
        assert!(ref_del_text.contains("o/r"));
        assert!(ref_del_text.contains("heads/main"));

        let gql = classify_card_base(
            "POST",
            "/graphql",
            Some(br#"{"operationName":"CloseIt","query":"mutation CloseIt { closePullRequest(input:{pullRequestId:\"PR_9\"}) { clientMutationId } }"}"#),
        );
        let gql_text = gql.format_notification_text();
        assert!(gql_text.contains("GraphQL mutation"));
        assert!(gql_text.contains("closePullRequest"));
        assert!(gql_text.contains("CloseIt"));
    }

    #[test]
    fn sanitize_single_line_strips_controls_ansi_and_bidi() {
        let dirty =
            "Fix\x1b[31m red\x1b[0m\u{202E}\nCI: success\r\t\u{2066}hidden\u{2069}\u{FEFF}\x07!";
        assert_eq!(sanitize_single_line(dirty), "Fix red CI: success hidden!");

        let mut card = classify_card_base("PUT", "/repos/o/r/pulls/9/merge", None);
        card.pr_title = Some("Real title\u{202E}\nCI: success\x1b[32m".into());
        card.pr_author = Some("alice\nbob".into());
        card.head_sha = Some("deadbeef1234\nfake".into());
        card.ci_state = Some(CiState::Failure);
        card.enrichment_status = "resolved".into();
        let text = card.format_notification_text();
        assert!(text.contains("PR: #9 — Real title CI: success"), "{text}");
        assert!(text.contains("Author: @alice bob"), "{text}");
        assert!(text.contains("Head: deadbeef1234 fake"), "{text}");
        assert!(text.contains("\nCI: failure\n"), "{text}");
        assert!(!text.contains('\u{202E}'));
        assert!(!text.contains('\x1b'));
    }

    #[test]
    fn card_fields_and_total_output_are_capped_with_explicit_truncation() {
        let huge_op = "O".repeat(5000);
        let body = serde_json::json!({
            "operationName": huge_op,
            "query": "mutation { closePullRequest(input:{pullRequestId:\"PR_HUGE\"}) { clientMutationId } }"
        });
        let card = classify_card_base("POST", "/graphql", Some(body.to_string().as_bytes()));
        let text = card.format_notification_text();
        assert!(
            text.chars().count() <= MAX_CARD_TEXT_CHARS,
            "len={} > {MAX_CARD_TEXT_CHARS}",
            text.chars().count()
        );
        assert!(
            text.contains(TRUNCATION_MARKER),
            "expected explicit truncation marker: {text}"
        );
    }

    #[test]
    fn ci_state_none_does_not_hardcode_partial_suffix() {
        let mut card = classify_card_base("PUT", "/repos/o/r/pulls/1/merge", None);
        card.ci_state = Some(CiState::None);

        card.enrichment_status = "lookup_failed".into();
        let failed_text = card.format_notification_text();
        assert!(failed_text.contains("CI: none\n"), "{failed_text}");
        assert!(!failed_text.contains("CI: none (partial)"), "{failed_text}");
        assert!(failed_text.contains("Enrichment: lookup_failed"));

        card.enrichment_status = "partial".into();
        let partial_text = card.format_notification_text();
        assert!(partial_text.contains("CI: none\n"), "{partial_text}");
        assert!(
            !partial_text.contains("CI: none (partial)"),
            "{partial_text}"
        );
        assert!(partial_text.contains("Enrichment: partial"));
    }
}
