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
}
