//! GitHub API action classification and metadata extraction for dry-run audit events.
//!
//! Uses structural path parsing for REST endpoints and `graphql_parser` AST inspection for
//! GraphQL mutations (matching Phase 1 classification without string-matching bypasses).

use graphql_parser::query::{parse_query, Definition, OperationDefinition, Selection};

/// Classified GitHub action metadata extracted from a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubAction {
    pub action_class: String,
    pub org_repo: Option<String>,
    pub pr_number: Option<u64>,
}

/// Classify a GitHub API request into an action class, optional `owner/repo`, and optional PR
/// number.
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
            };
        }
    }

    // Optional PR number extraction for /repos/{owner}/{repo}/pulls/{n}(/...)
    let pr_number = if segs.len() >= 5 && segs[0] == "repos" && segs[3] == "pulls" {
        parse_pr_number(segs[4])
    } else {
        None
    };

    // If a body was inspected and could not be parsed as valid JSON, tag as classification_error.
    if let Some(bytes) = body {
        if serde_json::from_slice::<serde_json::Value>(bytes).is_err() {
            return GitHubAction {
                action_class: "github.classification_error".to_string(),
                org_repo,
                pr_number,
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
    }
}

fn parse_pr_number(seg: &str) -> Option<u64> {
    if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
        seg.parse::<u64>().ok()
    } else {
        None
    }
}

fn classify_graphql_request(body: Option<&[u8]>) -> GitHubAction {
    let Some(bytes) = body else {
        return GitHubAction {
            action_class: "github.classification_error".to_string(),
            org_repo: None,
            pr_number: None,
        };
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return GitHubAction {
            action_class: "github.classification_error".to_string(),
            org_repo: None,
            pr_number: None,
        };
    };
    let Some(query_str) = val.get("query").and_then(|q| q.as_str()) else {
        return GitHubAction {
            action_class: "github.classification_error".to_string(),
            org_repo: None,
            pr_number: None,
        };
    };
    let Ok(doc) = parse_query::<&str>(query_str) else {
        return GitHubAction {
            action_class: "github.classification_error".to_string(),
            org_repo: None,
            pr_number: None,
        };
    };
    let mut ops = doc.definitions.iter().filter_map(|d| match d {
        Definition::Operation(op) => Some(op),
        Definition::Fragment(_) => None,
    });
    let Some(op) = ops.next() else {
        return GitHubAction {
            action_class: "github.classification_error".to_string(),
            org_repo: None,
            pr_number: None,
        };
    };
    if ops.next().is_some() {
        return GitHubAction {
            action_class: "github.classification_error".to_string(),
            org_repo: None,
            pr_number: None,
        };
    }
    match op {
        OperationDefinition::Mutation(m) => {
            let mut fields = Vec::new();
            for sel in &m.selection_set.items {
                match sel {
                    Selection::Field(f) => fields.push(f.name),
                    Selection::FragmentSpread(_) | Selection::InlineFragment(_) => {
                        return GitHubAction {
                            action_class: "github.classification_error".to_string(),
                            org_repo: None,
                            pr_number: None,
                        };
                    }
                }
            }
            let action_class = if fields.contains(&"mergePullRequest") {
                "github.pull_request.merge".to_string()
            } else {
                "github.graphql.mutation".to_string()
            };
            GitHubAction {
                action_class,
                org_repo: None,
                pr_number: None,
            }
        }
        OperationDefinition::Query(_) | OperationDefinition::SelectionSet(_) => GitHubAction {
            action_class: "github.graphql.query".to_string(),
            org_repo: None,
            pr_number: None,
        },
        OperationDefinition::Subscription(_) => GitHubAction {
            action_class: "github.classification_error".to_string(),
            org_repo: None,
            pr_number: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rest_merge_classification_and_structural_guards() {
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
            }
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
    fn graphql_merge_classification_uses_ast_not_string_match() {
        // Aliased mergePullRequest with misleading operationName
        let aliased = br#"{"operationName":"GetViewer","query":"mutation GetViewer { harmless: mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }"}"#;
        assert_eq!(
            classify_request("POST", "/graphql", Some(aliased)).action_class,
            "github.pull_request.merge"
        );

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
