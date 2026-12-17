//! Immutable policy snapshot compiled from a validated config.
//!
//! The snapshot answers one question: may this identity make this request on this route?
//! Reloading is the caller's job (ap-proxy stats the file and swaps in a new snapshot).

use crate::config::{BodyOp, BodyPredicate, BodyValue, Config, Decision, Grant, Route};
use crate::error::Code;
use graphql_parser::query::{parse_query, Definition, OperationDefinition, Selection};
use std::collections::{BTreeMap, HashMap};

/// What a matching grant does with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Hold,
}

/// Whole-path segment match, or trailing `/**` prefix subtree match.
///
/// A `*` pattern segment matches exactly one non-empty path segment; every other segment must be
/// equal. A trailing `/**` matches one or more non-empty segments under that prefix (so a
/// trailing `/` still never matches directly, preserving `hold_shadow`).
fn pattern_matches(pattern: &str, path: &str) -> bool {
    let (Some(pat), Some(path)) = (pattern.strip_prefix('/'), path.strip_prefix('/')) else {
        return false;
    };
    let psegs: Vec<&str> = pat.split('/').collect();
    let ssegs: Vec<&str> = path.split('/').collect();
    if psegs.last() == Some(&"**") {
        let prefix = &psegs[..psegs.len() - 1];
        if ssegs.len() <= prefix.len() || ssegs.iter().any(|s| s.is_empty()) {
            return false;
        }
        return prefix
            .iter()
            .zip(ssegs.iter())
            .all(|(a, b)| *a == "*" || a == b);
    }
    psegs.len() == ssegs.len()
        && psegs
            .iter()
            .zip(ssegs.iter())
            .all(|(a, b)| !b.is_empty() && (*a == "*" || a == b))
}

/// True when some path that starts with `prefix` also matches `pattern`, or would match it
/// once a trailing `/` is dropped. Conservative: it answers yes whenever a doubt remains.
pub(crate) fn prefix_overlaps_pattern(prefix: &str, pattern: &str) -> bool {
    let (Some(pre), Some(pat)) = (prefix.strip_prefix('/'), pattern.strip_prefix('/')) else {
        return true;
    };
    let psegs: Vec<&str> = pat.split('/').collect();
    let segs: Vec<&str> = pre.split('/').collect();
    let (last, whole) = segs.split_last().expect("split yields one item");
    if psegs.last() == Some(&"**") {
        let p_prefix = &psegs[..psegs.len() - 1];
        for (i, s) in whole.iter().enumerate() {
            if i >= p_prefix.len() {
                return !s.is_empty();
            }
            if !((p_prefix[i] == "*" && !s.is_empty()) || p_prefix[i] == *s) {
                return false;
            }
        }
        if whole.len() < p_prefix.len() {
            let p = p_prefix[whole.len()];
            return p == "*" || p.starts_with(last);
        }
        return true;
    }
    for (i, s) in whole.iter().enumerate() {
        match psegs.get(i) {
            Some(&p) if p == "*" && !s.is_empty() || p == *s => {}
            _ => return false,
        }
    }
    match psegs.get(whole.len()) {
        Some(&p) => p == "*" || p.starts_with(last),
        // The prefix names every segment of the pattern and ends in `/`: the trailing-slash
        // spelling of a held resource.
        None => last.is_empty(),
    }
}

/// True when one path could match both patterns, trailing `/` ignored.
pub(crate) fn patterns_overlap(a: &str, b: &str) -> bool {
    let (Some(a), Some(b)) = (a.strip_prefix('/'), b.strip_prefix('/')) else {
        return true;
    };
    let trim = |s: &'_ str| -> (Vec<String>, bool) {
        let mut v: Vec<String> = s.split('/').map(str::to_string).collect();
        if v.len() > 1 && v.last().is_some_and(String::is_empty) {
            v.pop();
        }
        let wild = v.last().is_some_and(|last| last == "**");
        if wild {
            v.pop();
        }
        (v, wild)
    };
    let ((x, x_wild), (y, y_wild)) = (trim(a), trim(b));
    let seg_match = |p: &str, q: &str| p == q || p == "*" || q == "*";
    match (x_wild, y_wild) {
        (false, false) => x.len() == y.len() && x.iter().zip(&y).all(|(p, q)| seg_match(p, q)),
        (true, false) => y.len() > x.len() && x.iter().zip(&y).all(|(p, q)| seg_match(p, q)),
        (false, true) => x.len() > y.len() && x.iter().zip(&y).all(|(p, q)| seg_match(p, q)),
        (true, true) => x.iter().zip(&y).all(|(p, q)| seg_match(p, q)),
    }
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    routes: HashMap<String, Route>,
    grants: HashMap<String, Vec<Grant>>,
    /// Display-only channel labels. They take no part in routing, grants or approval.
    channel_labels: BTreeMap<String, String>,
}

impl Snapshot {
    /// Compile a snapshot. The config must already have passed `config::load`.
    pub fn from_config(cfg: &Config) -> Snapshot {
        let routes = cfg
            .routes
            .iter()
            .map(|r| (r.name.clone(), r.clone()))
            .collect();
        let mut grants: HashMap<String, Vec<Grant>> = HashMap::new();
        for g in &cfg.grants {
            grants
                .entry(g.identity.clone())
                .or_default()
                .push(g.clone());
        }
        let channel_labels = cfg
            .passthrough
            .as_ref()
            .map(|p| p.channel_labels.clone())
            .unwrap_or_default();
        Snapshot {
            routes,
            grants,
            channel_labels,
        }
    }

    /// The channel labels of the policy in force, for display only.
    pub fn channel_labels(&self) -> &BTreeMap<String, String> {
        &self.channel_labels
    }

    /// The route with this name, if the snapshot has one.
    pub fn route(&self, name: &str) -> Option<&Route> {
        self.routes.get(name)
    }

    /// True when any grant for `(identity, route, method, path)` requires body inspection
    /// (body predicates or GraphQL mutation classification). Used to preserve zero-copy streaming
    /// for all other requests.
    pub fn needs_body_inspection(
        &self,
        identity: &str,
        route: &str,
        method: &str,
        path: &str,
    ) -> bool {
        let Some(grants) = self.grants.get(identity) else {
            return false;
        };
        grants.iter().any(|g| {
            g.route == route
                && g.methods.iter().any(|m| m == method)
                && (!g.body_predicates.is_empty() || !g.graphql_mutations.is_empty())
                && (g.paths.iter().any(|p| path.starts_with(p.as_str()))
                    || g.path_patterns.iter().any(|p| pattern_matches(p, path)))
        })
    }

    /// Passthrough decision without body bytes (preserved for callers and tests without bodies).
    pub fn evaluate_verdict(
        &self,
        identity: &str,
        route: &str,
        method: &str,
        path: &str,
    ) -> Result<Verdict, Code> {
        self.evaluate_verdict_with_body(identity, route, method, path, None)
    }

    /// Passthrough decision with optional buffered request body for body-predicate and GraphQL
    /// AST classification. Any body/GraphQL parse or evaluation error fails closed to `Hold`.
    pub fn evaluate_verdict_with_body(
        &self,
        identity: &str,
        route: &str,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Verdict, Code> {
        let grants = match self.grants.get(identity) {
            Some(g) if !g.is_empty() => g,
            _ => return Err(Code::PolicyEmpty),
        };
        // Canonicalize `path` through upstream-equivalent transformations (percent-decode,
        // `;...` path-parameter stripping, trailing-slash normalization) before hold/classification
        // matching. Ambiguous encodings or param/encoded variants of a classified/hold candidate
        // fail closed to Hold; non-classified paths and plain trailing-slash `hold_shadow` remain
        // unaffected.
        let is_classified_or_hold = |g: &Grant| {
            g.route == route
                && g.methods.iter().any(|m| m == method)
                && (g.decision == Decision::Hold
                    || !g.body_predicates.is_empty()
                    || !g.graphql_mutations.is_empty())
        };
        match crate::canon::canonicalize_for_classified_match(path) {
            None => {
                if grants.iter().any(is_classified_or_hold) {
                    return Ok(Verdict::Hold);
                }
            }
            Some(c) if c.had_param_or_encoding => {
                let hits_classified_or_hold = grants.iter().any(|g| {
                    is_classified_or_hold(g)
                        && (g.paths.iter().any(|p| c.canonical.starts_with(p.as_str()))
                            || g.path_patterns
                                .iter()
                                .any(|p| pattern_matches(p, &c.canonical))
                            || g.paths.iter().any(|p| path.starts_with(p.as_str()))
                            || g.path_patterns.iter().any(|p| pattern_matches(p, path)))
                });
                if hits_classified_or_hold {
                    return Ok(Verdict::Hold);
                }
            }
            Some(_) => {}
        }
        let mut verdict = None;
        // The trailing-slash spelling of a held resource is the same resource. A hold pattern
        // matches whole paths only, so it never claims `/x/` and an allow prefix could carry it
        // unheld: it is denied instead, whatever allow grants say.
        let mut hold_shadow = false;
        for g in grants {
            if g.route != route || !g.methods.iter().any(|m| m == method) {
                continue;
            }
            if g.decision == Decision::Hold && path.len() > 1 {
                if let Some(bare) = path.strip_suffix('/') {
                    hold_shadow |= g.path_patterns.iter().any(|p| pattern_matches(p, bare));
                }
            }
            let hit = g.paths.iter().any(|p| path.starts_with(p.as_str()))
                || g.path_patterns.iter().any(|p| pattern_matches(p, path));
            if !hit {
                continue;
            }
            if !g.body_predicates.is_empty() {
                let Some(bytes) = body else {
                    return Ok(Verdict::Hold);
                };
                match eval_body_predicates(&g.body_predicates, bytes) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(()) => return Ok(Verdict::Hold),
                }
            }
            if !g.graphql_mutations.is_empty() {
                let Some(bytes) = body else {
                    return Ok(Verdict::Hold);
                };
                match eval_graphql_grant(g.decision, &g.graphql_mutations, bytes) {
                    GraphQlOutcome::Match => {}
                    GraphQlOutcome::NoMatch => continue,
                    GraphQlOutcome::FailClosedHold => return Ok(Verdict::Hold),
                }
            }
            match g.decision {
                Decision::Hold => return Ok(Verdict::Hold),
                Decision::Allow => verdict = Some(Verdict::Allow),
            }
        }
        if hold_shadow {
            return Err(Code::PolicyDenied);
        }
        verdict.ok_or(Code::PolicyDenied)
    }

    /// Decide whether `identity` may send `method` `path` to `route`.
    ///
    /// `path` is route-relative and already passed `canon::path_ambiguous`.
    /// `aws_targets` holds every `X-Amz-Target` value on the request. A grant that lists
    /// `aws_targets` needs exactly one value, and that value must be listed.
    ///
    /// Returns `policy_empty` when the identity has no grants at all, and `policy_denied`
    /// when it has grants but none matches.
    pub fn evaluate(
        &self,
        identity: &str,
        route: &str,
        method: &str,
        path: &str,
        aws_targets: &[&str],
    ) -> Result<(), Code> {
        let grants = match self.grants.get(identity) {
            Some(g) if !g.is_empty() => g,
            _ => return Err(Code::PolicyEmpty),
        };
        let matched = grants.iter().any(|g| {
            g.route == route
                && g.methods.iter().any(|m| m == method)
                && g.paths.iter().any(|p| path.starts_with(p.as_str()))
                && (g.aws_targets.is_empty()
                    || matches!(aws_targets, [t] if g.aws_targets.iter().any(|a| a == t)))
        });
        if matched {
            Ok(())
        } else {
            Err(Code::PolicyDenied)
        }
    }
}

/// Parse JSON while rejecting duplicate object keys at any nesting depth.
/// Returns `Err(())` on malformed JSON, duplicate keys, non-finite numbers, or trailing bytes.
fn parse_json_no_dup_keys(bytes: &[u8]) -> Result<serde_json::Value, ()> {
    use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct StrictValue;

    impl<'de> DeserializeSeed<'de> for StrictValue {
        type Value = serde_json::Value;

        fn deserialize<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for StrictValue {
        type Value = serde_json::Value;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON value without duplicate object keys")
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Bool(v))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Number(v.into()))
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Number(v.into()))
        }

        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
            serde_json::Number::from_f64(v)
                .map(serde_json::Value::Number)
                .ok_or_else(|| E::custom("non-finite float"))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(serde_json::Value::String(v.to_owned()))
        }

        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(serde_json::Value::String(v))
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut vec = Vec::new();
            while let Some(elem) = seq.next_element_seed(StrictValue)? {
                vec.push(elem);
            }
            Ok(serde_json::Value::Array(vec))
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map_access: A) -> Result<Self::Value, A::Error> {
            let mut map = serde_json::Map::new();
            while let Some(key) = map_access.next_key::<String>()? {
                if map.contains_key(&key) {
                    return Err(serde::de::Error::custom("duplicate JSON key"));
                }
                let val = map_access.next_value_seed(StrictValue)?;
                map.insert(key, val);
            }
            Ok(serde_json::Value::Object(map))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let val = StrictValue.deserialize(&mut de).map_err(|_| ())?;
    de.end().map_err(|_| ())?;
    Ok(val)
}

/// Evaluate all JSON-pointer predicates against `bytes`.
/// Returns `Err(())` on malformed JSON, duplicate keys, or non-scalar `eq` targets (caller must fail closed to `Hold`).
fn eval_body_predicates(preds: &[BodyPredicate], bytes: &[u8]) -> Result<bool, ()> {
    let doc = parse_json_no_dup_keys(bytes)?;
    for pred in preds {
        let resolved = doc.pointer(&pred.pointer);
        match pred.op {
            BodyOp::Exists => {
                if resolved.is_none() {
                    return Ok(false);
                }
            }
            BodyOp::Eq => {
                let expected = pred.value.as_ref().ok_or(())?;
                match resolved {
                    None => return Ok(false),
                    Some(actual) => {
                        if !body_value_eq(expected, actual)? {
                            return Ok(false);
                        }
                    }
                }
            }
        }
    }
    Ok(true)
}

fn body_value_eq(expected: &BodyValue, actual: &serde_json::Value) -> Result<bool, ()> {
    match (expected, actual) {
        (BodyValue::String(e), serde_json::Value::String(a)) => Ok(e == a),
        (BodyValue::Bool(e), serde_json::Value::Bool(a)) => Ok(e == a),
        (BodyValue::Int(e), serde_json::Value::Number(n)) => Ok(json_number_eq_int(n, *e)),
        (BodyValue::Float(e), serde_json::Value::Number(n)) => Ok(json_number_eq_float(n, *e)),
        (_, serde_json::Value::Array(_) | serde_json::Value::Object(_)) => Err(()),
        _ => Ok(false),
    }
}

fn json_number_eq_int(n: &serde_json::Number, expected: i64) -> bool {
    if let Some(a) = n.as_i64() {
        return a == expected;
    }
    if let Some(a) = n.as_u64() {
        return i128::from(a) == i128::from(expected);
    }
    if let Some(a) = n.as_f64() {
        // Match finite integral floats (e.g. `1.0`, `1e0`) that round-trip to `expected`.
        if a.is_finite() && a.fract() == 0.0 && a >= (i64::MIN as f64) && a < 9223372036854775808.0
        {
            let ai = a as i64;
            return ai == expected && (ai as f64) == a;
        }
    }
    false
}

fn json_number_eq_float(n: &serde_json::Number, expected: f64) -> bool {
    if !expected.is_finite() {
        return false;
    }
    if expected.fract() == 0.0 {
        if let Some(ai) = n.as_i64() {
            return (ai as f64) == expected && (expected as i64) == ai;
        }
        if let Some(au) = n.as_u64() {
            return (au as f64) == expected && (expected as u64) == au;
        }
    }
    n.as_f64() == Some(expected)
}

enum GraphQlOutcome {
    Match,
    NoMatch,
    FailClosedHold,
}

enum GraphQlOp<'a> {
    Query,
    Mutation(Vec<&'a str>),
}

/// Parse `{"query": "..."}` and classify by the AST root selection fields of a single operation.
/// Caller-supplied `operationName` is ignored. Any parse error, multiple operations, subscription,
/// or fragment spread at root fails closed.
fn classify_graphql<'a>(query_src: &'a str) -> Result<GraphQlOp<'a>, ()> {
    let doc = parse_query::<&str>(query_src).map_err(|_| ())?;
    let mut ops = doc.definitions.iter().filter_map(|d| match d {
        Definition::Operation(op) => Some(op),
        Definition::Fragment(_) => None,
    });
    let op = ops.next().ok_or(())?;
    if ops.next().is_some() {
        return Err(());
    }
    match op {
        OperationDefinition::Query(_) | OperationDefinition::SelectionSet(_) => {
            Ok(GraphQlOp::Query)
        }
        OperationDefinition::Subscription(_) => Err(()),
        OperationDefinition::Mutation(m) => {
            let mut fields = Vec::with_capacity(m.selection_set.items.len());
            for sel in &m.selection_set.items {
                match sel {
                    Selection::Field(f) => fields.push(f.name),
                    Selection::FragmentSpread(_) | Selection::InlineFragment(_) => {
                        return Err(());
                    }
                }
            }
            if fields.is_empty() {
                return Err(());
            }
            Ok(GraphQlOp::Mutation(fields))
        }
    }
}

fn eval_graphql_grant(decision: Decision, configured: &[String], bytes: &[u8]) -> GraphQlOutcome {
    let Ok(body) = parse_json_no_dup_keys(bytes) else {
        return GraphQlOutcome::FailClosedHold;
    };
    let Some(query_str) = body.get("query").and_then(|q| q.as_str()) else {
        return GraphQlOutcome::FailClosedHold;
    };
    let Ok(op) = classify_graphql(query_str) else {
        return GraphQlOutcome::FailClosedHold;
    };
    match op {
        GraphQlOp::Query => match decision {
            Decision::Hold => GraphQlOutcome::NoMatch,
            Decision::Allow => GraphQlOutcome::Match,
        },
        GraphQlOp::Mutation(fields) => match decision {
            Decision::Hold => {
                if fields.iter().any(|f| configured.iter().any(|c| c == f)) {
                    GraphQlOutcome::Match
                } else {
                    GraphQlOutcome::NoMatch
                }
            }
            Decision::Allow => {
                if fields.iter().all(|f| configured.iter().any(|c| c == f)) {
                    GraphQlOutcome::Match
                } else {
                    GraphQlOutcome::FailClosedHold
                }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{load, tests::base};

    const IDLE_KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const TARGET: &str = "AmazonCodeWhispererStreamingService.GenerateAssistantResponse";

    fn snapshot() -> Snapshot {
        // base() has one identity with a grant; add a second identity that has no grants.
        let text = base()
            + &format!("\n[[identity]]\nname = \"idle\"\ncaller_key_sha256 = \"{IDLE_KEY}\"\n");
        Snapshot::from_config(&load(&text).expect("valid"))
    }

    const ID: &str = "pty-team-a";
    const RT: &str = "kiro-krs";

    #[test]
    fn allows_matching_request() {
        assert_eq!(snapshot().evaluate(ID, RT, "POST", "/", &[TARGET]), Ok(()));
    }

    #[test]
    fn identity_without_grants_is_policy_empty() {
        assert_eq!(
            snapshot().evaluate("idle", RT, "POST", "/", &[TARGET]),
            Err(Code::PolicyEmpty)
        );
    }

    #[test]
    fn unknown_identity_is_policy_empty() {
        assert_eq!(
            snapshot().evaluate("nobody", RT, "POST", "/", &[TARGET]),
            Err(Code::PolicyEmpty)
        );
    }

    #[test]
    fn non_matching_method_is_denied() {
        assert_eq!(
            snapshot().evaluate(ID, RT, "GET", "/", &[TARGET]),
            Err(Code::PolicyDenied)
        );
    }

    #[test]
    fn route_without_grant_is_denied() {
        assert_eq!(
            snapshot().evaluate(ID, "kiro-cw", "POST", "/", &[TARGET]),
            Err(Code::PolicyDenied)
        );
    }

    #[test]
    fn non_matching_path_is_denied() {
        let text = base().replace("paths = [\"/\"]", "paths = [\"/v1/\"]");
        let s = Snapshot::from_config(&load(&text).unwrap());
        assert_eq!(
            s.evaluate(ID, RT, "POST", "/other", &[TARGET]),
            Err(Code::PolicyDenied)
        );
    }

    #[test]
    fn wrong_aws_target_is_denied() {
        assert_eq!(
            snapshot().evaluate(ID, RT, "POST", "/", &["Other.Op"]),
            Err(Code::PolicyDenied)
        );
    }

    #[test]
    fn missing_aws_target_is_denied_when_grant_lists_targets() {
        assert_eq!(
            snapshot().evaluate(ID, RT, "POST", "/", &[]),
            Err(Code::PolicyDenied)
        );
    }

    #[test]
    fn two_aws_target_values_are_denied() {
        assert_eq!(
            snapshot().evaluate(ID, RT, "POST", "/", &[TARGET, TARGET]),
            Err(Code::PolicyDenied)
        );
    }

    #[test]
    fn grant_without_aws_targets_ignores_the_header() {
        let text = base().replace(
            "aws_targets = [\"AmazonCodeWhispererStreamingService.GenerateAssistantResponse\"]\n",
            "",
        );
        let s = Snapshot::from_config(&load(&text).unwrap());
        assert_eq!(s.evaluate(ID, RT, "POST", "/", &[]), Ok(()));
        assert_eq!(
            s.evaluate(ID, RT, "POST", "/", &["Any.Op", "Two.Ops"]),
            Ok(())
        );
    }

    #[test]
    fn prefix_path_matches_only_below_the_prefix() {
        let text = base().replace("paths = [\"/\"]", "paths = [\"/v1/\"]");
        let s = Snapshot::from_config(&load(&text).unwrap());
        assert_eq!(
            s.evaluate(ID, RT, "POST", "/v1/messages", &[TARGET]),
            Ok(())
        );
        assert_eq!(
            s.evaluate(ID, RT, "POST", "/v10", &[TARGET]),
            Err(Code::PolicyDenied)
        );
    }

    fn pt(grants: &str) -> Snapshot {
        let text = format!(
            "version = 1\n[listen]\nproxy = \"127.0.0.1:8443\"\n[passthrough]\npublic_authority = \"gate.example.test\"\n[[identity]]\nname = \"muse\"\ncaller_key_sha256 = \"{IDLE_KEY}\"\n[[route]]\nname = \"discord\"\nhost = \"discord.com\"\nmode = \"passthrough\"\n{grants}"
        );
        Snapshot::from_config(&load(&text).expect("valid"))
    }

    const HOLD: &str = "[[grant]]\nidentity = \"muse\"\nroute = \"discord\"\ndecision = \"hold\"\nmethods = [\"POST\"]\npath_patterns = [\"/api/v10/channels/*/messages\"]\n";
    const ALLOW: &str = "[[grant]]\nidentity = \"muse\"\nroute = \"discord\"\nmethods = [\"GET\", \"POST\"]\npaths = [\"/api/v10/channels/\"]\n";

    #[test]
    fn verdict_hold_matches_whole_path_only() {
        let s = pt(HOLD);
        let v = |m, p| s.evaluate_verdict("muse", "discord", m, p);
        assert_eq!(v("POST", "/api/v10/channels/1/messages"), Ok(Verdict::Hold));
        assert_eq!(
            v("POST", "/api/v10/channels/1/messages/2/reactions"),
            Err(Code::PolicyDenied)
        );
        assert_eq!(
            v("POST", "/api/v10/channels/1/messages/"),
            Err(Code::PolicyDenied)
        );
        assert_eq!(
            v("POST", "/api/v10/channels//messages"),
            Err(Code::PolicyDenied)
        );
        assert_eq!(
            v("POST", "/api/v10/channels/1/2/messages"),
            Err(Code::PolicyDenied)
        );
        assert_eq!(
            v("GET", "/api/v10/channels/1/messages"),
            Err(Code::PolicyDenied)
        );
        assert_eq!(
            s.evaluate_verdict("muse", "other", "POST", "/api/v10/channels/1/messages"),
            Err(Code::PolicyDenied)
        );
        assert_eq!(
            s.evaluate_verdict("nobody", "discord", "POST", "/api/v10/channels/1/messages"),
            Err(Code::PolicyEmpty)
        );
    }

    /// A snapshot that skips the loader's overlap refusal, to test the engine on its own: the
    /// allow grant is loaded for GET, then widened to POST.
    fn pt_overlapping(grants: &str) -> Snapshot {
        let text = format!(
            "version = 1\n[listen]\nproxy = \"127.0.0.1:8443\"\n[passthrough]\npublic_authority = \"gate.example.test\"\n[[identity]]\nname = \"muse\"\ncaller_key_sha256 = \"{IDLE_KEY}\"\n[[route]]\nname = \"discord\"\nhost = \"discord.com\"\nmode = \"passthrough\"\n{grants}"
        );
        let mut cfg = load(&text).expect("valid");
        for g in &mut cfg.grants {
            if g.decision == Decision::Allow {
                g.methods.push("POST".into());
            }
        }
        Snapshot::from_config(&cfg)
    }

    #[test]
    fn verdict_hold_beats_allow_in_either_grant_order() {
        let path = "/api/v10/channels/1/messages";
        let allow_get = ALLOW.replace("[\"GET\", \"POST\"]", "[\"GET\"]");
        for text in [format!("{allow_get}{HOLD}"), format!("{HOLD}{allow_get}")] {
            let s = pt_overlapping(&text);
            // The allow grant now covers POST too: hold still wins, in either order.
            assert_eq!(
                s.evaluate_verdict("muse", "discord", "POST", path),
                Ok(Verdict::Hold)
            );
            assert_eq!(
                s.evaluate_verdict("muse", "discord", "GET", path),
                Ok(Verdict::Allow)
            );
            // The trailing-slash spelling is the same resource: never allowed unheld.
            assert_eq!(
                s.evaluate_verdict("muse", "discord", "POST", &format!("{path}/")),
                Err(Code::PolicyDenied)
            );
            assert_eq!(
                s.evaluate_verdict(
                    "muse",
                    "discord",
                    "POST",
                    "/api/v10/channels/1/messages/2/reactions"
                ),
                Ok(Verdict::Allow)
            );
        }
    }

    #[test]
    fn loader_refuses_an_allow_grant_that_overlaps_a_hold_pattern() {
        let try_load = |grants: &str| {
            let text = format!(
                "version = 1\n[listen]\nproxy = \"127.0.0.1:8443\"\n[passthrough]\npublic_authority = \"gate.example.test\"\n[[identity]]\nname = \"muse\"\ncaller_key_sha256 = \"{IDLE_KEY}\"\n[[route]]\nname = \"discord\"\nhost = \"discord.com\"\nmode = \"passthrough\"\n{grants}"
            );
            load(&text)
        };
        let allow = |methods: &str, key: &str, val: &str| {
            format!(
                "[[grant]]\nidentity = \"muse\"\nroute = \"discord\"\nmethods = {methods}\n{key} = [\"{val}\"]\n"
            )
        };
        // Overlapping: same method, prefix or pattern reaching the hold pattern, or its
        // trailing-slash spelling.
        for (key, val) in [
            ("paths", "/api/v10/channels/"),
            ("paths", "/"),
            ("paths", "/api"),
            ("paths", "/api/v10/channels/1/mess"),
            ("paths", "/api/v10/channels/1/messages"),
            ("paths", "/api/v10/channels/1/messages/"),
            ("path_patterns", "/api/v10/channels/*/messages"),
            ("path_patterns", "/api/v10/channels/7/*"),
            ("path_patterns", "/api/v10/*/*/messages"),
        ] {
            let err = try_load(&format!("{HOLD}{}", allow("[\"POST\"]", key, val)))
                .expect_err(&format!("{key} {val} must be refused"));
            assert!(err.to_string().contains("overlaps hold pattern"), "{err}");
        }
        // Disjoint: another method, another route prefix, a longer or different path.
        for (m, key, val) in [
            ("[\"GET\"]", "paths", "/api/v10/channels/"),
            ("[\"POST\"]", "paths", "/api/v10/guilds/"),
            ("[\"POST\"]", "paths", "/api/v10/channels/1/messages/2/"),
            ("[\"POST\"]", "paths", "/api/v11/"),
            ("[\"POST\"]", "path_patterns", "/api/v10/channels/*"),
            ("[\"POST\"]", "path_patterns", "/api/v10/channels/*/pins"),
        ] {
            try_load(&format!("{HOLD}{}", allow(m, key, val)))
                .unwrap_or_else(|e| panic!("{m} {key} {val} must load: {e}"));
        }
    }

    #[test]
    fn evaluate_ignores_path_patterns() {
        let s = pt(HOLD);
        assert_eq!(
            s.evaluate(
                "muse",
                "discord",
                "POST",
                "/api/v10/channels/1/messages",
                &[]
            ),
            Err(Code::PolicyDenied)
        );
    }

    #[test]
    fn route_lookup_returns_configured_route() {
        let s = snapshot();
        assert_eq!(s.route(RT).unwrap().host, "runtime.us-east-1.kiro.dev");
        assert!(s.route("missing").is_none());
    }

    #[test]
    fn trailing_double_star_matches_subtree_and_shadows_trailing_slash() {
        let cfg = crate::config::load(
            r#"
version = 1
[listen]
proxy = "127.0.0.1:8443"
[limits]
max_body_bytes = 65536
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "muse"
caller_key_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[[route]]
name = "github"
mode = "passthrough"
host = "api.github.com"
[[grant]]
identity = "muse"
route = "github"
methods = ["GET"]
paths = ["/repos/"]
[[grant]]
identity = "muse"
route = "github"
methods = ["DELETE"]
path_patterns = ["/repos/*/*/git/refs/**"]
decision = "hold"
"#,
        )
        .unwrap();
        let snap = Snapshot::from_config(&cfg);
        assert_eq!(
            snap.evaluate_verdict("muse", "github", "DELETE", "/repos/o/r/git/refs/heads/main"),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict("muse", "github", "DELETE", "/repos/o/r/git/refs/tags/v1"),
            Ok(Verdict::Hold)
        );
        // Exact prefix without child segment is not matched
        assert_eq!(
            snap.evaluate_verdict("muse", "github", "DELETE", "/repos/o/r/git/refs"),
            Err(Code::PolicyDenied)
        );
        // Trailing slash of a held path is denied by hold_shadow
        assert_eq!(
            snap.evaluate_verdict(
                "muse",
                "github",
                "DELETE",
                "/repos/o/r/git/refs/heads/main/"
            ),
            Err(Code::PolicyDenied)
        );
    }

    #[test]
    fn body_predicate_eq_exists_and_fail_closed_hold() {
        let cfg = crate::config::load(
            r#"
version = 1
[listen]
proxy = "127.0.0.1:8443"
[limits]
max_body_bytes = 65536
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "muse"
caller_key_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[[route]]
name = "github"
mode = "passthrough"
host = "api.github.com"
[[grant]]
identity = "muse"
route = "github"
methods = ["GET"]
paths = ["/repos/"]
[[grant]]
identity = "muse"
route = "github"
methods = ["PATCH"]
path_patterns = ["/repos/*/*/issues/*"]
decision = "allow"
[[grant]]
identity = "muse"
route = "github"
methods = ["PATCH"]
path_patterns = ["/repos/*/*/issues/*"]
decision = "hold"
body_predicates = [{ pointer = "/state", op = "eq", value = "closed" }]
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/repos/*/*/check"]
decision = "hold"
body_predicates = [{ pointer = "/force", op = "exists" }]
"#,
        )
        .unwrap();
        let snap = Snapshot::from_config(&cfg);

        // No body inspection needed for GET /repos/o/r/issues/1
        assert!(!snap.needs_body_inspection("muse", "github", "GET", "/repos/o/r/issues/1"));
        assert!(snap.needs_body_inspection("muse", "github", "PATCH", "/repos/o/r/issues/1"));

        // Non-closing PATCH -> Allow
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PATCH",
                "/repos/o/r/issues/1",
                Some(br#"{"title":"fix typo"}"#),
            ),
            Ok(Verdict::Allow)
        );
        // Closing PATCH -> Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PATCH",
                "/repos/o/r/issues/1",
                Some(br#"{"state":"closed"}"#),
            ),
            Ok(Verdict::Hold)
        );
        // Malformed JSON -> fail-closed Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PATCH",
                "/repos/o/r/issues/1",
                Some(b"{not-json"),
            ),
            Ok(Verdict::Hold)
        );
        // Non-scalar for eq (object/array) -> fail-closed Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PATCH",
                "/repos/o/r/issues/1",
                Some(br#"{"state":{"nested":true}}"#),
            ),
            Ok(Verdict::Hold)
        );
        // Missing body -> fail-closed Hold
        assert_eq!(
            snap.evaluate_verdict_with_body("muse", "github", "PATCH", "/repos/o/r/issues/1", None),
            Ok(Verdict::Hold)
        );
        // Trailing slash of a predicate-held path is denied by hold_shadow
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PATCH",
                "/repos/o/r/issues/1/",
                Some(br#"{"title":"fix typo"}"#),
            ),
            Err(Code::PolicyDenied)
        );
        // exists predicate
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/repos/o/r/check",
                Some(br#"{"force":false}"#),
            ),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/repos/o/r/check",
                Some(br#"{"other":1}"#),
            ),
            Err(Code::PolicyDenied)
        );
    }

    #[test]
    fn body_predicate_eq_is_type_sensitive_and_prevents_format_evasion() {
        let cfg = crate::config::load(
            r#"
version = 1
[listen]
proxy = "127.0.0.1:8443"
[limits]
max_body_bytes = 65536
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "muse"
caller_key_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[[route]]
name = "github"
mode = "passthrough"
host = "api.github.com"
# String "true" vs bool true
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/str-bool"]
decision = "allow"
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/str-bool"]
decision = "hold"
body_predicates = [{ pointer = "/flag", op = "eq", value = "true" }]
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/typed-bool"]
decision = "allow"
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/typed-bool"]
decision = "hold"
body_predicates = [{ pointer = "/flag", op = "eq", value = true }]
# String "1" vs int 1 (and numeric format variants 1.0, 1e0)
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/str-int"]
decision = "allow"
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/str-int"]
decision = "hold"
body_predicates = [{ pointer = "/count", op = "eq", value = "1" }]
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/typed-int"]
decision = "allow"
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/typed-int"]
decision = "hold"
body_predicates = [{ pointer = "/count", op = "eq", value = 1 }]
# Float 1.5 and scientific notation 15e-1
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/typed-float"]
decision = "allow"
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/typed-float"]
decision = "hold"
body_predicates = [{ pointer = "/ratio", op = "eq", value = 1.5 }]
# String "null" does not match JSON null
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/str-null"]
decision = "allow"
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/str-null"]
decision = "hold"
body_predicates = [{ pointer = "/v", op = "eq", value = "null" }]
"#,
        )
        .unwrap();
        let snap = Snapshot::from_config(&cfg);

        // String "true" matches string "true", not bool true
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/str-bool",
                Some(br#"{"flag":"true"}"#)
            ),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/str-bool",
                Some(br#"{"flag":true}"#)
            ),
            Ok(Verdict::Allow)
        );

        // Bool true matches bool true, not string "true" or number 1
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/typed-bool",
                Some(br#"{"flag":true}"#)
            ),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/typed-bool",
                Some(br#"{"flag":"true"}"#)
            ),
            Ok(Verdict::Allow)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/typed-bool",
                Some(br#"{"flag":1}"#)
            ),
            Ok(Verdict::Allow)
        );

        // String "1" matches string "1", not number 1 or 1.0
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/str-int",
                Some(br#"{"count":"1"}"#)
            ),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/str-int",
                Some(br#"{"count":1}"#)
            ),
            Ok(Verdict::Allow)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/str-int",
                Some(br#"{"count":1.0}"#)
            ),
            Ok(Verdict::Allow)
        );

        // Int 1 matches 1, 1.0, and 1e0 (prevents numeric format evasion), not "1" or true
        for body in [
            br#"{"count":1}"#.as_slice(),
            br#"{"count":1.0}"#,
            br#"{"count":1e0}"#,
        ] {
            assert_eq!(
                snap.evaluate_verdict_with_body("muse", "github", "POST", "/typed-int", Some(body)),
                Ok(Verdict::Hold)
            );
        }
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/typed-int",
                Some(br#"{"count":"1"}"#)
            ),
            Ok(Verdict::Allow)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/typed-int",
                Some(br#"{"count":true}"#)
            ),
            Ok(Verdict::Allow)
        );

        // Float 1.5 matches 1.5 and 15e-1, not "1.5"
        for body in [br#"{"ratio":1.5}"#.as_slice(), br#"{"ratio":15e-1}"#] {
            assert_eq!(
                snap.evaluate_verdict_with_body(
                    "muse",
                    "github",
                    "POST",
                    "/typed-float",
                    Some(body)
                ),
                Ok(Verdict::Hold)
            );
        }
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/typed-float",
                Some(br#"{"ratio":"1.5"}"#)
            ),
            Ok(Verdict::Allow)
        );

        // String "null" matches string "null", not JSON null
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/str-null",
                Some(br#"{"v":"null"}"#)
            ),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/str-null",
                Some(br#"{"v":null}"#)
            ),
            Ok(Verdict::Allow)
        );
    }

    #[test]
    fn graphql_ast_classification_ignores_operation_name_and_fails_closed() {
        let cfg = crate::config::load(
            r#"
version = 1
[listen]
proxy = "127.0.0.1:8443"
[limits]
max_body_bytes = 65536
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "muse"
caller_key_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[[route]]
name = "github"
mode = "passthrough"
host = "api.github.com"
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "allow"
graphql_mutations = ["addProjectV2ItemById", "updateProjectV2ItemFieldValue"]
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "hold"
graphql_mutations = ["mergePullRequest"]
"#,
        )
        .unwrap();
        let snap = Snapshot::from_config(&cfg);
        assert!(snap.needs_body_inspection("muse", "github", "POST", "/graphql"));

        // Query operation -> Allow (not misclassified as mutation)
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(br#"{"query":"query { viewer { login } }"}"#),
            ),
            Ok(Verdict::Allow)
        );
        // Shorthand query -> Allow
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(br#"{"query":"{ viewer { login } }"}"#),
            ),
            Ok(Verdict::Allow)
        );
        // Allow-listed mutation -> Allow
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(
                    br#"{"query":"mutation { addProjectV2ItemById(input: {}) { item { id } } }"}"#
                ),
            ),
            Ok(Verdict::Allow)
        );
        // mergePullRequest with misleading operationName -> Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(br#"{"operationName":"GetViewer","query":"mutation GetViewer { mergePullRequest(input: {}) { clientMutationId } }"}"#),
            ),
            Ok(Verdict::Hold)
        );
        // Aliased mergePullRequest with absent operationName -> Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(br#"{"query":"mutation { harmless: mergePullRequest(input: {}) { clientMutationId } }"}"#),
            ),
            Ok(Verdict::Hold)
        );
        // Unlisted mutation -> fail-closed Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(br#"{"query":"mutation { deleteIssue(input: {}) { clientMutationId } }"}"#),
            ),
            Ok(Verdict::Hold)
        );
        // Unparseable GraphQL -> fail-closed Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(br#"{"query":"mutation { broken((("}"#),
            ),
            Ok(Verdict::Hold)
        );
        // Multiple operations in one document -> fail-closed Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(br#"{"operationName":"Q","query":"query Q { viewer { login } } mutation M { mergePullRequest(input: {}) { clientMutationId } }"}"#),
            ),
            Ok(Verdict::Hold)
        );
    }

    #[test]
    fn path_param_on_classified_or_hold_path_fails_closed_while_non_classified_unaffected() {
        let cfg = crate::config::load(
            r#"
version = 1
[listen]
proxy = "127.0.0.1:8443"
[limits]
max_body_bytes = 65536
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "muse"
caller_key_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[[route]]
name = "github"
mode = "passthrough"
host = "api.github.com"
[[grant]]
identity = "muse"
route = "github"
methods = ["GET", "POST", "PATCH"]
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
methods = ["PATCH"]
path_patterns = ["/repos/*/*/issues/*"]
decision = "hold"
body_predicates = [{ pointer = "/state", op = "eq", value = "closed" }]
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "hold"
graphql_mutations = ["mergePullRequest"]
"#,
        )
        .unwrap();
        let snap = Snapshot::from_config(&cfg);

        // Plain spelling of held/classified endpoints -> Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PUT",
                "/repos/o/r/pulls/1/merge",
                None
            ),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(
                    br#"{"query":"mutation { mergePullRequest(input: {}) { clientMutationId } }"}"#
                ),
            ),
            Ok(Verdict::Hold)
        );

        // Raw `;` path parameter spelling on classified/held paths -> fail closed to Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PUT",
                "/repos/o/r/pulls/1/merge;x=1",
                None,
            ),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PATCH",
                "/repos/o/r/issues/1;v=2",
                Some(br#"{"state":"open"}"#),
            ),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql;v=1",
                Some(br#"{"query":"query { viewer { login } }"}"#),
            ),
            Ok(Verdict::Hold)
        );

        // Encoded `;` (`%3b`, `%3B`), double-encoded `%253b`, and trailing-slash + param combos
        // on GraphQL and REST classified/held paths all fail closed to Hold.
        for variant in [
            "/graphql%3bv=1",
            "/graphql%3Bv=1",
            "/graphql;v=1/",
            "/graphql%3bv=1/",
            "/graphql%253bv=1",
        ] {
            assert_eq!(
                snap.evaluate_verdict_with_body(
                    "muse",
                    "github",
                    "POST",
                    variant,
                    Some(br#"{"query":"query { viewer { login } }"}"#),
                ),
                Ok(Verdict::Hold),
                "GraphQL variant {variant} must fail closed to Hold"
            );
        }
        for variant in [
            "/repos/o/r/issues/1%3bv=2",
            "/repos/o/r/issues/1%3Bv=2",
            "/repos/o/r/issues/1;v=2/",
            "/repos/o/r/issues/1%3bv=2/",
            "/repos/o/r/issues/1%253bv=2",
        ] {
            assert_eq!(
                snap.evaluate_verdict_with_body(
                    "muse",
                    "github",
                    "PATCH",
                    variant,
                    Some(br#"{"state":"open"}"#),
                ),
                Ok(Verdict::Hold),
                "REST variant {variant} must fail closed to Hold"
            );
        }
        for variant in [
            "/repos/o/r/pulls/1/merge%3bx=1",
            "/repos/o/r/pulls/1/merge%3Bx=1",
            "/repos/o/r/pulls/1/merge;x=1/",
        ] {
            assert_eq!(
                snap.evaluate_verdict_with_body("muse", "github", "PUT", variant, None),
                Ok(Verdict::Hold),
                "REST merge variant {variant} must fail closed to Hold"
            );
        }

        // Non-classified paths with `;` or `%3b` are unaffected
        for non_classified_get in [
            "/repos/o/r/issues/1;v=2",
            "/repos/o/r/issues/1%3bv=2",
            "/repos/o/r/issues/1;v=2/",
        ] {
            assert_eq!(
                snap.evaluate_verdict_with_body("muse", "github", "GET", non_classified_get, None),
                Ok(Verdict::Allow),
                "non-classified GET {non_classified_get} must remain Allow"
            );
        }
        assert_eq!(
            snap.evaluate_verdict_with_body("muse", "github", "POST", "/other/x;y=1", None),
            Ok(Verdict::Allow)
        );
    }

    #[test]
    fn duplicate_json_keys_fail_closed_to_hold() {
        let cfg = crate::config::load(
            r#"
version = 1
[listen]
proxy = "127.0.0.1:8443"
[limits]
max_body_bytes = 65536
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "muse"
caller_key_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[[route]]
name = "github"
mode = "passthrough"
host = "api.github.com"
[[grant]]
identity = "muse"
route = "github"
methods = ["PATCH", "POST"]
paths = ["/"]
decision = "allow"
[[grant]]
identity = "muse"
route = "github"
methods = ["PATCH"]
path_patterns = ["/repos/*/*/issues/*"]
decision = "hold"
body_predicates = [{ pointer = "/state", op = "eq", value = "closed" }]
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "hold"
graphql_mutations = ["mergePullRequest"]
"#,
        )
        .unwrap();
        let snap = Snapshot::from_config(&cfg);

        // Duplicate JSON keys in body_predicates -> fail closed to Hold regardless of order
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PATCH",
                "/repos/o/r/issues/1",
                Some(br#"{"state":"closed","state":"open"}"#),
            ),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PATCH",
                "/repos/o/r/issues/1",
                Some(br#"{"state":"open","state":"closed"}"#),
            ),
            Ok(Verdict::Hold)
        );
        // Nested duplicate keys -> fail closed to Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "PATCH",
                "/repos/o/r/issues/1",
                Some(br#"{"meta":{"k":1,"k":2},"state":"open"}"#),
            ),
            Ok(Verdict::Hold)
        );
        // Duplicate GraphQL `query` key -> fail closed to Hold
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(br#"{"query":"mutation { mergePullRequest(input: {}) { clientMutationId } }","query":"query { viewer { login } }"}"#),
            ),
            Ok(Verdict::Hold)
        );
        assert_eq!(
            snap.evaluate_verdict_with_body(
                "muse",
                "github",
                "POST",
                "/graphql",
                Some(br#"{"query":"query { viewer { login } }","query":"mutation { mergePullRequest(input: {}) { clientMutationId } }"}"#),
            ),
            Ok(Verdict::Hold)
        );
    }
}
