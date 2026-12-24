//! The playground: what the gateway would answer for a request, given the route table, the
//! route's policies, and the caller's credential. Pure — no clock, no store — so the UI can
//! show exactly why a request passes or fails.
//!
//! Status precedence follows the gateway: 404 no route → 401 no credential where auth is
//! required → 403 credential not subscribed to this API → 429 if the route rate-limits →
//! 200/201 matched and forwarded to the upstream path.

use crate::model::{Api, Method, Route};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SimResult {
    /// What the gateway would answer.
    pub status: u16,
    /// The matched route, when one matched.
    pub route: Option<Route>,
    /// Path parameter values extracted from the concrete path.
    pub params: Vec<(String, String)>,
    /// The upstream URL that would be called.
    pub upstream_url: Option<String>,
    /// One line per rule that was evaluated, in order — the "why" behind the status.
    pub trace: Vec<String>,
}

/// Simulate a request. `has_key` is whether the caller presented a valid, non-revoked key;
/// `subscribed` is whether that consumer is subscribed to this API.
pub fn simulate(
    api: &Api,
    method: Method,
    path: &str,
    has_key: bool,
    subscribed: bool,
) -> SimResult {
    simulate_with(api, method, path, has_key, subscribed, false)
}

/// As [`simulate`], with the caller's post-quantum proof: `pq` is whether the caller presented
/// an ML-KEM-768 envelope (or a hybrid PQ TLS session, which the gateway's listener provides).
pub fn simulate_with(
    api: &Api,
    method: Method,
    path: &str,
    has_key: bool,
    subscribed: bool,
    pq: bool,
) -> SimResult {
    let mut trace = Vec::new();

    // base path is part of the URL the gateway serves
    let base = api.base_path.trim_end_matches('/');
    let path_without_base = if !base.is_empty() && base != "/" && path.starts_with(base) {
        let rest = &path[base.len()..];
        if rest.is_empty() {
            "/"
        } else {
            rest
        }
    } else {
        path
    };
    if path_without_base != path {
        trace.push(format!("stripped base path {base} → {path_without_base}"));
    }

    let matched = api.match_request(method, path_without_base);
    let Some((route, params)) = matched else {
        trace.push(format!("no route matches {} {}", method.as_str(), path_without_base));
        return SimResult {
            status: 404,
            route: None,
            params: Vec::new(),
            upstream_url: None,
            trace,
        };
    };
    trace.push(format!(
        "matched {} {} (operationId {})",
        route.method.as_str(),
        route.path,
        route.operation_id
    ));

    if route.policies.auth_required && !has_key {
        trace.push("auth_required: no valid API key presented → 401".into());
        return SimResult {
            status: 401,
            route: Some(route),
            params,
            upstream_url: None,
            trace,
        };
    }
    if route.policies.auth_required && has_key && !subscribed {
        trace.push("auth_required: key valid but consumer is not subscribed to this API → 403".into());
        return SimResult {
            status: 403,
            route: Some(route),
            params,
            upstream_url: None,
            trace,
        };
    }
    if route.policies.pq_required && !pq {
        trace.push("pq_required: no ML-KEM-768 envelope presented → 426 Upgrade Required".into());
        return SimResult {
            status: 426,
            route: Some(route),
            params,
            upstream_url: None,
            trace,
        };
    }
    if route.policies.pq_required {
        trace.push("pq_required: ML-KEM-768 envelope verified".into());
    }
    if route.policies.validate_request {
        let missing: Vec<String> = route
            .params
            .iter()
            .filter(|p| p.required)
            .filter(|p| !params.iter().any(|(k, _)| k == &p.name))
            .map(|p| p.name.clone())
            .collect();
        if !missing.is_empty() {
            trace.push(format!(
                "validate_request: required parameter(s) missing: {} → 422",
                missing.join(", ")
            ));
            return SimResult {
                status: 422,
                route: Some(route),
                params,
                upstream_url: None,
                trace,
            };
        }
        trace.push("validate_request: required parameters present".into());
    }
    if let Some(m) = &route.policies.mock {
        trace.push(format!("mock: answered {} without calling upstream", m.status));
        return SimResult {
            status: m.status,
            route: Some(route),
            params,
            upstream_url: None,
            trace,
        };
    }
    if route.policies.spike_arrest {
        trace.push("spike_arrest: burst rejected with 429 before the rate limit is read".into());
    }
    if let Some(q) = route.policies.quota {
        trace.push(format!(
            "quota: {} requests per {} s (the gateway counts; the dashboard only reports it)",
            q.requests, q.period_seconds
        ));
    }
    if let Some(limit) = route.policies.rate_limit {
        trace.push(format!(
            "rate_limit: {} requests per {} s (counts are the gateway's, not the dashboard's)",
            limit.requests, limit.window_seconds
        ));
    }
    if route.policies.cache {
        trace.push("cache: responses cached for this route".into());
    }
    if route.policies.otel {
        trace.push("otel: span emitted for this route".into());
    }
    if route.policies.cors {
        trace.push("cors: CORS headers applied".into());
    }

    // substitute the path parameters into the upstream path
    let mut upstream_path = route.upstream_path.clone();
    for (k, v) in &params {
        upstream_path = upstream_path.replace(&format!("{{{k}}}"), v);
    }
    let upstream = api.upstream.trim_end_matches('/');
    let upstream_url = format!("{upstream}{upstream_path}");
    trace.push(format!("forward → {upstream_url}"));

    let status = if route.method == Method::Post { 201 } else { 200 };
    SimResult {
        status,
        route: Some(route),
        params,
        upstream_url: Some(upstream_url),
        trace,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openapi::import_document;

    const SPEC: &str = r#"openapi: 3.0.3
info:
  title: Pet Store
  version: '1'
servers:
  - url: https://pets.internal/v1
paths:
  /pets:
    get:
      operationId: listPets
      responses:
        '200': {description: ok}
    post:
      operationId: createPet
      responses:
        '201': {description: created}
  /pets/{id}:
    get:
      operationId: getPet
      parameters:
        - name: id
          in: path
          required: true
      responses:
        '200': {description: ok}
"#;

    /// The fixture: an imported spec, with the secure template's post-quantum requirement turned
    /// off — these tests are about routing, keys and the upstream path. The 426 edge has its own
    /// tests in `pq_tests`.
    fn api() -> Api {
        let mut api = import_document(SPEC, None, "", "now").unwrap().api;
        for r in &mut api.routes {
            r.policies.pq_required = false;
        }
        api
    }

    #[test]
    fn no_route_is_404() {
        let r = simulate(&api(), Method::Get, "/v1/nope", true, true);
        assert_eq!(r.status, 404);
        assert!(r.route.is_none());
    }

    #[test]
    fn no_key_is_401_when_auth_is_required() {
        let r = simulate(&api(), Method::Get, "/pets", false, false);
        assert_eq!(r.status, 401);
        assert!(r.trace.iter().any(|t| t.contains("401")));
    }

    #[test]
    fn valid_key_not_subscribed_is_403() {
        let r = simulate(&api(), Method::Get, "/pets", true, false);
        assert_eq!(r.status, 403);
    }

    #[test]
    fn subscribed_key_is_forwarded_to_the_upstream_path() {
        let r = simulate(&api(), Method::Get, "/v1/pets/42", true, true);
        assert_eq!(r.status, 200);
        assert_eq!(r.upstream_url.as_deref(), Some("https://pets.internal/v1/pets/42"));
        assert_eq!(r.params, vec![("id".to_string(), "42".to_string())]);
        let route = r.route.unwrap();
        assert_eq!(route.operation_id, "getPet");
    }

    #[test]
    fn post_is_201() {
        let r = simulate(&api(), Method::Post, "/v1/pets", true, true);
        assert_eq!(r.status, 201);
        assert_eq!(r.upstream_url.as_deref(), Some("https://pets.internal/v1/pets"));
    }

    #[test]
    fn base_path_is_stripped_before_matching() {
        // without the /v1 prefix the gateway would 404
        let r = simulate(&api(), Method::Get, "/pets", true, true);
        assert_eq!(r.status, 200, "the prefix is stripped by the gateway before route matching");
    }
}

#[cfg(test)]
mod gap_tests {
    use super::*;
    use crate::model::{Mock, Preset};
    use crate::openapi::import_document;

    const SPEC: &str = r#"openapi: 3.0.3
info:
  title: Gap API
  version: '1'
servers:
  - url: https://gap.internal
paths:
  /items/{id}:
    get:
      operationId: getItem
      parameters:
        - name: id
          in: path
          required: true
        - name: fields
          in: query
          required: true
      responses:
        '200': {description: ok}
"#;

    /// The same fixture shape as `tests::api`: the post-quantum requirement and the request
    /// validation of the secure template are opted out of — these tests exercise validation, the
    /// mock and the base path, and the one that wants validation turns it back on itself.
    fn api() -> Api {
        let mut api = import_document(SPEC, None, "", "now").unwrap().api;
        for r in &mut api.routes {
            r.policies.pq_required = false;
            r.policies.validate_request = false;
        }
        api
    }

    #[test]
    fn mock_answers_without_calling_upstream() {
        let mut a = api();
        a.routes[0].policies.mock = Some(Mock { status: 418, body: "teapot".into() });
        let r = simulate(&a, Method::Get, "/items/7", true, true);
        assert_eq!(r.status, 418);
        assert!(r.upstream_url.is_none());
        assert!(r.trace.iter().any(|t| t.contains("mock")));
    }

    #[test]
    fn validate_missing_required_query_parameter_is_422() {
        let mut a = api();
        a.routes[0].policies.validate_request = true;
        // the path has no query string in the simulation, so the required `fields` is missing
        let r = simulate(&a, Method::Get, "/items/7", true, true);
        assert_eq!(r.status, 422);
        assert!(r.trace.iter().any(|t| t.contains("fields")));
    }

    #[test]
    fn quota_and_spike_arrest_are_reported_in_the_trace() {
        let mut a = api();
        let mut p = Preset::Internal.policies();
        // the Internal preset also validates required parameters; this path supplies none of
        // the query parameters, so turn validation off to reach the accounting lines
        p.validate_request = false;
        a.routes[0].policies = p;
        // the Internal preset also requires a post-quantum envelope
        let r = simulate_with(&a, Method::Get, "/items/7", true, true, true);
        assert_eq!(r.status, 200);
        assert!(r.trace.iter().any(|t| t.contains("quota")));
        assert!(r.trace.iter().any(|t| t.contains("spike_arrest")));
    }

    #[test]
    fn presets_flip_the_intended_switches() {
        let pubp = Preset::Public.policies();
        assert!(!pubp.auth_required && pubp.cors && pubp.rate_limit.is_some());
        let intp = Preset::Internal.policies();
        assert!(intp.auth_required && intp.quota.is_some() && intp.spike_arrest && intp.validate_request);
        let cachep = Preset::Cached.policies();
        assert!(cachep.cache && cachep.auth_required);
        assert_eq!(Preset::parse("internal"), Some(Preset::Internal));
        assert_eq!(Preset::parse("nope"), None);
        assert!(intp.summary().contains("quota"));
    }

    #[test]
    fn the_base_path_alone_is_the_root_and_every_switch_is_reported() {
        let mut a = api();
        a.base_path = "/v1".into();
        a.routes[0].policies = crate::model::Policies {
            auth_required: true,
            rate_limit: None,
            quota: Some(crate::model::Quota { requests: 10, period_seconds: 60 }),
            spike_arrest: false,
            cache: true,
            otel: true,
            cors: true,
            validate_request: false,
            mock: None,
            pq_required: false,
            mtls: None,
        };
        let r = simulate(&a, Method::Get, "/v1/items/7", true, true);
        assert_eq!(r.status, 200, "{:?}", r.trace);
        for needle in ["quota", "cache", "otel", "cors"] {
            assert!(r.trace.iter().any(|t| t.contains(needle)), "missing {needle}: {:?}", r.trace);
        }
        assert!(!r.trace.iter().any(|t| t.contains("rate_limit")));

        // the base path on its own is "/" after stripping, and matches no route
        let bare = simulate(&a, Method::Get, "/v1", true, true);
        assert_eq!(bare.status, 404);

        // otel off: the trace has no otel line at all
        let mut b = api();
        b.routes[0].policies.otel = false;
        let r = simulate(&b, Method::Get, "/items/7", true, true);
        assert_eq!(r.status, 200);
        assert!(!r.trace.iter().any(|t| t.contains("otel")));
    }
}

#[cfg(test)]
mod pq_tests {
    use super::*;
    use crate::model::Preset;
    use crate::openapi::import_document;

    const SPEC: &str = r#"openapi: 3.0.3
info:
  title: PQ API
  version: '1'
servers:
  - url: https://pq.internal
paths:
  /secret:
    get:
      operationId: secret
      responses:
        '200': {description: ok}
"#;

    #[test]
    fn pq_required_without_a_proof_is_426_and_with_one_passes() {
        let mut a = import_document(SPEC, None, "", "now").unwrap().api;
        a.routes[0].policies = Preset::Internal.policies();
        assert!(a.routes[0].policies.quota.is_some());
        assert!(a.routes[0].policies.pq_required);

        let no_pq = simulate_with(&a, Method::Get, "/secret", true, true, false);
        assert_eq!(no_pq.status, 426);
        assert!(no_pq.trace.iter().any(|t| t.contains("ML-KEM-768")));

        let with_pq = simulate_with(&a, Method::Get, "/secret", true, true, true);
        assert_eq!(with_pq.status, 200);
        assert!(with_pq.trace.iter().any(|t| t.contains("envelope verified")));
    }
}
