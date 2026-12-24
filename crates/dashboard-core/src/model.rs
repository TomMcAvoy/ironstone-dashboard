//! The dashboard's data model.
//!
//! Deliberately the same shapes the gateway already speaks (see
//! `ironstone-gateway-core/gateway-engine/src/model.rs`): an `Api` is a provisioning
//! document with routes, an upstream and per-route policies. The dashboard does not invent a
//! second vocabulary for the same idea.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Trace,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
            Method::Head => "HEAD",
            Method::Options => "OPTIONS",
            Method::Trace => "TRACE",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_str() {
            "GET" => Some(Method::Get),
            "POST" => Some(Method::Post),
            "PUT" => Some(Method::Put),
            "PATCH" => Some(Method::Patch),
            "DELETE" => Some(Method::Delete),
            "HEAD" => Some(Method::Head),
            "OPTIONS" => Some(Method::Options),
            "TRACE" => Some(Method::Trace),
            _ => None,
        }
    }

    pub fn is_safe(self) -> bool {
        matches!(self, Method::Get | Method::Head | Method::Options)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParamLocation {
    Path,
    Query,
    Header,
    Cookie,
}

impl ParamLocation {
    pub fn as_str(self) -> &'static str {
        match self {
            ParamLocation::Path => "path",
            ParamLocation::Query => "query",
            ParamLocation::Header => "header",
            ParamLocation::Cookie => "cookie",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "path" => Some(ParamLocation::Path),
            "query" => Some(ParamLocation::Query),
            "header" => Some(ParamLocation::Header),
            "cookie" => Some(ParamLocation::Cookie),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub location: ParamLocation,
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_type: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimit {
    pub requests: u32,
    pub window_seconds: u32,
}

/// A quota: a longer window than the rate limit (for example 100,000 requests per day).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quota {
    pub requests: u32,
    pub period_seconds: u32,
}

/// A canned response: the gateway answers without calling upstream. Tyk calls this a mock
/// response; Apigee an AssignMessage in a conditional flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mock {
    pub status: u16,
    #[serde(default)]
    pub body: String,
}

/// The trust anchor a mutualTLS requirement uses when nobody names another one.
pub const DEFAULT_TRUST_ANCHOR: &str = "ironstone-internal-ca";

/// The `auth.mtls` assertion's settings — what an OpenAPI `securitySchemes` entry of
/// `type: mutualTLS` becomes on the route (`policies.mtls`), and what the API's TLS profile asks
/// for at the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtlsPolicy {
    /// The gateway's named trust store the client chain must reach.
    pub trust_anchor: String,
    /// Match the certificate's URI SAN to an entity id (`require_uri_san` on the assertion).
    #[serde(default)]
    pub require_uri_san: bool,
}

/// The per-route policy switches the dashboard can edit. These are the gateway's assertions,
/// named the way the gateway's palette names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policies {
    pub auth_required: bool,
    pub rate_limit: Option<RateLimit>,
    #[serde(default)]
    pub quota: Option<Quota>,
    #[serde(default)]
    pub spike_arrest: bool,
    #[serde(default)]
    pub cache: bool,
    #[serde(default)]
    pub otel: bool,
    #[serde(default)]
    pub cors: bool,
    #[serde(default)]
    pub validate_request: bool,
    #[serde(default)]
    pub mock: Option<Mock>,
    /// Post-quantum requirement: a caller without an ML-KEM-768 envelope (or a hybrid
    /// PQ TLS session) gets 426 Upgrade Required.
    #[serde(default)]
    pub pq_required: bool,
    /// The mutualTLS requirement (`auth.mtls`). Present when the spec's effective `security` names
    /// a `type: mutualTLS` scheme; absent means the route does not ask for a client certificate.
    #[serde(default)]
    pub mtls: Option<MtlsPolicy>,
}

impl Default for Policies {
    /// **The secure-by-default template** (owner, 2026-12-24): a new API starts with every switch
    /// that *restricts* on and every switch that *relaxes* off. Turning a security feature off is
    /// a deliberate edit — it lands in the audit line as a `route.policies` change — rather than
    /// something that has to be remembered to turn on.
    fn default() -> Self {
        Self::secure()
    }
}

impl Policies {
    /// The template a new API is created with — restrictive by default.
    ///
    /// On: caller authentication, a client certificate in the handshake (`auth.mtls`, the internal
    /// CA), a post-quantum envelope, a rate limit, a daily quota, spike arrest, request validation
    /// and OpenTelemetry. Off: response cache, CORS, the mock responder — each of those widens
    /// what the API does, so none is on until somebody asks.
    pub fn secure() -> Self {
        Self {
            auth_required: true,
            rate_limit: Some(RateLimit {
                requests: 60,
                window_seconds: 60,
            }),
            quota: Some(Quota {
                requests: 100_000,
                period_seconds: 86_400,
            }),
            spike_arrest: true,
            cache: false,
            otel: true,
            cors: false,
            validate_request: true,
            mock: None,
            pq_required: true,
            mtls: Some(MtlsPolicy {
                trust_anchor: DEFAULT_TRUST_ANCHOR.to_string(),
                // The URI-SAN ↔ entity-id binding is an extra and needs the certificate to carry
                // it; the anchor check is the requirement, the SAN check is opt-in.
                require_uri_san: false,
            }),
        }
    }
}

impl Policies {
    /// The names of the switches that are on — what the route table shows.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.auth_required {
            parts.push("auth".into());
        }
        if let Some(r) = self.rate_limit {
            parts.push(format!("rate {}/{}s", r.requests, r.window_seconds));
        }
        if let Some(q) = self.quota {
            parts.push(format!("quota {}/{}s", q.requests, q.period_seconds));
        }
        if self.spike_arrest {
            parts.push("spike-arrest".into());
        }
        if self.cache {
            parts.push("cache".into());
        }
        if self.otel {
            parts.push("otel".into());
        }
        if self.cors {
            parts.push("cors".into());
        }
        if self.validate_request {
            parts.push("validate".into());
        }
        if let Some(m) = &self.mock {
            parts.push(format!("mock {}", m.status));
        }
        if self.pq_required {
            parts.push("pq-required".into());
        }
        if let Some(m) = &self.mtls {
            parts.push(format!("mtls {}", m.trust_anchor));
        }
        if parts.is_empty() {
            "none".into()
        } else {
            parts.join(" · ")
        }
    }
}

/// A named preset applied to every route of an API in one action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// Secure: the template a new API is created with — every switch that restricts is on, every
    /// one that relaxes is off (`Policies::secure()`).
    Secure,
    /// Public: no auth, no client certificate, rate limited, CORS, OpenTelemetry on.
    Public,
    /// Internal: auth, rate limit, daily quota, spike arrest, request validation, OTel.
    Internal,
    /// Cached: auth, rate limit, response cache, OTel.
    Cached,
}

impl Preset {
    pub fn parse(s: &str) -> Option<Preset> {
        match s {
            "secure" => Some(Preset::Secure),
            "public" => Some(Preset::Public),
            "internal" => Some(Preset::Internal),
            "cached" => Some(Preset::Cached),
            _ => None,
        }
    }

    pub fn policies(self) -> Policies {
        match self {
            Preset::Secure => Policies::secure(),
            Preset::Public => Policies {
                auth_required: false,
                rate_limit: Some(RateLimit { requests: 60, window_seconds: 60 }),
                quota: None,
                spike_arrest: false,
                cache: false,
                otel: true,
                cors: true,
                validate_request: false,
                mock: None,
                pq_required: false,
                mtls: None,
            },
            Preset::Internal => Policies {
                auth_required: true,
                rate_limit: Some(RateLimit { requests: 120, window_seconds: 60 }),
                quota: Some(Quota { requests: 100_000, period_seconds: 86_400 }),
                spike_arrest: true,
                cache: false,
                otel: true,
                cors: false,
                validate_request: true,
                mock: None,
                pq_required: true,
                mtls: None,
            },
            Preset::Cached => Policies {
                auth_required: true,
                rate_limit: Some(RateLimit { requests: 60, window_seconds: 60 }),
                quota: None,
                spike_arrest: false,
                cache: true,
                otel: true,
                cors: false,
                validate_request: false,
                mock: None,
                pq_required: false,
                mtls: None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// `METHOD:path` — stable, and the same scheme the gateway uses (`Route::id_for`).
    pub id: String,
    pub method: Method,
    /// The OpenAPI path template, e.g. `/pets/{id}`.
    pub path: String,
    pub operation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default)]
    pub params: Vec<Param>,
    #[serde(default)]
    pub responses: Vec<u16>,
    /// What the gateway should call upstream for this route.
    pub upstream_path: String,
    pub policies: Policies,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Draft,
    Published,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Draft => "draft",
            Status::Published => "published",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "draft" => Some(Status::Draft),
            "published" => Some(Status::Published),
            _ => None,
        }
    }
}

/// The tenant an API belongs to when nobody says otherwise.
pub const DEFAULT_TENANT: &str = "default";

fn default_tenant() -> String {
    DEFAULT_TENANT.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Api {
    pub id: String,
    /// The tenant that owns this API. The gateway is multi-tenant (`tenant_id` on its admin
    /// API), so the dashboard's documents, versions and deployments are namespaced by tenant:
    /// one tenant's deployment cannot overwrite another's.
    #[serde(default = "default_tenant")]
    pub tenant: String,
    pub title: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub openapi_version: String,
    /// The path prefix every route of this API is served under, e.g. `/v1`.
    pub base_path: String,
    /// Where the gateway sends the request, e.g. `https://pets.internal`.
    pub upstream: String,
    /// SHA-256 of the spec text the routes came from — "which spec produced these routes".
    pub spec_sha256: String,
    pub status: Status,
    pub routes: Vec<Route>,
    pub created_at: String,
    pub updated_at: String,
}

impl Api {
    /// Find the route that serves `method path`. Templates match exact segments; a `{param}`
    /// segment matches one non-empty segment. Exact matches win over parameterised ones.
    pub fn match_request(&self, method: Method, path: &str) -> Option<(Route, Vec<(String, String)>)> {
        let mut best: Option<(usize, Route, Vec<(String, String)>)> = None;
        for r in &self.routes {
            if r.method != method {
                continue;
            }
            if let Some(params) = match_template(&r.path, path) {
                let literal = r.path.split('/').filter(|s| !s.starts_with('{')).count();
                match &best {
                    Some((l, _, _)) if *l >= literal => {}
                    _ => best = Some((literal, r.clone(), params)),
                }
            }
        }
        best.map(|(_, r, p)| (r, p))
    }
}

/// Match a path template against a concrete path, returning the parameter values.
pub fn match_template(template: &str, path: &str) -> Option<Vec<(String, String)>> {
    let t: Vec<&str> = template.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    let p: Vec<&str> = path.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    if t.len() != p.len() {
        return None;
    }
    let mut out = Vec::new();
    for (tv, pv) in t.iter().zip(p.iter()) {
        if let Some(name) = tv.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            // Both sides were split with `filter(|s| !s.is_empty())`, so `pv` is never empty.
            out.push((name.to_string(), (*pv).to_string()));
        } else if tv != pv {
            return None;
        }
    }
    Some(out)
}

/// The `{name}` placeholders in a path template, in order.
pub fn path_param_names(template: &str) -> Vec<String> {
    template
        .split('/')
        .filter_map(|seg| seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
        .map(|s| s.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_round_trip() {
        for m in [Method::Get, Method::Post, Method::Patch, Method::Delete] {
            assert_eq!(Method::parse(m.as_str()), Some(m));
        }
        assert_eq!(Method::parse("nonsense"), None);
    }

    #[test]
    fn every_method_and_parameter_location_round_trips() {
        let methods = [
            Method::Get,
            Method::Post,
            Method::Put,
            Method::Patch,
            Method::Delete,
            Method::Head,
            Method::Options,
            Method::Trace,
        ];
        for m in methods {
            assert_eq!(Method::parse(m.as_str()), Some(m), "{m:?}");
        }
        assert_eq!(Method::parse("get"), Some(Method::Get), "parse is case-insensitive");
        assert!(Method::Get.is_safe() && Method::Head.is_safe() && Method::Options.is_safe());
        assert!(!Method::Post.is_safe() && !Method::Delete.is_safe() && !Method::Patch.is_safe());

        for l in [ParamLocation::Path, ParamLocation::Query, ParamLocation::Header, ParamLocation::Cookie] {
            assert_eq!(ParamLocation::parse(l.as_str()), Some(l), "{l:?}");
        }
        assert_eq!(ParamLocation::parse("body"), None);
    }

    #[test]
    fn an_api_without_a_tenant_deserialises_into_the_default_tenant() {
        let api: Api = serde_json::from_str(
            r#"{"id":"pets","title":"Pets","version":"1","openapi_version":"3.0.3",
                "base_path":"/v1","upstream":"https://pets.internal","spec_sha256":"abc",
                "status":"draft","routes":[],"created_at":"now","updated_at":"now"}"#,
        )
        .expect("api without a tenant");
        assert_eq!(api.tenant, DEFAULT_TENANT);
    }

    #[test]
    fn an_exact_route_beats_a_parameterised_one_whatever_the_order() {
        let routes = vec![
            Route {
                id: "one".into(),
                method: Method::Get,
                path: "/pets/{id}".into(),
                operation_id: "getPet".into(),
                summary: None,
                upstream_path: "/pets/{id}".into(),
                params: vec![],
                responses: vec![],
                policies: Policies::default(),
            },
            Route {
                id: "featured".into(),
                method: Method::Get,
                path: "/pets/featured".into(),
                operation_id: "featured".into(),
                summary: None,
                upstream_path: "/pets/featured".into(),
                params: vec![],
                responses: vec![],
                policies: Policies::default(),
            },
        ];
        let api = Api {
            id: "pets".into(),
            tenant: DEFAULT_TENANT.into(),
            title: "Pets".into(),
            version: "1".into(),
            description: None,
            openapi_version: "3.0.3".into(),
            base_path: "/v1".into(),
            upstream: "https://pets.internal".into(),
            spec_sha256: "abc".into(),
            status: Status::Draft,
            routes,
            created_at: "now".into(),
            updated_at: "now".into(),
        };
        // `/pets/featured` is listed second and is the literal winner; `/pets/7` is a parameter.
        let (r, p) = api.match_request(Method::Get, "/pets/featured").expect("match");
        assert_eq!(r.id, "featured");
        assert!(p.is_empty());
        let (r, p) = api.match_request(Method::Get, "/pets/7").expect("match");
        assert_eq!(r.id, "one");
        assert_eq!(p, vec![("id".to_string(), "7".to_string())]);
        assert!(api.match_request(Method::Post, "/pets/7").is_none());
    }

    #[test]
    fn template_matching() {
        let got = match_template("/pets/{id}/toys/{toy}", "/pets/42/toys/7").expect("match");
        assert_eq!(got, vec![("id".into(), "42".into()), ("toy".into(), "7".into())]);
        assert!(match_template("/pets/{id}", "/pets/42/extra").is_none());
        assert!(match_template("/pets/{id}", "/dogs/42").is_none());
        assert_eq!(path_param_names("/pets/{id}/toys/{toy}"), vec!["id", "toy"]);
    }

    #[test]
    fn policies_summary() {
        // The default IS the secure template (owner, 2026-12-24): restrictive by default.
        let p = Policies::default();
        assert_eq!(
            p.summary(),
            "auth · rate 60/60s · quota 100000/86400s · spike-arrest · otel · validate · \
             pq-required · mtls ironstone-internal-ca"
        );
    }

    #[test]
    fn a_new_api_starts_from_the_secure_template_and_security_is_opted_out_of() {
        let p = Policies::secure();
        assert!(p.auth_required, "caller authentication is on by default");
        assert!(p.pq_required, "a post-quantum envelope is required by default");
        assert!(p.validate_request, "request validation is on by default");
        assert!(p.spike_arrest, "spike arrest is on by default");
        assert!(p.rate_limit.is_some() && p.quota.is_some());
        let mtls = p.mtls.as_ref().expect("a client certificate is required by default");
        assert_eq!(mtls.trust_anchor, DEFAULT_TRUST_ANCHOR);
        assert!(!p.cache && !p.cors && p.mock.is_none(), "nothing that widens the API is on");

        // Opting out is a preset, not a hidden default: `public` turns the security switches off.
        let public = Preset::Public.policies();
        assert!(!public.auth_required);
        assert!(public.mtls.is_none(), "public has no client-certificate requirement");
        assert!(!public.pq_required && !public.validate_request);
        assert!(Preset::parse("secure").is_some());
        assert_eq!(Preset::parse("secure").unwrap().policies(), p);
    }
}

/// A dashboard consumer: the application a key belongs to. The gateway calls the same thing a
/// consumer; Tyk calls it a key + session, Apigee a developer app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Consumer {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The credential. Shown once on creation, and again in the consumer list — this dashboard
    /// is the gateway's own console, not a portal for the public internet.
    pub key: String,
    pub revoked: bool,
    pub created_at: String,
}

/// One line in the audit log: who changed what, when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub at: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}
