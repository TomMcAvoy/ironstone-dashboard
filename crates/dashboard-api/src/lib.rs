//! The Ironstone Dashboard web application: Axum routes, server-rendered HTML (maud),
//! JSON API and provisioning exports.
//!
//! Front end in Rust: there is no Node, no bundler and no JavaScript build. Pages are rendered
//! on the server; the only client-side code is a tiny `<details>`/`<summary>` interaction the
//! browser provides for free. If a richer client is ever wanted, this module's handlers are
//! already the JSON API it would call.
//!
//! OpenTelemetry posture (estate rule 8): W3C `traceparent` accepted in and returned out, the
//! span is always `http.request` with a low-cardinality route family, ids go in attributes,
//! no PII, and one JSON log line per request to stderr carrying the same trace id.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{Form, Path as AxumPath, Query, Request, State};
use dashboard_core::admin_api::{
    AdminApi, AdminError, AdminList, AttributeMap, AuthRatePoint, BridgeRoute, BridgeTraffic,
    IdpHealth, OidcClient, SamlIdp, SamlSp, Session as IdentitySession,
};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use dashboard_core::PqIdentity;
use axum::{Json, Router};
use dashboard_core::model::{
    Method, Mock, MtlsPolicy, Policies, Preset, Quota, RateLimit, Status, DEFAULT_TRUST_ANCHOR,
};
use dashboard_core::{otel, simulate_with};
use dashboard_core::relations::{api_belongs_to, user_is};
use dashboard_core::{
    check_reason, diff_documents, document_text, export_document, export_yaml, import_document,
    sha256_hex, DeployOutcome, NewDeployment, Relations, Store, Target, UserRow,
};
use maud::{html, Html as MaudHtml, DOCTYPE};
use self::signal::{ConfigSignal, SignalKind, SignalSink};
use serde::Deserialize;

/// The dashboard listener's TLS configuration (`IRONSTONE_TLS_*`): HTTPS with a mandatory
/// client certificate, or plain HTTP when the three variables are unset.
pub mod tls;

/// The config-change signal published to Kafka on a successful deploy or rollback.
pub mod signal;

pub static SPAN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// The reason recorded when an opt-in automatic deploy delivers an API. A deployment without a
/// reason is refused (Cedar `forbid-deploy-without-reason`, `check_reason`), so the automatic
/// path states its own reason rather than borrowing one an operator never gave.
const AUTO_DEPLOY_IMPORT_REASON: &str = "auto-deploy on import";
const AUTO_DEPLOY_PUBLISH_REASON: &str = "auto-deploy on publish";

pub struct AppState {
    pub store: Mutex<Store>,
    /// Where a deployment goes: the gateway's provisioning directory, or its admin API.
    pub target: Target,
    /// The relationship graph (OpenFGA's half of the model), held in this process.
    pub relations: Mutex<Relations>,
    /// Loopback client for the gateway admin API; the admin JWT stays server-side.
    pub admin_api: AdminApi,
    /// `IRONSTONE_AUTO_DEPLOY`: an import or a publish also delivers through `target`, so a new
    /// API is live without a second click. Off by default, so the manual deploy step (and every
    /// test of it) is unchanged; `serve()` reads the environment once rather than per request.
    pub auto_deploy: bool,
    /// `IRONSTONE_GATEWAY_NODE_SECRET`: the shared secret the data plane presents as
    /// `Authorization: Bearer …` on `GET /api/control-plane/apis`, and the key the Kafka signal
    /// is signed with. `None` means the pull endpoint refuses every caller and no signal is
    /// published — never an unauthenticated answer, and never an unsigned message.
    pub node_secret: Option<String>,
    /// Where a successful deploy or rollback signals the data plane. The no-op unless Kafka is
    /// configured, so the console starts and deploys with no broker reachable.
    pub signals: Arc<dyn SignalSink>,
}

/// `IRONSTONE_AUTO_DEPLOY=1|true|yes|on` turns the automatic deploy on; anything else is off.
fn auto_deploy_from_env() -> bool {
    match std::env::var("IRONSTONE_AUTO_DEPLOY") {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/apis", get(apis_list))
        .route("/apis/import", get(import_form).post(import_submit))
        .route("/apis/{id}", get(api_detail))
        .route("/apis/{id}/status", post(set_status))
        .route("/apis/{id}/upstream", post(set_upstream))
        .route("/apis/{id}/policies", post(set_policies))
        .route("/apis/{id}/export.json", get(export_json))
        .route("/apis/{id}/export.sig", get(export_sig))
        .route("/apis/{id}/export.pq", get(export_pq))
        .route("/pq", get(pq_page))
        .route("/pq/rotate", post(pq_rotate))
        .route("/authz", get(authz_page))
        .route("/authz/settings", post(authz_settings))
        .route("/login", get(login_form).post(login_submit))
        .route("/logout", post(logout))
        .route("/apis/{id}/export.yaml", get(export_yaml_route))
        .route("/apis/{id}/spec", get(spec_text))
        .route("/apis/{id}/subscribers", post(subscribe))
        .route("/apis/{id}/delete", post(delete_api))
        .route("/apis/{id}/clone", post(clone_api))
        .route("/apis/{id}/deploy", post(deploy_api))
        .route("/apis/{id}/rollback", post(rollback_api))
        .route("/apis/{id}/versions", get(versions_page))
        .route("/apis/{id}/versions/{n}", get(version_page))
        .route("/deployments", get(deployments_page))
        .route("/deploy-all", post(deploy_all))
        .route("/consumers", get(consumers_page).post(create_consumer))
        .route("/consumers/{id}/revoke", post(revoke_consumer))
        .route("/audit", get(audit_page))
        .route("/analytics", get(analytics_page))
        .route("/apis/{id}/preset", post(apply_preset))
        .route("/search", get(search_page))
        .route("/portal/{id}", get(portal_page))
        .route("/portal/{id}/reference.md", get(portal_markdown))
        .route("/identity", get(identity_overview))
        .route("/identity/clients", get(identity_clients))
        .route("/identity/saml-sps", get(identity_saml_sps))
        .route("/identity/saml-idps", get(identity_saml_idps))
        .route("/identity/attribute-maps", get(identity_attribute_maps))
        .route("/identity/bridge-routes", get(identity_bridge_routes))
        .route("/identity/sessions", get(identity_sessions))
        .route("/identity/monitoring", get(identity_monitoring))
        .route("/try", get(try_form).post(try_submit))
        // The control plane's pull endpoint: a machine caller (the data plane), authenticated
        // by the node secret rather than a console session.
        .route("/api/control-plane/apis", get(control_plane_apis))
        .route("/health", get(health))
        .route("/style.css", get(style_css))
        .route("/theme.js", get(theme_js))
        .route("/app.js", get(app_js))
        .layer(middleware::from_fn(trace_and_log))
        .with_state(state)
}

// --------------------------------------------------------------- tracing ----

#[derive(Clone, Debug)]
struct Trace {
    trace_id: String,
    parent_id: String,
    span_id: String,
    sampled: bool,
}

fn hex_id(prefix: u64, counter: u64, bytes: usize) -> String {
    let seed = std::process::id() as u64;
    let mut out = String::with_capacity(bytes * 2);
    let mut x = prefix ^ seed.rotate_left(17) ^ counter.wrapping_mul(0x9E3779B97F4A7C15);
    for i in 0..bytes {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let byte = ((x >> ((i % 8) * 8)) & 0xFF) as u8;
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn new_hex(bytes: usize) -> String {
    let n = SPAN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    hex_id(now, n, bytes)
}

/// Parse a W3C `traceparent`: `00-<32 hex>-<16 hex>-<2 hex>`.
pub fn parse_traceparent(value: &str) -> Option<(String, String, bool)> {
    let parts: Vec<&str> = value.trim().split('-').collect();
    if parts.len() != 4 {
        return None;
    }
    let (version, trace, parent, flags) = (parts[0], parts[1], parts[2], parts[3]);
    if version != "00" || trace.len() != 32 || parent.len() != 16 || flags.len() != 2 {
        return None;
    }
    if !trace.chars().all(|c| c.is_ascii_hexdigit())
        || !parent.chars().all(|c| c.is_ascii_hexdigit())
        || !flags.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    if trace.chars().all(|c| c == '0') || parent.chars().all(|c| c == '0') {
        return None;
    }
    Some((
        trace.to_ascii_lowercase(),
        parent.to_ascii_lowercase(),
        u8::from_str_radix(flags, 16).map(|f| f & 1 == 1).unwrap_or(false),
    ))
}

fn trace_from_request(req: &Request) -> Trace {
    let span_id = new_hex(8);
    if let Some((trace_id, parent_id, sampled)) = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_traceparent)
    {
        return Trace {
            trace_id,
            parent_id,
            span_id,
            sampled,
        };
    }
    Trace {
        trace_id: new_hex(16),
        parent_id: "0000000000000000".to_string(),
        span_id,
        sampled: false,
    }
}

fn route_family(path: &str) -> &'static str {
    if path == "/" {
        "home"
    } else if path == "/apis" || path == "/apis/import" {
        "apis"
    } else if path.starts_with("/apis/") {
        "api-detail"
    } else if path.starts_with("/identity") {
        "identity"
    } else if path.starts_with("/api/control-plane") {
        "control-plane"
    } else if path.starts_with("/try") {
        "try"
    } else if path.starts_with("/health") {
        "health"
    } else if path.starts_with("/style.css") {
        "static"
    } else {
        "other"
    }
}

async fn trace_and_log(req: Request, next: Next) -> Response {
    let trace = trace_from_request(&req);
    let started = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let route = route_family(&path);

    let mut resp = next.run(req).await;

    let status = resp.status().as_u16();
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let traceparent = format!(
        "00-{}-{}-{:02x}",
        trace.trace_id,
        trace.span_id,
        if trace.sampled { 1u8 } else { 0u8 }
    );
    if let Ok(v) = HeaderValue::from_str(&traceparent) {
        resp.headers_mut().insert("traceparent", v);
    }
    if let Ok(v) = HeaderValue::from_str(&trace.trace_id) {
        resp.headers_mut().insert("x-trace-id", v);
    }
    let log = serde_json::json!({
        "span": "http.request",
        "trace_id": trace.trace_id,
        "parent_span_id": trace.parent_id,
        "span_id": trace.span_id,
        "method": method.as_str(),
        "route": route,
        "http.route": route,
        "http.response.status_code": status,
        "url.path": path,
        "duration_ms": (elapsed_ms * 1000.0).round() / 1000.0,
    });
    eprintln!("{log}");
    otel::emit(
        "http.request",
        &trace.trace_id,
        &trace.span_id,
        &trace.parent_id,
        now_millis().saturating_sub(elapsed_ms as u64),
        now_millis(),
        &[
            ("http.request.method", method.as_str().into()),
            ("http.route", route.into()),
            ("http.response.status_code", status.into()),
            ("url.path", path.as_str().into()),
        ],
    );
    resp
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------- helpers ----

#[derive(Debug)]
pub struct AppError(String);

impl From<dashboard_core::Error> for AppError {
    fn from(e: dashboard_core::Error) -> Self {
        AppError(e.to_string())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let body = html! {
            h1 { "Something went wrong" }
            p { (self.0) }
            p { a href="/" { "Back to the dashboard" } }
        };
        (StatusCode::INTERNAL_SERVER_ERROR, Html(page("Error", body))).into_response()
    }
}

#[allow(dead_code)]
fn esc(s: &str) -> String {
    // Entities are assembled from pieces: written whole through a tool call they are decoded
    // back to the bare character (see AGENTS.md rule 4b in the gateway repo).
    s.chars()
        .map(|c| match c {
            '<' => concat!("&", "lt;").to_string(),
            '>' => concat!("&", "gt;").to_string(),
            '&' => concat!("&", "amp;").to_string(),
            '"' => concat!("&", "quot;").to_string(),
            _ => c.to_string(),
        })
        .collect::<String>()
}

fn page(title: &str, body: MaudHtml) -> String {
    let markup = html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " — Ironstone Dashboard" }
                // Before the stylesheet and without `defer`: the persisted skin is applied before
                // first paint, so a reload never flashes the default theme.
                script src="/theme.js" {}
                link rel="stylesheet" href="/style.css";
                script src="/app.js" defer {}
            }
            body {
                header .top {
                    a href="/" .brand { "Ironstone Dashboard" }
                    nav aria-label="Primary" {
                        a href="/" { "Overview" }
                        a href="/apis" { "APIs" }
                        a href="/apis/import" { "Import" }
                        a href="/deployments" { "Deployments" }
                        a href="/consumers" { "Consumers" }
                        a href="/identity" { "Identity" }
                        a href="/try" { "Playground" }
                        a href="/analytics" { "Analytics" }
                        a href="/pq" { "PQ" }
                        a href="/authz" { "Authz" }
                        a href="/audit" { "Audit" }
                        details class="navmenu" {
                            summary { "Help" }
                            div class="navmenu-panel" {
                                p .hint { "Read the summary strip first: green is enabled or healthy, amber is draft or disabled, red is an error. Mono identifiers are meant to be copied." }
                                a href="/identity" { "Identity overview" }
                                a href="/identity/clients" { "OIDC clients" }
                                a href="/identity/saml-sps" { "SAML SPs" }
                                a href="/identity/saml-idps" { "SAML IdPs" }
                                a href="/identity/monitoring" { "Identity monitoring" }
                                a href="/apis/import" { "Import an OpenAPI spec" }
                            }
                        }
                    }
                    form class="navsearch" method="get" action="/search" {
                        input type="search" name="q" placeholder="Search APIs and routes";
                    }
                    select id="theme-switch" .themeswitch aria-label="Skin" {
                        option value="" { "Theme: default" }
                        option value="corporate" { "Corporate" }
                        option value="store" { "Store" }
                        option value="merixconnect" { "MerixConnect" }
                    }
                }
                main { (body) }
                footer .foot {
                    p { "Ironstone Gateway dashboard — OpenAPI 3.x in, gateway routes out. No Node, no npm; this page is rendered by Rust." }
                }
            }
        }
    };
    markup.into_string()
}

fn not_found(msg: &str) -> Response {
    let body = html! {
        h1 { "Not found" }
        p { (msg) }
        p { a href="/apis" { "All APIs" } }
    };
    (StatusCode::NOT_FOUND, Html(page("Not found", body))).into_response()
}

// ----------------------------------------------------------------- routes ----

async fn home(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Result<Html<String>, AppError> {
    let (stats, apis) = {
        let store = st.store.lock().unwrap();
        (store.stats()?, store.list()?)
    };
    let apis: Vec<_> = apis
        .into_iter()
        .filter(|a| view_denial(&st, &headers, &a.id, &a.tenant).is_none())
        .collect();
    let body = html! {
        h1 { "Ironstone Dashboard" }
        p .lede { "Build gateway APIs from OpenAPI specs: import a spec, review the routes, choose the policies, export the provisioning document." }
        div .cards {
            div .card {
                span .num { (stats.apis) }
                span .label { "APIs" }
            }
            div .card {
                span .num { (stats.routes) }
                span .label { "routes" }
            }
            div .card {
                span .num { (stats.published) }
                span .label { "published" }
            }
        }
        p .actions {
            a .btn href="/apis/import" { "Import an OpenAPI spec" }
            a .btn.ghost href="/apis" { "Browse APIs" }
            a .btn.ghost href="/try" { "Try a route" }
        }
        @if apis.is_empty() {
            p .empty { "No APIs yet. Import an OpenAPI 3.x spec (YAML or JSON) to create the first one." }
        } @else {
            h2 { "Recent APIs" }
            table {
                thead { tr { th { "API" } th { "Version" } th { "Status" } th { "Routes" } th { "Upstream" } } }
                tbody {
                    @for a in &apis {
                        tr {
                            td { a href={ "/apis/" (a.id) } { (a.title) } span .mono { " " (a.id) } }
                            td { (a.version) }
                            td { span class=(format!("badge {}", a.status.as_str())) { (a.status.as_str()) } }
                            td .num { (a.routes) }
                            td .mono { (a.upstream) }
                        }
                    }
                }
            }
        }
    };
    Ok(Html(page("Overview", body)))
}

async fn apis_list(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Result<Html<String>, AppError> {
    let apis = {
        let store = st.store.lock().unwrap();
        store.list()?
    };
    let apis: Vec<_> = apis
        .into_iter()
        .filter(|a| view_denial(&st, &headers, &a.id, &a.tenant).is_none())
        .collect();
    let body = html! {
        div .row {
            h1 { "APIs" }
            a .btn href="/apis/import" { "Import OpenAPI" }
        }
        @if apis.is_empty() {
            p .empty { "No APIs yet." }
        } @else {
            table {
                thead { tr { th { "Tenant" } th { "API" } th { "Id" } th { "Version" } th { "Status" } th { "Routes" } th { "Base path" } th { "Upstream" } th { "Updated" } } }
                tbody {
                    @for a in &apis {
                        tr {
                            td .mono { (a.tenant) }
                            td { a href={ "/apis/" (a.id) } { (a.title) } }
                            td .mono { (a.id) }
                            td { (a.version) }
                            td { span class=(format!("badge {}", a.status.as_str())) { (a.status.as_str()) } }
                            td .num { (a.routes) }
                            td .mono { (a.base_path) }
                            td .mono { (a.upstream) }
                            td .mono { (a.updated_at) }
                        }
                    }
                }
            }
        }
    };
    Ok(Html(page("APIs", body)))
}

async fn import_form() -> Html<String> {
    let body = html! {
        h1 { "Import an OpenAPI spec" }
        p .lede { "Paste an OpenAPI 3.x document, YAML or JSON. The spec is validated before anything is stored." }
        form method="post" action="/apis/import" {
            div class="id-field" data-reveal="" style="--i:0" {
                label for="spec" { "OpenAPI 3.x document" }
                textarea id="spec" name="spec" rows="16" spellcheck="false" placeholder="openapi: 3.0.3\ninfo:\n  title: Pet Store\n  version: '1.0.0'\npaths: ..." {}
            }
            div .grid2 {
                div class="id-field" data-reveal="" style="--i:1" {
                    label for="id" { "API id (optional — derived from the title)" }
                    input id="id" name="id" type="text" placeholder="pet-store";
                }
                div class="id-field" data-reveal="" style="--i:2" {
                    label for="upstream" { "Upstream (optional — default when the spec has no servers)" }
                    input id="upstream" name="upstream" type="text" placeholder="https://pets.internal";
                }
            }
            div .grid2 {
                div class="id-field" data-reveal="" style="--i:3" {
                    label for="tenant" { "Tenant (optional — default when blank)" }
                    input id="tenant" name="tenant" type="text" placeholder="default";
                }
            }
            button .btn type="submit" data-reveal="" style="--i:4" { "Validate and save" }
        }
        p .hint { "The import refuses a spec that disagrees with itself: an undeclared path parameter, a path parameter that is not required: true, or a duplicate operationId." }
    };
    Html(page("Import OpenAPI", body))
}

#[derive(Deserialize)]
struct ImportForm {
    spec: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    upstream: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
}

async fn import_submit(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<ImportForm>,
) -> Result<Response, AppError> {
    let now = dashboard_core::now_rfc3339();
    let upstream = form.upstream.unwrap_or_default();
    let tenant = form
        .tenant
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| dashboard_core::model::DEFAULT_TENANT.to_string());
    if let Some(d) = gate_import(
        &st,
        &headers,
        &tenant,
        &sha256_hex(&form.spec),
        "importSpec",
        "import",
    ) {
        return Ok(forbidden("Import denied", &d, "/apis/import"));
    }
    match import_document(&form.spec, form.id.as_deref(), &upstream, &now) {
        Ok(mut outcome) => {
            outcome.api.tenant = tenant.clone();
            let id = outcome.api.id.clone();
            let warnings = outcome.report.warnings.clone();
            {
                let mut store = st.store.lock().unwrap();
                store.save(&outcome, &form.spec)?;
                store.audit(
                    &now,
                    "dashboard",
                    "api.import",
                    &id,
                    &format!("{} routes in tenant {tenant}", outcome.report.operations),
                )?;
                // the relationship the api:viewer/editor derivations need
                let mut rels = st.relations.lock().unwrap();
                let _ = rels.write(&store, &api_belongs_to(&id, &tenant));
            }
            // `IRONSTONE_AUTO_DEPLOY`: deliver the new API straight away so the gateway picks it
            // up without a second click. It goes through `deliver` — the same authorization,
            // reason, immutable version and deployment ledger as a manual deploy — so a refusal
            // in enforce mode leaves the import stored and is audited, not silently skipped.
            if st.auto_deploy {
                let _ = deliver(
                    &st,
                    &headers,
                    &outcome.api,
                    export_document(&outcome.api),
                    AUTO_DEPLOY_IMPORT_REASON,
                    "deploy",
                )?;
            }
            if warnings.is_empty() {
                Ok(Redirect::to(&format!("/apis/{id}")).into_response())
            } else {
                // show the warnings on the detail page via query string
                Ok(Redirect::to(&format!(
                    "/apis/{id}?warnings={}",
                    warnings.len()
                ))
                .into_response())
            }
        }
        Err(e) => {
            let body = html! {
                h1 { "Import refused" }
                div .error {
                    p { "The spec was not stored." }
                    pre { (e.to_string()) }
                }
                p { a .btn href="/apis/import" { "Try again" } }
            };
            Ok((StatusCode::UNPROCESSABLE_ENTITY, Html(page("Import refused", body))).into_response())
        }
    }
}

#[derive(Deserialize)]
struct WarningsQuery {
    #[serde(default)]
    warnings: Option<usize>,
    #[serde(default)]
    deployed: Option<i64>,
    #[serde(default)]
    ok: Option<u8>,
}

async fn api_detail(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<WarningsQuery>,
) -> Result<Response, AppError> {
    let (api, deployed, next_version, version_count) = {
        let store = st.store.lock().unwrap();
        (
            store.get(&id)?,
            store.latest_deployed(&id)?,
            store.next_version(&id)?,
            store.version_count(&id)?,
        )
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = view_denial(&st, &headers, &api.id, &api.tenant) {
        return Ok(forbidden("Not visible", &d, "/apis"));
    }
    let body = html! {
        p .crumb { a href="/apis" { "APIs" } " / " span .mono { (api.id) } }
        div .row {
            div {
                h1 { (api.title) }
                p .meta {
                    "tenant " span .mono { (api.tenant) } " · " span .mono { (api.id) } " · v" (api.version) " · OpenAPI " (api.openapi_version) " · base path " span .mono { (api.base_path) }
                }
            }
            div .right {
                span class=(format!("badge {}", api.status.as_str())) { (api.status.as_str()) }
                form method="post" action={ "/apis/" (api.id) "/status" } {
                    @if api.status == Status::Published {
                        input type="hidden" name="status" value="draft";
                        button .btn.ghost type="submit" data-reveal="" style="--i:0" { "Unpublish" }
                    } @else {
                        input type="hidden" name="status" value="published";
                        button .btn type="submit" data-reveal="" style="--i:0" { "Publish" }
                    }
                }
            }
        }
        @if let Some(n) = q.warnings.filter(|n| *n > 0) {
            div .warn { "Imported with " (n) " warning(s) — missing operationId values are synthesised; see the table." }
        }
        @if let Some(v) = q.deployed {
            @if q.ok == Some(1) {
                div .good { "Deployed v" (v) " to " span .mono { (st.target.describe()) } " — see " a href="/deployments" { "the ledger" } "." }
            } @else {
                div .error { "The deployment of v" (v) " failed. " a href="/deployments" { "Read the ledger" } " for what the target said." }
            }
        }
        @if let Some(d) = &api.description {
            p .lede { (d) }
        }
        div .panel {
            h2 { "Upstream" }
            form class="inline" method="post" action={ "/apis/" (api.id) "/upstream" } {
                input type="text" name="upstream" value=(api.upstream) placeholder="https://pets.internal" data-reveal="" style="--i:0";
                button .btn type="submit" data-reveal="" style="--i:1" { "Save upstream" }
            }
            p .hint { "Every route forwards to this host unless the gateway is configured with a per-route backend." }
        }
        div .panel {
            h2 { "Export" }
            p {
                a .btn.ghost href={ "/apis/" (api.id) "/export.json" } { "Provisioning document (JSON)" }
                " "
                a .btn.ghost href={ "/apis/" (api.id) "/export.yaml" } { "Provisioning document (YAML)" }
                " "
                a .btn.ghost href={ "/apis/" (api.id) "/spec" } { "Original spec" }
            }
            p .hint { "Spec SHA-256 " span .mono { (api.spec_sha256) } " — the routes below came from this document." }
        }
        div .panel {
            h2 { "Deployment" }
            @match &deployed {
                Some(d) => {
                    p {
                        "The gateway is serving " span .mono { "v" (d.version) }
                        " — deployed " span .mono { (d.finished_at) }
                        " to " span .mono { (d.target) }
                        @if let Some(r) = &d.gateway_ref { " · ref " span .mono { (r) } }
                    }
                }
                None => {
                    p .empty { "Never deployed to the gateway." }
                }
            }
            form class="inline" method="post" action={ "/apis/" (api.id) "/deploy" } {
                input type="text" name="reason" placeholder="why — at least 8 characters" data-reveal="" style="--i:0";
                button .btn type="submit" data-reveal="" style="--i:1" { "Deploy v" (next_version) " to the gateway" }
            }
            p .hint {
                "Each deployment records a new immutable version with its SHA-256 and the reason given; "
                "there is no cap on versions or on deployments. Target: " span .mono { (st.target.describe()) }
            }
            p {
                a .btn.ghost href={ "/apis/" (api.id) "/versions" } { "Versions (" (version_count) ")" }
            }
        }
        div .panel {
            h2 { "Apply a policy preset to every route" }
            form class="inline" method="post" action={ "/apis/" (api.id) "/preset" } {
                select name="preset" data-reveal="" style="--i:0" {
                    option value="public" { "Public — no auth, rate limit, CORS, OTel" }
                    option value="internal" { "Internal — auth, rate limit, daily quota, spike arrest, validate, OTel" }
                    option value="cached" { "Cached — auth, rate limit, response cache, OTel" }
                }
                button .btn type="submit" data-reveal="" style="--i:1" { "Apply preset" }
            }
            p .hint { "One click overrides the per-route policies for the whole API; each route can still be edited below." }
        }
        h2 { "Routes (" (api.routes.len()) ")" }
        @if api.routes.is_empty() {
            p .empty { "No routes." }
        } @else {
            table .routes {
                thead { tr { th { "Method" } th { "Path" } th { "Operation" } th { "Upstream path" } th { "Responses" } th { "Policies" } } }
                tbody {
                    @for r in &api.routes {
                        tr {
                            td { span class=(format!("method {}", r.method.as_str())) { (r.method.as_str()) } }
                            td .mono { (r.path) }
                            td .mono { (r.operation_id) }
                            td .mono { (r.upstream_path) }
                            td .mono {
                                @for (i, c) in r.responses.iter().enumerate() {
                                    @if i > 0 { " " }
                                    (c)
                                }
                            }
                            td { (r.policies.summary()) }
                        }
                        tr .policy-row {
                            td colspan="6" {
                                details {
                                    summary { "Edit policies for " (r.method.as_str()) " " (r.path) }
                                    form class="policies" method="post" action={ "/apis/" (api.id) "/policies" } data-reveal="" style="--i:0" {
                                        input type="hidden" name="route" value=(r.id);
                                        label {
                                            input type="checkbox" name="auth_required" checked[r.policies.auth_required] { " " } "Require authentication"
                                        }
                                        label {
                                            input type="checkbox" name="cache" checked[r.policies.cache] { " " } "Cache responses"
                                        }
                                        label {
                                            input type="checkbox" name="otel" checked[r.policies.otel] { " " } "OpenTelemetry span"
                                        }
                                        label {
                                            input type="checkbox" name="cors" checked[r.policies.cors] { " " } "CORS"
                                        }
                                        label {
                                            input type="checkbox" name="rate_enabled" checked[r.policies.rate_limit.is_some()] { " " } "Rate limit"
                                        }
                                        label .num {
                                            "requests "
                                            input type="number" name="rate_requests" min="1" value=(r.policies.rate_limit.map(|l| l.requests).unwrap_or(60));
                                        }
                                        label .num {
                                            "per seconds "
                                            input type="number" name="rate_window" min="1" value=(r.policies.rate_limit.map(|l| l.window_seconds).unwrap_or(60));
                                        }
                                        label {
                                            input type="checkbox" name="quota_enabled" checked[r.policies.quota.is_some()] { " " } "Quota"
                                        }
                                        label .num {
                                            "requests "
                                            input type="number" name="quota_requests" min="1" value=(r.policies.quota.map(|q| q.requests).unwrap_or(100000));
                                        }
                                        label .num {
                                            "per seconds "
                                            input type="number" name="quota_period" min="1" value=(r.policies.quota.map(|q| q.period_seconds).unwrap_or(86400));
                                        }
                                        label {
                                            input type="checkbox" name="spike_arrest" checked[r.policies.spike_arrest] { " " } "Spike arrest"
                                        }
                                        label {
                                            input type="checkbox" name="validate_request" checked[r.policies.validate_request] { " " } "Validate required params"
                                        }
                                        label {
                                            input type="checkbox" name="mock_enabled" checked[r.policies.mock.is_some()] { " " } "Mock response"
                                        }
                                        label .num {
                                            "status "
                                            input type="number" name="mock_status" min="100" max="599" value=(r.policies.mock.as_ref().map(|m| m.status).unwrap_or(200));
                                        }
                                        label {
                                            "body "
                                            input type="text" name="mock_body" value=(r.policies.mock.as_ref().map(|m| m.body.as_str()).unwrap_or(""));
                                        }
                                        label {
                                            input type="checkbox" name="pq_required" checked[r.policies.pq_required] { " " } "Require post-quantum envelope (ML-KEM-768)"
                                        }
                                        label {
                                            input type="checkbox" name="mtls_enabled" checked[r.policies.mtls.is_some()] { " " } "Require a client certificate (mTLS)"
                                        }
                                        label .num {
                                            "trust anchor "
                                            input type="text" name="mtls_trust_anchor" value=(r.policies.mtls.as_ref().map(|m| m.trust_anchor.as_str()).unwrap_or(DEFAULT_TRUST_ANCHOR));
                                        }
                                        button .btn type="submit" { "Save policies" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    Ok(Html(page(&api.title, body)).into_response())
}

#[derive(Deserialize)]
struct StatusForm {
    status: String,
}

async fn set_status(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Form(form): Form<StatusForm>,
) -> Result<Response, AppError> {
    let status = Status::parse(&form.status).unwrap_or(Status::Draft);
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    let (cedar, relation) = if status == Status::Published {
        ("publish", "publisher")
    } else {
        ("edit", "editor")
    };
    if let Some(d) = gate_api_change(&st, &headers, &api, cedar, relation, &id) {
        return Ok(forbidden("Status change denied", &d, &format!("/apis/{id}")));
    }
    {
        let now = dashboard_core::now_rfc3339();
        let store = st.store.lock().unwrap();
        store.set_status(&id, status, &now)?;
        store.audit(&now, "dashboard", "api.status", &id, status.as_str())?;
    }
    // `IRONSTONE_AUTO_DEPLOY`: publishing is when an API is meant to be live, so deliver it
    // through the same gate, reason, version and ledger as a manual deploy. A denial in enforce
    // mode leaves the publish in place (audited by `deliver`) and redirects without a version.
    if st.auto_deploy && status == Status::Published {
        let api = {
            let store = st.store.lock().unwrap();
            store.get(&id)?
        };
        if let Some(api) = api {
            let d = deliver(
                &st,
                &headers,
                &api,
                export_document(&api),
                AUTO_DEPLOY_PUBLISH_REASON,
                "deploy",
            )?;
            if let Some(v) = d.version {
                let ok = d.outcome.map(|o| o.ok).unwrap_or(false);
                let back = format!("/apis/{id}?deployed={v}&ok={}", if ok { 1 } else { 0 });
                return Ok(Redirect::to(&back).into_response());
            }
        }
    }
    Ok(Redirect::to(&format!("/apis/{id}")).into_response())
}

#[derive(Deserialize)]
struct UpstreamForm {
    upstream: String,
}

async fn set_upstream(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Form(form): Form<UpstreamForm>,
) -> Result<Response, AppError> {
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = gate_api_change(&st, &headers, &api, "edit", "editor", &id) {
        return Ok(forbidden("Upstream change denied", &d, &format!("/apis/{id}")));
    }
    {
        let now = dashboard_core::now_rfc3339();
        let store = st.store.lock().unwrap();
        store.set_upstream(&id, form.upstream.trim(), &now)?;
        store.audit(&now, "dashboard", "api.upstream", &id, form.upstream.trim())?;
    }
    Ok(Redirect::to(&format!("/apis/{id}")).into_response())
}

#[derive(Deserialize)]
struct PoliciesForm {
    route: String,
    #[serde(default)]
    auth_required: Option<String>,
    #[serde(default)]
    cache: Option<String>,
    #[serde(default)]
    otel: Option<String>,
    #[serde(default)]
    cors: Option<String>,
    #[serde(default)]
    rate_enabled: Option<String>,
    #[serde(default)]
    rate_requests: Option<u32>,
    #[serde(default)]
    rate_window: Option<u32>,
    #[serde(default)]
    quota_enabled: Option<String>,
    #[serde(default)]
    quota_requests: Option<u32>,
    #[serde(default)]
    quota_period: Option<u32>,
    #[serde(default)]
    spike_arrest: Option<String>,
    #[serde(default)]
    validate_request: Option<String>,
    #[serde(default)]
    mock_enabled: Option<String>,
    #[serde(default)]
    mock_status: Option<u16>,
    #[serde(default)]
    mock_body: Option<String>,
    #[serde(default)]
    pq_required: Option<String>,
    #[serde(default)]
    mtls_enabled: Option<String>,
    #[serde(default)]
    mtls_trust_anchor: Option<String>,
}

async fn set_policies(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Form(form): Form<PoliciesForm>,
) -> Result<Response, AppError> {
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = gate_api_change(&st, &headers, &api, "edit", "editor", &id) {
        return Ok(forbidden("Policy edit denied", &d, &format!("/apis/{id}")));
    }
    // The mutualTLS requirement comes from the spec's `securitySchemes` (the import, `auth.mtls`)
    // and this form does not edit it yet — keep what the route already carries so an unrelated
    // policy edit cannot erase the client-certificate requirement.
    let existing_mtls = api
        .routes
        .iter()
        .find(|r| r.id == form.route)
        .and_then(|r| r.policies.mtls.clone());
    let policies = Policies {
        auth_required: form.auth_required.is_some(),
        rate_limit: if form.rate_enabled.is_some() {
            Some(RateLimit {
                requests: form.rate_requests.unwrap_or(60).max(1),
                window_seconds: form.rate_window.unwrap_or(60).max(1),
            })
        } else {
            None
        },
        quota: if form.quota_enabled.is_some() {
            Some(Quota {
                requests: form.quota_requests.unwrap_or(100_000).max(1),
                period_seconds: form.quota_period.unwrap_or(86_400).max(1),
            })
        } else {
            None
        },
        spike_arrest: form.spike_arrest.is_some(),
        cache: form.cache.is_some(),
        otel: form.otel.is_some(),
        cors: form.cors.is_some(),
        validate_request: form.validate_request.is_some(),
        mock: if form.mock_enabled.is_some() {
            Some(Mock {
                status: form.mock_status.unwrap_or(200),
                body: form.mock_body.unwrap_or_default(),
            })
        } else {
            None
        },
        pq_required: form.pq_required.is_some(),
        // The client-certificate requirement is edited here like every other security switch:
        // untick it and the API no longer asks for one. The trust anchor is a *name*, not a path.
        mtls: if form.mtls_enabled.is_some() {
            Some(MtlsPolicy {
                trust_anchor: form
                    .mtls_trust_anchor
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_TRUST_ANCHOR)
                    .to_string(),
                require_uri_san: existing_mtls
                    .as_ref()
                    .map(|m| m.require_uri_san)
                    .unwrap_or(false),
            })
        } else {
            None
        },
    };
    {
        let now = dashboard_core::now_rfc3339();
        let store = st.store.lock().unwrap();
        store.set_route_policies(&id, &form.route, &policies, &now)?;
        store.audit(&now, "dashboard", "route.policies", &format!("{id} {}", form.route), &policies.summary())?;
    }
    Ok(Redirect::to(&format!("/apis/{id}")).into_response())
}

#[derive(Deserialize)]
struct PresetForm {
    preset: String,
}

async fn apply_preset(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Form(form): Form<PresetForm>,
) -> Result<Response, AppError> {
    let Some(preset) = Preset::parse(&form.preset) else {
        return Ok((StatusCode::BAD_REQUEST, "unknown preset").into_response());
    };
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = gate_api_change(&st, &headers, &api, "edit", "editor", &id) {
        return Ok(forbidden("Preset denied", &d, &format!("/apis/{id}")));
    }
    let now = dashboard_core::now_rfc3339();
    {
        let store = st.store.lock().unwrap();
        let p = preset.policies();
        // The routes are the ones the API had when it was read above; a second read would only
        // have a race to answer for.
        for r in &api.routes {
            store.set_route_policies(&id, &r.id, &p, &now)?;
        }
        store.audit(&now, "dashboard", "api.preset", &id, &form.preset)?;
    }
    Ok(Redirect::to(&format!("/apis/{id}")).into_response())
}

async fn export_json(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = view_denial(&st, &headers, &api.id, &api.tenant) {
        return Ok(forbidden("Not visible", &d, "/apis"));
    }
    let doc = export_document(&api);
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        String::from_utf8(export_bytes(&doc)).unwrap_or_default(),
    )
        .into_response())
}

/// The exact bytes of a provisioning document: what `/export.json` serves, what
/// `/export.sig` signs and what `/export.pq` seals.
///
/// These three used to disagree — the JSON endpoint pretty-printed while the signature was taken
/// over the compact form — so a consumer that verified the file it downloaded always failed. One
/// function, one byte sequence.
fn export_bytes(doc: &serde_json::Value) -> Vec<u8> {
    serde_json::to_string_pretty(doc).unwrap_or_default().into_bytes()
}

async fn export_yaml_route(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = view_denial(&st, &headers, &api.id, &api.tenant) {
        return Ok(forbidden("Not visible", &d, "/apis"));
    }
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
        export_yaml(&api),
    )
        .into_response())
}

async fn spec_text(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = view_denial(&st, &headers, &api.id, &api.tenant) {
        return Ok(forbidden("Not visible", &d, "/apis"));
    }
    let text = {
        let store = st.store.lock().unwrap();
        store.spec_text(&id)?
    };
    // `store.get` above proved the row exists and `spec_text` is NOT NULL on the same row, so
    // there is no "API without a spec" state to answer 404 for.
    let text = text.unwrap_or_default();
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text,
    )
        .into_response())
}

async fn try_form(State(st): State<Arc<AppState>>) -> Result<Html<String>, AppError> {
    let apis = {
        let store = st.store.lock().unwrap();
        store.list()?
    };
    let body = html! {
        h1 { "Try a route" }
        p .lede { "Type a method and a concrete path. The dashboard matches it against the stored route tables the way the gateway will." }
        form class="inline" method="post" action="/try" {
            select name="api" data-reveal="" style="--i:0" {
                @for a in &apis {
                    option value=(a.id) { (a.title) " (" (a.id) ")" }
                }
            }
            select name="method" data-reveal="" style="--i:1" {
                @for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
                    option value=(m) { (m) }
                }
            }
            input type="text" name="path" placeholder="/pets/42" value="/pets/42" data-reveal="" style="--i:2";
            input type="text" name="key" placeholder="API key (optional)" data-reveal="" style="--i:3";
            label data-reveal="" style="--i:4" { input type="checkbox" name="pq" { " " } "PQ envelope" }
            button .btn type="submit" data-reveal="" style="--i:5" { "Match" }
        }
        @if apis.is_empty() {
            p .empty { "Import an API first." }
        }
    };
    Ok(Html(page("Try a route", body)))
}

#[derive(Deserialize)]
struct TryForm {
    api: String,
    method: String,
    path: String,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    pq: Option<String>,
}

async fn try_submit(
    State(st): State<Arc<AppState>>,
    Form(form): Form<TryForm>,
) -> Result<Html<String>, AppError> {
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&form.api)?
    };
    let method = Method::parse(&form.method).unwrap_or(Method::Get);
    let key = form.key.unwrap_or_default();
    let (has_key, subscribed) = {
        let store = st.store.lock().unwrap();
        match store.consumer_for_key(&key)? {
            Some(c) => {
                let subscribed = store.is_subscribed(&c.id, &form.api)?;
                (true, subscribed)
            }
            None => (false, false),
        }
    };

    let pq = form.pq.is_some();
    let sim = api.as_ref().map(|a| simulate_with(a, method, &form.path, has_key, subscribed, pq));
    if let Some(sim) = &sim {
        let now = dashboard_core::now_rfc3339();
        let store = st.store.lock().unwrap();
        store.record_call(
            &now,
            &form.api,
            sim.route.as_ref().map(|r| r.id.as_str()),
            method.as_str(),
            &form.path,
            sim.status,
            "dashboard",
        )?;
    }
    let body = html! {
        h1 { "Playground" }
        p .lede { (method.as_str()) " " (form.path) " against " span .mono { (form.api) } }
        @match sim {
            Some(sim) => {
                div .panel {
                    p class=(format!("status s{}", sim.status)) {
                        strong { "The gateway would answer " (sim.status) }
                    }
                    @if let Some(route) = &sim.route {
                        p .meta { "route " span .mono { (route.method.as_str()) " " (route.path) } " · operationId " span .mono { (route.operation_id) } }
                        p .meta { "policies: " (route.policies.summary()) }
                    }
                    @if let Some(url) = &sim.upstream_url {
                        p .meta { "forward to " span .mono { (url) } }
                    }
                    @if !sim.params.is_empty() {
                        table {
                            thead { tr { th { "Parameter" } th { "Value" } } }
                            tbody {
                                @for (k, v) in &sim.params {
                                    tr { td .mono { (k) } td .mono { (v) } }
                                }
                            }
                        }
                    }
                    h2 { "Why" }
                    ol .trace {
                        @for t in &sim.trace { li { (t) } }
                    }
                }
            }
            None => {
                div .error { p { "No API with that id." } }
            }
        }
        p { a .btn href="/try" { "Try another" } }
    };
    Ok(Html(page("Playground", body)))
}

// -------------------------------------------------------------- consumers ----

async fn consumers_page(State(st): State<Arc<AppState>>) -> Result<Html<String>, AppError> {
    let (consumers, apis) = {
        let store = st.store.lock().unwrap();
        (store.list_consumers()?, store.list()?)
    };
    let body = html! {
        h1 { "Consumers" }
        p .lede { "Applications that hold a key. A consumer can call an API only when subscribed to it." }
        form class="inline" method="post" action="/consumers" {
            input type="text" name="name" placeholder="Consumer name (e.g. Reporting Service)" required data-reveal="" style="--i:0";
            input type="text" name="email" placeholder="owner@example.com (optional)" data-reveal="" style="--i:1";
            select name="api" data-reveal="" style="--i:2" {
                option value="" { "No subscription yet" }
                @for a in &apis { option value=(a.id) { (a.title) " (" (a.id) ")" } }
            }
            button .btn type="submit" data-reveal="" style="--i:3" { "Create consumer" }
        }
        @if consumers.is_empty() {
            p .empty { "No consumers yet." }
        } @else {
            table {
                thead { tr { th { "Consumer" } th { "Id" } th { "Owner" } th { "API key" } th { "Status" } th { "Created" } th {} } }
                tbody {
                    @for c in &consumers {
                        tr {
                            td { (c.name) }
                            td .mono { (c.id) }
                            td .mono { (c.email.as_deref().unwrap_or("—")) }
                            td .mono { (c.key) }
                            td {
                                @if c.revoked { span class="badge draft" { "revoked" } }
                                @else { span class="badge published" { "active" } }
                            }
                            td .mono { (c.created_at) }
                            td {
                                @if !c.revoked {
                                    form method="post" action={ "/consumers/" (c.id) "/revoke" } {
                                        button .btn.ghost type="submit" data-reveal="" style="--i:0" { "Revoke" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        p .hint { "Keys are minted by this console for the pilot. In production the gateway's own key store mints them." }
    };
    Ok(Html(page("Consumers", body)))
}

#[derive(Deserialize)]
struct CreateConsumerForm {
    name: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    api: Option<String>,
}

async fn create_consumer(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<CreateConsumerForm>,
) -> Result<Response, AppError> {
    let now = dashboard_core::now_rfc3339();
    if let Some(d) = gate_import(&st, &headers, "default", "", "manageIdentity", "consumer") {
        return Ok(forbidden("Consumer creation denied", &d, "/consumers"));
    }
    let email = form.email.as_deref().filter(|e| !e.trim().is_empty());
    {
        let store = st.store.lock().unwrap();
        let c = store.create_consumer(&form.name, email, &now)?;
        if let Some(api) = form.api.as_deref().filter(|a| !a.is_empty()) {
            store.subscribe(&c.id, api)?;
        }
        store.audit(&now, "dashboard", "consumer.create", &c.id, &c.name)?;
    }
    Ok(Redirect::to("/consumers").into_response())
}

async fn revoke_consumer(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let now = dashboard_core::now_rfc3339();
    if let Some(d) = gate_import(&st, &headers, "default", "", "manageIdentity", &id) {
        return Ok(forbidden("Consumer revocation denied", &d, "/consumers"));
    }
    {
        let store = st.store.lock().unwrap();
        store.revoke_consumer(&id)?;
        store.audit(&now, "dashboard", "consumer.revoke", &id, "")?;
    }
    Ok(Redirect::to("/consumers").into_response())
}

#[derive(Deserialize)]
struct SubscribeForm {
    consumer: String,
    action: String,
}

async fn subscribe(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Form(form): Form<SubscribeForm>,
) -> Result<Response, AppError> {
    let now = dashboard_core::now_rfc3339();
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = gate_api_change(&st, &headers, &api, "edit", "editor", &id) {
        return Ok(forbidden("Subscription change denied", &d, &format!("/apis/{id}")));
    }
    {
        let store = st.store.lock().unwrap();
        if form.action == "unsubscribe" {
            store.unsubscribe(&form.consumer, &id)?;
            store.audit(&now, "dashboard", "subscription.remove", &id, &form.consumer)?;
        } else {
            store.subscribe(&form.consumer, &id)?;
            store.audit(&now, "dashboard", "subscription.add", &id, &form.consumer)?;
        }
    }
    Ok(Redirect::to(&format!("/apis/{id}")).into_response())
}

// -------------------------------------------------------------------- api ops ----

async fn delete_api(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let now = dashboard_core::now_rfc3339();
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = gate_api_change(&st, &headers, &api, "edit", "editor", &id) {
        return Ok(forbidden("Delete denied", &d, &format!("/apis/{id}")));
    }
    {
        let store = st.store.lock().unwrap();
        store.delete(&id)?;
        store.audit(&now, "dashboard", "api.delete", &id, "")?;
    }
    Ok(Redirect::to("/apis").into_response())
}

async fn clone_api(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let now = dashboard_core::now_rfc3339();
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = gate_api_change(&st, &headers, &api, "edit", "editor", &id) {
        return Ok(forbidden("Clone denied", &d, &format!("/apis/{id}")));
    }
    let new_id = {
        let mut store = st.store.lock().unwrap();
        let Some(api) = store.get(&id)? else {
            return Ok(not_found(&format!("no API with id '{id}'")));
        };
        let new_id = format!("{id}-copy");
        let mut copy = api.clone();
        copy.id = new_id.clone();
        copy.title = format!("{} (copy)", api.title);
        copy.status = Status::Draft;
        copy.created_at = now.clone();
        copy.updated_at = now.clone();
        // save through the same importer-shaped outcome: build an outcome with the copy
        let outcome = dashboard_core::ImportOutcome {
            api: copy.clone(),
            report: dashboard_core::ImportReport {
                openapi_version: copy.openapi_version.clone(),
                title: copy.title.clone(),
                version: copy.version.clone(),
                base_path: copy.base_path.clone(),
                upstream: copy.upstream.clone(),
                operations: copy.routes.len(),
                warnings: Vec::new(),
            },
        };
        let spec = store.spec_text(&id)?.unwrap_or_default();
        store.save(&outcome, &spec)?;
        store.audit(&now, "dashboard", "api.clone", &new_id, &id)?;
        new_id
    };
    Ok(Redirect::to(&format!("/apis/{new_id}")).into_response())
}

// ------------------------------------------------------------------ portal ----

async fn portal_page(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    let md = dashboard_core::reference_markdown(&api);
    let body = html! {
        p .crumb { a href="/apis" { "APIs" } " / " a href={ "/apis/" (api.id) } { (api.id) } " / portal" }
        p .actions {
            a .btn.ghost href={ "/portal/" (api.id) "/reference.md" } { "Raw Markdown" }
        }
        pre .portal { (md) }
    };
    Ok(Html(page(&format!("{} — API reference", api.title), body)).into_response())
}

async fn portal_markdown(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        dashboard_core::reference_markdown(&api),
    )
        .into_response())
}

// ------------------------------------------------------------------- audit ----

async fn audit_page(State(st): State<Arc<AppState>>) -> Result<Html<String>, AppError> {
    let events = {
        let store = st.store.lock().unwrap();
        store.recent_audit(200)?
    };
    let body = html! {
        h1 { "Audit" }
        p .lede { "Every change the dashboard makes, newest first. In production the actor is the signed-in operator; today it records 'dashboard'." }
        @if events.is_empty() {
            p .empty { "No changes recorded yet." }
        } @else {
            (scroll_pane(html! {
                table {
                    thead { tr { th { "When" } th { "Actor" } th { "Action" } th { "Target" } th { "Detail" } } }
                    tbody {
                        @for e in &events {
                            tr {
                                td .mono { (e.at) }
                                td { (e.actor) }
                                td .mono { (e.action) }
                                td .mono { (e.target) }
                                td { (e.detail) }
                            }
                        }
                    }
                }
            }))
        }
    };
    Ok(Html(page("Audit", body)))
}

// ------------------------------------------------------------------ search ----

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: Option<String>,
}

async fn search_page(
    State(st): State<Arc<AppState>>,
    Query(q): Query<SearchQuery>,
) -> Result<Html<String>, AppError> {
    let needle = q.q.unwrap_or_default();
    let results = if needle.trim().is_empty() {
        Vec::new()
    } else {
        let store = st.store.lock().unwrap();
        store.search_apis(&needle)?
    };
    let body = html! {
        h1 { "Search" }
        form class="inline" method="get" action="/search" {
            input type="search" name="q" value=(needle) placeholder="pets, getPet, /orders/{id}" data-reveal="" style="--i:0";
            button .btn type="submit" data-reveal="" style="--i:1" { "Search" }
        }
        @if !needle.trim().is_empty() {
            p .meta { (results.len()) " result(s) for " strong { (needle) } }
            @for a in &results {
                div .panel {
                    h2 { a href={ "/apis/" (a.id) } { (a.title) } " " span .mono { (a.id) } }
                    p .meta { "v" (a.version) " · " (a.status) " · " (a.routes) " routes · " span .mono { (a.upstream) } }
                }
            }
        }
    };
    Ok(Html(page("Search", body)))
}

async fn analytics_page(State(st): State<Arc<AppState>>) -> Result<Html<String>, AppError> {
    let (total, by_status, by_api, recent) = {
        let store = st.store.lock().unwrap();
        (
            store.call_totals()?,
            store.calls_by_status(None)?,
            store.calls_by_api()?,
            store.recent_calls(50)?,
        )
    };
    let body = html! {
        h1 { "Analytics" }
        p .lede { "Playground traffic the dashboard has seen. Production request analytics come from the gateway's OpenTelemetry pipeline, not from a private store here." }
        div .cards {
            div .card { span .num { (total) } span .label { "simulated calls" } }
            @for sc in &by_status {
                div .card { span .num { (sc.count) } span .label { "status " (sc.status) } }
            }
        }
        @if !by_api.is_empty() {
            h2 { "By API" }
            table {
                thead { tr { th { "API" } th { "Calls" } } }
                tbody {
                    @for (api_id, n) in &by_api {
                        tr { td { a href={ "/apis/" (api_id) } { (api_id) } } td .num { (n) } }
                    }
                }
            }
        }
        @if recent.is_empty() {
            p .empty { "No calls yet — use the playground." }
        } @else {
            h2 { "Recent calls" }
            table {
                thead { tr { th { "When" } th { "API" } th { "Method" } th { "Path" } th { "Status" } } }
                tbody {
                    @for (at, api_id, method, path, status) in &recent {
                        tr {
                            td .mono { (at) }
                            td .mono { (api_id) }
                            td .mono { (method) }
                            td .mono { (path) }
                            td .num { (status) }
                        }
                    }
                }
            }
        }
    };
    Ok(Html(page("Analytics", body)))
}

fn pq_of(st: &Arc<AppState>) -> Result<PqIdentity, AppError> {
    let store = st.store.lock().unwrap();
    Ok(store.pq_identity()?)
}

async fn pq_page(State(st): State<Arc<AppState>>) -> Result<Html<String>, AppError> {
    let id = pq_of(&st)?;
    let vk = id.verifying_key_bytes().map_err(|e| AppError(e.to_string()))?;
    let ek = id.encapsulation_key_bytes().map_err(|e| AppError(e.to_string()))?;
    let addr = id.address().map_err(|e| AppError(e.to_string()))?;
    let body = html! {
        h1 { "Post-quantum identity" }
        p .lede { "The dashboard signs its provisioning exports with ML-DSA-65 and can seal an export in an ML-KEM-768 envelope. One 32-byte seed is the whole identity; the ML-KEM seed is SHA3-512(seed || tag)." }
        div .panel {
            h2 { "Address" }
            p .mono { (addr) }
            p .hint { "irst1 + hex of SHA3-256 over the address tag and the verifying key — the same derivation the ironstone-coin address uses, rendered as hex rather than bech32." }
        }
        div .panel {
            h2 { "ML-DSA-65 verifying key (hex, " (vk.len()) " bytes)" }
            pre .portal { (hex::encode(&vk)) }
        }
        div .panel {
            h2 { "ML-KEM-768 encapsulation key (hex, " (ek.len()) " bytes)" }
            pre .portal { (hex::encode(&ek)) }
        }
        form method="post" action="/pq/rotate" {
            button .btn.ghost type="submit" data-reveal="" style="--i:0" { "Rotate the PQ identity" }
        }
        p .hint { "Rotating changes the address and invalidates old signatures — do it with intent." }
    };
    Ok(Html(page("Post-quantum", body)))
}

async fn pq_rotate(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Result<Response, AppError> {
    let now = dashboard_core::now_rfc3339();
    // Cedar decides: one admin, MFA, and the seed in hand — the dashboard holds the seed, so
    // `holdsSeed` is true only because the identity exists in the store.
    let (actor, principal) = authz_actor(&st, &headers);
    let mode = authz_mode(&st);
    if let Some(decision) = require_session(&st, &principal, "a key rotation", "pq-identity") {
        return Ok(forbidden("Rotation denied", &decision, "/pq"));
    }
    let tenant_ref = dashboard_core::authz::TenantRef::active("default");
    let decision = dashboard_core::authz::rotate_key(&actor, &tenant_ref, true);
    {
        let store = st.store.lock().unwrap();
        store.audit(
            &now,
            "dashboard",
            "authz",
            "pq-identity",
            &format!("{} mode={}", decision.audit(), mode.as_str()),
        )?;
    }
    if !decision.is_allow() && mode == dashboard_core::AuthzMode::Enforce {
        return Ok(forbidden("Rotation denied", &decision, "/pq"));
    }
    {
        let store = st.store.lock().unwrap();
        let id = store.rotate_pq_identity()?;
        store.audit(&now, "dashboard", "pq.rotate", &id.address().unwrap_or_default(), "")?;
    }
    Ok(Redirect::to("/pq").into_response())
}

/// Detached ML-DSA-65 signature over the export JSON, hex-encoded, with the verifying key
/// address in a header.
async fn export_sig(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    // Cedar decides: a signed export is the provisioning document under the PQ identity.
    let (actor, principal) = authz_actor(&st, &headers);
    let mode = authz_mode(&st);
    if let Some(decision) = require_session(&st, &principal, "an export", &api.id) {
        return Ok(forbidden("Signed export denied", &decision, &format!("/apis/{}", api.id)));
    }
    // The relationship half of the model: a signed export is a read of the API, and the signer
    // must be its viewer (the admin of one tenant is not the admin of another's API). Found by
    // the HTTP test `another_tenants_reads_are_403_and_unlisted` — this route was the one export
    // that skipped `view_denial`.
    if let Some(d) = view_denial(&st, &headers, &api.id, &api.tenant) {
        return Ok(forbidden("Not visible", &d, "/apis"));
    }
    let tenant_ref = dashboard_core::authz::TenantRef::active(&api.tenant);
    let decision = dashboard_core::authz::export_signed(&actor, &tenant_ref, &api_ref_of(&api), &api.tenant);
    {
        let store = st.store.lock().unwrap();
        let now = dashboard_core::now_rfc3339();
        store.audit(
            &now,
            "dashboard",
            "authz",
            &api.id,
            &format!("{} mode={}", decision.audit(), mode.as_str()),
        )?;
    }
    if !decision.is_allow() && mode == dashboard_core::AuthzMode::Enforce {
        return Ok(forbidden("Signed export denied", &decision, &format!("/apis/{}", api.id)));
    }
    let pq = pq_of(&st)?;
    let doc = export_document(&api);
    let bytes = export_bytes(&doc);
    let sig = pq.sign(&bytes).map_err(|e| AppError(e.to_string()))?;
    let addr = pq.address().map_err(|e| AppError(e.to_string()))?;
    let ct = HeaderValue::from_static("text/plain; charset=utf-8");
    let addr_v = HeaderValue::from_str(&addr).unwrap_or_else(|_| HeaderValue::from_static(""));
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, ct),
            (header::HeaderName::from_static("x-pq-address"), addr_v),
        ],
        hex::encode(sig),
    )
        .into_response())
}

/// The export JSON sealed to the dashboard's own ML-KEM-768 key.
async fn export_pq(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let api = {
        let store = st.store.lock().unwrap();
        store.get(&id)?
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = view_denial(&st, &headers, &api.id, &api.tenant) {
        return Ok(forbidden("Not visible", &d, "/apis"));
    }
    let pq = pq_of(&st)?;
    let doc = export_document(&api);
    let bytes = export_bytes(&doc);
    let sealed = pq.seal(&bytes).map_err(|e| AppError(e.to_string()))?;
    let addr = pq.address().map_err(|e| AppError(e.to_string()))?;
    let body = serde_json::json!({
        "recipient": addr,
        "algorithm": "ML-KEM-768 + ChaCha20-Poly1305",
        "sealed": sealed,
    });
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        serde_json::to_string_pretty(&body).unwrap_or_default(),
    )
        .into_response())
}

async fn health(State(st): State<Arc<AppState>>) -> Result<Json<serde_json::Value>, AppError> {
    let (stats, store_name) = {
        let store = st.store.lock().unwrap();
        (store.stats()?, store.backend_name())
    };
    Ok(Json(serde_json::json!({
        "status": "ok",
        "service": "ironstone-dashboard",
        // Which store is the system of record: "sqlite" or "postgres".
        "store": store_name,
        "apis": stats.apis,
        "routes": stats.routes,
        "published": stats.published,
    })))
}

async fn style_css() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLE,
    )
}

async fn theme_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        THEME_JS,
    )
}

async fn app_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        APP_JS,
    )
}

/// The skin, applied before first paint. The value is the key in localStorage and the
/// `html[data-theme]` selector in `STYLE` — the same contract `../ironexis/src/theme.rs` uses.
/// A private-mode storage failure leaves the default theme standing rather than throwing.
const THEME_JS: &str = r#"(function () {
  'use strict';
  try {
    var saved = window.localStorage.getItem('iron_dash_theme');
    if (saved) {
      document.documentElement.setAttribute('data-theme', saved);
    }
  } catch (e) {}
})();
"#;

/// The console's only script: progressive enhancement for reveal, count-up, the link fade-out,
/// scroll-pane edge fades and the submit label. No dependency, no build step.
const APP_JS: &str = r#"(function () {
  'use strict';
  var reduce = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);

  // 1. Reveal styles only apply once this script actually ran. With JS off every block is visible.
  document.documentElement.classList.add('id-js');

  function revealAll() {
    var els = document.querySelectorAll('[data-reveal]');
    for (var i = 0; i < els.length; i++) {
      els[i].classList.add('id-in');
    }
  }

  function setupReveal() {
    var els = document.querySelectorAll('[data-reveal]:not(.id-in)');
    if (!('IntersectionObserver' in window)) {
      revealAll();
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      for (var i = 0; i < entries.length; i++) {
        if (entries[i].isIntersecting) {
          entries[i].target.classList.add('id-in');
          io.unobserve(entries[i].target);
        }
      }
    }, { threshold: 0.12 });
    for (var i = 0; i < els.length; i++) {
      io.observe(els[i]);
    }
  }

  function setupCountUp() {
    function countUp(el) {
      var text = (el.textContent || '').trim();
      var match = text.match(/^(\d+(?:\.\d+)?)/);
      if (!match) {
        return;
      }
      var target = parseFloat(match[1]);
      if (!isFinite(target)) {
        return;
      }
      var decimals = (match[1].split('.')[1] || '').length;
      var suffix = text.slice(match[1].length);
      var start = null;
      function tick(now) {
        if (start === null) {
          start = now;
        }
        var p = Math.min((now - start) / 700, 1);
        var eased = 1 - Math.pow(1 - p, 3);
        el.textContent = (target * eased).toFixed(decimals) + suffix;
        if (p < 1) {
          window.requestAnimationFrame(tick);
        } else {
          el.textContent = text;
        }
      }
      window.requestAnimationFrame(tick);
    }

    var els = document.querySelectorAll('[data-count]');
    if (!('IntersectionObserver' in window)) {
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      for (var i = 0; i < entries.length; i++) {
        if (entries[i].isIntersecting) {
          io.unobserve(entries[i].target);
          countUp(entries[i].target);
        }
      }
    }, { threshold: 0.4 });
    for (var i = 0; i < els.length; i++) {
      io.observe(els[i]);
    }
  }

  function setupLinkFade() {
    var leaving = false;
    document.addEventListener('click', function (event) {
      if (leaving || event.defaultPrevented || event.button !== 0) {
        return;
      }
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
        return;
      }
      var anchor = event.target && event.target.closest ? event.target.closest('a') : null;
      if (!anchor) {
        return;
      }
      if (anchor.target && anchor.target !== '_self') {
        return;
      }
      if (anchor.hasAttribute('download')) {
        return;
      }
      var href = anchor.getAttribute('href');
      if (!href || href.charAt(0) === '#') {
        return;
      }
      var url;
      try {
        url = new URL(anchor.href, window.location.href);
      } catch (e) {
        return;
      }
      if (url.origin !== window.location.origin) {
        return;
      }
      if (url.pathname === window.location.pathname && url.search === window.location.search && url.hash) {
        return;
      }
      var main = document.querySelector('main');
      if (!main) {
        return;
      }
      leaving = true;
      event.preventDefault();
      main.classList.add('id-leaving');
      window.setTimeout(function () {
        window.location.href = anchor.href;
      }, 120);
    });
  }

  function syncPane(pane) {
    if (!pane) {
      return;
    }
    var scroller = pane.querySelector('.id-tablewrap, .id-scrollbox, .id-graphscroll');
    if (!scroller) {
      return;
    }
    var canScrollY = scroller.scrollHeight > scroller.clientHeight + 1;
    var canScrollX = scroller.scrollWidth > scroller.clientWidth + 1;
    var moreY = canScrollY && scroller.scrollTop + scroller.clientHeight < scroller.scrollHeight - 1;
    var moreX = canScrollX && scroller.scrollLeft + scroller.clientWidth < scroller.scrollWidth - 1;
    pane.classList.toggle('id-more-y', moreY);
    pane.classList.toggle('id-end-y', !moreY);
    pane.classList.toggle('id-more-x', moreX);
    pane.classList.toggle('id-end-x', !moreX);
    scroller.classList.toggle('id-scrolled', scroller.scrollTop > 1);
  }

  function setupPanes() {
    var panes = document.querySelectorAll('.id-pane');
    function syncAll() {
      for (var i = 0; i < panes.length; i++) {
        syncPane(panes[i]);
      }
    }
    for (var i = 0; i < panes.length; i++) {
      var scroller = panes[i].querySelector('.id-tablewrap, .id-scrollbox, .id-graphscroll');
      if (scroller) {
        scroller.addEventListener('scroll', function () {
          syncPane(this.closest('.id-pane'));
        }, { passive: true });
      }
    }
    window.addEventListener('resize', syncAll);
    window.addEventListener('load', syncAll);
    syncAll();
  }

  function setupSubmit() {
    document.addEventListener('submit', function (event) {
      var form = event.target;
      if (!form || form.tagName !== 'FORM') {
        return;
      }
      if (form.getAttribute('data-busy') === '1') {
        return;
      }
      form.setAttribute('data-busy', '1');
      form.classList.add('id-busy');
      var button = form.querySelector('button[type="submit"], button:not([type])');
      if (button && !button.classList.contains('id-busy')) {
        button.classList.add('id-busy');
        button.setAttribute('data-label', button.textContent);
        button.textContent = 'Working…';
      }
    }, false);
  }

  // Menus close on an outside click and on Escape, whether or not motion is reduced.
  function setupMenus() {
    var menus = document.querySelectorAll('details.navmenu, details.id-help');
    document.addEventListener('click', function (event) {
      for (var i = 0; i < menus.length; i++) {
        if (menus[i].open && !menus[i].contains(event.target)) {
          menus[i].open = false;
        }
      }
    });
    document.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape') {
        return;
      }
      for (var i = 0; i < menus.length; i++) {
        if (menus[i].open) {
          var summary = menus[i].querySelector('summary');
          menus[i].open = false;
          if (summary) {
            summary.focus();
          }
        }
      }
    });
  }

  // 8. Skins: the persisted key `/theme.js` reads before first paint. Changing the select
  //    switches the scoped `html[data-theme]` block immediately and remembers the choice.
  function setupTheme() {
    var KEY = 'iron_dash_theme';
    var sel = document.getElementById('theme-switch');
    if (!sel) {
      return;
    }
    try {
      sel.value = window.localStorage.getItem(KEY) || '';
    } catch (e) {}
    sel.addEventListener('change', function () {
      var v = sel.value;
      if (v) {
        document.documentElement.setAttribute('data-theme', v);
      } else {
        document.documentElement.removeAttribute('data-theme');
      }
      try {
        window.localStorage.setItem(KEY, v);
      } catch (e) {}
    });
  }

  if (reduce) {
    revealAll();
  } else {
    setupReveal();
    setupCountUp();
    setupLinkFade();
  }
  setupPanes();
  setupSubmit();
  setupMenus();
  setupTheme();

  window.addEventListener('pageshow', function (event) {
    if (event.persisted) {
      var main = document.querySelector('main');
      if (main) {
        main.classList.remove('id-leaving');
      }
      var forms = document.querySelectorAll('form[data-busy]');
      for (var i = 0; i < forms.length; i++) {
        forms[i].removeAttribute('data-busy');
        forms[i].classList.remove('id-busy');
        var btn = forms[i].querySelector('button.id-busy');
        if (btn) {
          btn.classList.remove('id-busy');
          if (btn.hasAttribute('data-label')) {
            btn.textContent = btn.getAttribute('data-label');
          }
        }
      }
    }
  });
})();
"#;

const STYLE: &str = r#":root{--ink:#0f1b2d;--muted:#5b6b7f;--line:#d8dee7;--bg:#ffffff;--paper:#f6f8fb;--accent:#0e7c86;--red:#b3261e;--green:#1f7a4d;--amber:#b46a00}
/* Skins: one scoped block per theme, the three the estate's themes/*.json define (corporate,
   store, merixconnect). Each sets only the tokens the console reads, so a new skin is a block
   here and an option in the header, never a selector rewrite. Scoped to html[data-theme="…"]
   so the unscoped :root above stays the default and no skin can restyle another. */
html[data-theme="corporate"]{--ink:#1d1f24;--muted:#61646d;--line:#e3e0d8;--bg:#fbfaf7;--paper:#ffffff;--accent:#2f4f7f;--red:#a52a2a;--green:#1f7a4d;--amber:#9a6b00}
html[data-theme="store"]{--ink:#241a13;--muted:#7a6350;--line:#f0ddc9;--bg:#fff8f0;--paper:#ffffff;--accent:#b4471f;--red:#b3261e;--green:#2f7d32;--amber:#a86200}
html[data-theme="merixconnect"]{--ink:#e8eaf0;--muted:#98a0b3;--line:#262b36;--bg:#0f1115;--paper:#171a21;--accent:#34d1c4;--red:#ff7b7b;--green:#48d18b;--amber:#e6b455;--amber-ink:#e6b455}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--bg);line-height:1.5}
a{color:var(--accent)}
.top{display:flex;align-items:center;justify-content:space-between;gap:1rem;padding:.8rem 1.25rem;background:var(--paper);border-bottom:1px solid var(--line)}
.brand{font-weight:700;text-decoration:none;color:var(--ink)}
.top nav a{margin-left:1rem;text-decoration:none}
main{max-width:70rem;margin:0 auto;padding:1.5rem 1.25rem 3rem}
h1{font-size:1.6rem;margin:.4rem 0 .6rem}
h2{font-size:1.1rem;margin:1.4rem 0 .5rem}
.lede{color:var(--muted);margin-top:0}
.meta,.hint,.crumb{color:var(--muted);font-size:.88rem}
.row{display:flex;align-items:flex-start;justify-content:space-between;gap:1rem}
.right{display:flex;align-items:center;gap:.6rem}
.cards{display:flex;gap:1rem;margin:1rem 0}
.card{border:1px solid var(--line);border-radius:10px;padding:.8rem 1.2rem;background:var(--paper);min-width:8rem}
.card .num{display:block;font-size:1.8rem;font-weight:700}
.card .label{color:var(--muted);font-size:.85rem;text-transform:uppercase;letter-spacing:.08em}
.actions{margin:1rem 0}
.btn{display:inline-block;padding:.5rem .95rem;border-radius:8px;border:0;background:var(--accent);color:#fff;text-decoration:none;font-size:.95rem;cursor:pointer}
.btn.ghost{background:transparent;color:var(--accent);border:1px solid var(--accent)}
table{border-collapse:collapse;width:100%;margin:.6rem 0}
th,td{text-align:left;padding:.45rem .55rem;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:.8rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
td.num{text-align:right}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.86rem}
.badge{display:inline-block;padding:.1rem .5rem;border-radius:999px;font-size:.78rem;border:1px solid var(--line);background:var(--paper)}
.badge.published{color:var(--green);border-color:var(--green)}
.badge.draft{color:var(--amber);border-color:var(--amber)}
.method{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.8rem;font-weight:700;padding:.1rem .4rem;border-radius:5px;background:var(--paper);border:1px solid var(--line)}
.method.GET{color:var(--green)}
.method.POST{color:var(--accent)}
.method.DELETE{color:var(--red)}
.policy-row td{background:var(--paper)}
details summary{cursor:pointer;font-size:.88rem;color:var(--accent)}
.policies{display:flex;flex-wrap:wrap;gap:.8rem;align-items:center;margin:.5rem 0}
.policies label{font-size:.88rem}
.policies .num input{width:4.5rem}
form label{display:block;font-size:.88rem;margin:.4rem 0 .2rem}
input[type=text],input[type=email],input[type=password],input[type=search],input[type=number],select,textarea{width:100%;padding:.5rem .6rem;border:1px solid var(--line);border-radius:6px;font-size:.95rem;font-family:inherit}
textarea{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.82rem}
.inline{display:flex;gap:.5rem;align-items:center}
.inline input[type=text]{flex:1}
.inline select{width:auto}
.themeswitch{margin-left:.6rem;width:auto;padding:.3rem .5rem;font-size:.85rem}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:1rem}
.panel{border:1px solid var(--line);border-radius:10px;padding:1rem 1.2rem;margin:1rem 0;background:var(--paper)}
.error{border:1px solid var(--red);border-radius:10px;padding:.8rem 1rem;background:#fbeeec;color:var(--red)}
.warn{border:1px solid var(--amber);border-radius:10px;padding:.6rem .9rem;background:#fdf3dc;color:var(--amber);margin:.6rem 0}
.good{border:1px solid var(--green);border-radius:10px;padding:.6rem .9rem;background:#eaf6ef;color:var(--green);margin:.6rem 0}
.good .mono,.bad .mono{color:inherit}
.bad{color:var(--red)}
pre.diff{background:var(--paper);border:1px solid var(--line);border-radius:10px;padding:.8rem 1rem;overflow-x:auto;font-size:.86rem;line-height:1.45}
.ok{border-left:4px solid var(--green);padding-left:.6rem}
.empty{color:var(--muted);font-style:italic}
.cards.wrap{flex-wrap:wrap}
.tabs{display:flex;flex-wrap:wrap;gap:.35rem;margin:.8rem 0 1rem;padding-bottom:.45rem;border-bottom:1px solid var(--line)}
.tab{display:inline-flex;align-items:center;gap:.35rem;padding:.35rem .65rem;border:1px solid var(--line);border-radius:999px;text-decoration:none;color:var(--ink);background:var(--paper);font-size:.88rem}
.tab.active{border-color:var(--accent);color:var(--accent)}
.tab .count{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.75rem;color:var(--muted);background:var(--bg);border:1px solid var(--line);border-radius:999px;padding:0 .35rem}
.tab.active .count{color:var(--accent);border-color:var(--accent)}
.banner.err{border-left:3px solid var(--red);background:var(--paper);padding:.8rem 1rem;margin:1rem 0}
.banner.err p{margin:.25rem 0}
.tablewrap{overflow-x:auto}
.badge.err{color:var(--red);border-color:var(--red)}
.idwrap{overflow-wrap:anywhere;word-break:break-word}
.foot{border-top:1px solid var(--line);padding:1rem 1.25rem;color:var(--muted);font-size:.82rem}
.navsearch{display:inline-flex;margin-left:1rem}.navsearch input{width:15rem;padding:.3rem .5rem;font-size:.85rem}
.status{font-size:1.05rem}.status.s200,.status.s201{color:var(--green)}.status.s401,.status.s403,.status.s404,.status.s429{color:var(--red)}
.trace{margin:.4rem 0 0;padding-left:1.2rem;font-size:.9rem}
.portal{background:var(--paper);border:1px solid var(--line);border-radius:8px;padding:1rem;white-space:pre-wrap;font-size:.85rem;line-height:1.45}
:root{--amber-ink:#8a4f00}
a:hover{text-decoration-thickness:2px}
.btn:hover{filter:brightness(.95)}
.tab:hover{border-color:var(--accent)}
a:focus-visible,.btn:focus-visible,.tab:focus-visible,.id-rail-item:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.id-shell{display:grid;grid-template-columns:minmax(0,1fr);gap:1rem}
.id-main{min-width:0}
.id-rail{display:none}
.id-tabs{display:flex}
.id-rail-cap{padding:0 .6rem .4rem;font-size:.68rem;font-weight:600;text-transform:uppercase;letter-spacing:.12em;color:var(--muted)}
.id-rail-item{display:flex;align-items:center;justify-content:space-between;gap:.5rem;padding:.4rem .6rem;border-left:2px solid transparent;text-decoration:none;color:var(--ink);font-size:.88rem}
.id-rail-item:hover{border-left-color:var(--accent);background:var(--paper)}
.id-rail-item.active{border-left-color:var(--accent);color:var(--accent);font-weight:600;background:var(--paper)}
.id-rail-count,.id-countpair{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.75rem;color:var(--muted);font-variant-numeric:tabular-nums}
.id-rail-count{background:var(--bg);border:1px solid var(--line);border-radius:999px;padding:0 .35rem}
.id-rail-item.active .id-rail-count{color:var(--accent);border-color:var(--accent)}
.id-lab{font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.1em;color:var(--muted)}
.id-strip{display:grid;grid-template-columns:repeat(auto-fit,minmax(11rem,1fr));gap:1px;background:var(--line);border:1px solid var(--line);border-radius:10px;overflow:hidden;margin:1rem 0}
.id-card{background:var(--paper);padding:.85rem 1rem;min-width:0}
.id-card-num{display:block;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:1.7rem;font-weight:700;line-height:1.1;font-variant-numeric:tabular-nums}
.id-card-label{display:block;margin-top:.25rem;font-size:.68rem;font-weight:600;text-transform:uppercase;letter-spacing:.1em;color:var(--muted)}
.id-card-sub{display:block;font-size:.75rem;color:var(--muted)}
.id-table{min-width:38rem}
.id-table-wide{min-width:44rem}
.id-table-slim{min-width:0}
.id-table th{font-size:.68rem;font-weight:600;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);padding:.5rem .6rem;border-bottom:1px solid var(--line);white-space:nowrap}
.id-table td{padding:.55rem .6rem;border-bottom:1px solid var(--line);vertical-align:top}
.id-table th.num,.id-table td.num{text-align:right;font-variant-numeric:tabular-nums}
.id-obj-name{display:block;color:var(--ink);font-weight:600;white-space:nowrap}
.id-obj-id{display:block;margin-top:.15rem;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.78rem;color:var(--muted);overflow-wrap:anywhere}
.id-id{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.8rem;color:var(--muted);overflow-wrap:anywhere}
.id-nowrap{white-space:nowrap}
.id-pill{display:inline-flex;align-items:center;gap:.35rem;padding:.08rem .5rem;border-radius:999px;font-size:.75rem;border:1px solid var(--line);background:var(--paper);color:var(--ink);white-space:nowrap}
.id-pill::before{content:"";width:.42rem;height:.42rem;border-radius:50%;background:currentColor;flex:none}
.id-pill-ok{color:var(--green);border-color:var(--green)}
.id-pill-warn{color:var(--amber-ink);border-color:var(--amber)}
.id-pill-bad{color:var(--red);border-color:var(--red)}
.id-pill-off{color:var(--muted);border-color:var(--line)}
.id-pill-proto{color:var(--muted);font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.68rem;letter-spacing:.04em}
.id-pill-proto::before{display:none}
.id-proto{display:inline-flex;align-items:center;gap:.3rem;flex-wrap:wrap}
.id-proto-sep{color:var(--muted);font-family:ui-monospace,Menlo,Consolas,monospace}
.id-sec{margin:1.4rem 0 .3rem;font-size:1.05rem}
.id-sec-cap{margin:0 0 .4rem;font-size:.82rem;color:var(--muted)}
.id-err{border:1px solid var(--line);border-left:3px solid var(--red);border-radius:0 10px 10px 0;background:var(--paper);padding:.9rem 1.1rem;margin:1rem 0}
.id-err p{margin:.25rem 0}
.id-err-title{font-weight:600;margin:0 0 .35rem}
.id-err-msg{margin:.3rem 0;padding:.45rem .6rem;border:1px solid var(--line);border-radius:6px;background:var(--bg);overflow-wrap:anywhere}
.id-dot{display:inline-block;width:.5rem;height:.5rem;border-radius:50%;background:var(--line);flex:none}
.id-dot-ok{background:var(--green)}
.id-dot-warn{background:var(--amber)}
.id-dot-bad{background:var(--red)}
.id-dot-off{background:transparent;border:1px solid var(--muted)}
.id-graph{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.25fr) minmax(0,1fr);column-gap:3.2rem;row-gap:1rem;align-items:start;margin:1.2rem 0 1.4rem}
.id-graph-col{min-width:0}
.id-graph-cap{margin:0 0 .5rem;padding-bottom:.35rem;border-bottom:1px solid var(--line);font-size:.68rem;font-weight:600;text-transform:uppercase;letter-spacing:.1em;color:var(--muted)}
.id-graph-sub{display:flex;align-items:center;justify-content:space-between;gap:.5rem;margin:.7rem 0 .25rem}
.id-graph-empty{color:var(--muted);font-size:.82rem;font-style:italic;margin:.35rem 0}
.id-node{padding:.45rem 0;border-bottom:1px solid var(--line);min-width:0}
.id-node-top{display:flex;align-items:center;justify-content:space-between;gap:.5rem;flex-wrap:wrap}
.id-node-name{font-weight:600;color:var(--ink)}
.id-node-meta{display:flex;align-items:center;gap:.4rem;flex-wrap:wrap;margin-top:.15rem;font-size:.78rem;color:var(--muted)}
.id-node-lat{margin-left:auto;font-family:ui-monospace,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums}
.id-hop{position:relative;margin:.2rem 0 .55rem;padding:.5rem .65rem;border:1px solid var(--line);border-radius:8px;background:var(--paper);min-width:0}
.id-hop::before,.id-hop::after{content:"──▶";position:absolute;top:50%;transform:translateY(-50%);font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.7rem;color:var(--accent);white-space:nowrap}
.id-hop::before{right:calc(100% + .15rem)}
.id-hop::after{left:calc(100% + .15rem)}
.id-hop-flow{display:flex;align-items:center;gap:.35rem;flex-wrap:wrap}
.id-hop-arrow{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.75rem;color:var(--muted)}
.id-hop-name{display:block;font-weight:600;margin-top:.25rem}
.id-hop-meta{display:block;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.76rem;color:var(--muted);overflow-wrap:anywhere}
@media(max-width:1240px){.top{flex-wrap:wrap;row-gap:.4rem}.top nav{order:3;display:flex;flex-wrap:wrap;gap:.1rem .75rem;width:100%}.top nav a{margin-left:0;white-space:nowrap}}
@media(min-width:1100px){.id-shell{grid-template-columns:12rem minmax(0,1fr);gap:1.5rem}.id-rail{display:block;position:sticky;top:1rem;border-right:1px solid var(--line);padding-right:.5rem}.id-tabs{display:none}}
@media(max-width:760px){.inline{flex-direction:column;align-items:stretch}.grid2{grid-template-columns:1fr}.row{flex-direction:column}.navsearch{display:none}.id-strip{grid-template-columns:repeat(2,minmax(0,1fr))}.id-strip-3{grid-template-columns:repeat(3,minmax(0,1fr))}.id-graph{grid-template-columns:minmax(0,1fr);column-gap:0;row-gap:.6rem}.id-hop::before,.id-hop::after{display:none}.id-table,.id-table-wide{min-width:40rem}}
@keyframes id-enter{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
@keyframes id-fade-y{0%,85%{opacity:1}100%{opacity:0}}
main{animation:id-enter .22s ease-out}
/* An error or a refusal must paint at once: the 220 ms rise is for pages that succeeded. */
main:has(.banner.err),main:has(.error){animation:none}
main.id-leaving{opacity:0;transform:translateY(-4px);transition:opacity .12s ease-in,transform .12s ease-in;pointer-events:none}
.id-js [data-reveal]{opacity:0;transform:translateY(6px);transition:opacity .24s ease-out,transform .24s ease-out,background-size .18s ease-out,border-color .18s ease-out,color .16s ease-out;transition-delay:calc(var(--i,0)*40ms),calc(var(--i,0)*40ms),0s,0s,0s}
.id-js [data-reveal].id-in{opacity:1;transform:none;transition-delay:0s}
.id-js .btn[data-reveal].id-in,.id-js button[data-reveal].id-in{transition:transform .08s ease-out,filter .12s ease-out,opacity .12s ease-out}
.navmenu{position:relative;display:inline-block;margin-left:1rem}
.navmenu summary{list-style:none;cursor:pointer;color:var(--accent);font-size:.95rem}
.navmenu summary::-webkit-details-marker{display:none}
.navmenu summary::after{content:" ▾";font-size:.75rem}
.navmenu-panel{position:absolute;top:100%;left:0;z-index:20;min-width:13rem;max-width:18rem;display:flex;flex-direction:column;gap:.15rem;padding:.5rem;background:var(--bg);border:1px solid var(--line);border-radius:8px;box-shadow:0 6px 18px rgba(15,27,45,.12)}
.navmenu-panel a{margin:0;padding:.3rem .45rem;border-radius:6px;white-space:nowrap}
.navmenu-panel a:hover{background:var(--paper)}
.navmenu-panel .hint{margin:.25rem .45rem;white-space:normal}
form label{transition:color .16s ease-out,transform .16s ease-out}
form label:focus-within{color:var(--accent);transform:translateY(-1px)}
form label:has(+input:focus),form label:has(+select:focus),form label:has(+textarea:focus){color:var(--accent);transform:translateY(-1px)}
form input[type=text],form input[type=email],form input[type=password],form input[type=search],form input[type=number],form select,form textarea{background-image:linear-gradient(var(--accent),var(--accent));background-repeat:no-repeat;background-position:left bottom;background-size:0 2px;transition:background-size .18s ease-out,border-color .18s ease-out}
form input:focus,form select:focus,form textarea:focus{background-size:100% 2px;border-color:var(--accent)}
form input:focus-visible,form select:focus-visible,form textarea:focus-visible,form button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
form input:user-invalid,form select:user-invalid,form textarea:user-invalid{border-color:var(--red);background-image:linear-gradient(var(--red),var(--red));background-size:100% 2px}
.btn,form button{transition:transform .08s ease-out,filter .12s ease-out,opacity .12s ease-out}
.btn:active,form button:active{transform:translateY(1px)}
.btn.id-busy,form button.id-busy{opacity:.75;cursor:progress}
.id-pane{position:relative}
.id-pane::before,.id-pane::after{content:"";position:absolute;pointer-events:none;opacity:0;transition:opacity .15s ease-out;z-index:3}
/* Identifiers are copied whole: an id column never breaks mid-token (the pane scrolls instead). */
.id-table td.id-id,.id-table th.id-id{white-space:nowrap}
.id-pane::after{left:0;right:0;bottom:0;height:14px;background:linear-gradient(to bottom,rgba(255,255,255,0),var(--bg))}
.id-pane::before{top:0;bottom:0;right:0;width:14px;background:linear-gradient(to left,var(--bg),rgba(255,255,255,0))}
.id-pane.id-more-y:not(.id-end-y)::after{opacity:1}
.id-pane.id-more-x:not(.id-end-x)::before{opacity:1}
.id-tablewrap{max-height:min(68vh,720px);overflow:auto}
.id-tablewrap table{border-collapse:separate;border-spacing:0}
.id-tablewrap thead th{position:sticky;top:0;z-index:2;background:var(--bg);transition:box-shadow .15s ease-out}
.id-tablewrap.id-scrolled thead th{box-shadow:0 2px 6px rgba(15,27,45,.08)}
.id-graphscroll{max-height:min(58vh,560px);overflow-y:auto;overflow-x:hidden}
.id-graphscroll .id-graph-cap{position:sticky;top:0;background:var(--bg);z-index:1}
.id-scrollbox{max-height:12rem;overflow:auto;border:1px solid var(--line);border-radius:8px;padding:.5rem .6rem;background:var(--paper);font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.82rem;line-height:1.5;overflow-wrap:anywhere}
.id-sec,.id-pane{scroll-margin-top:4.5rem}
.id-help{margin:.6rem 0 1rem;font-size:.84rem;color:var(--muted)}
.id-help summary{cursor:pointer;color:var(--accent);font-size:.82rem}
.id-help p{margin:.35rem 0}
@supports (animation-timeline: scroll()){
.id-tablewrap,.id-graphscroll,.id-scrollbox{scroll-timeline-name:--id-y;scroll-timeline-axis:block}
.id-pane{timeline-scope:--id-y}
/* CSS-first: the edge fade is driven by the pane's own scroll timeline, so it is right even when
   the script never runs. A pane that does not scroll has an inactive timeline and stays unfaded;
   the script still adds id-more-y / id-end-y as the fallback for browsers without timelines. */
.id-pane::after{animation:id-fade-y linear both;animation-timeline:--id-y}
.id-pane.id-more-y:not(.id-end-y)::after{animation:none;opacity:1}
.id-pane.id-end-y::after{animation:none;opacity:0}
}
@media(max-width:1240px){.navmenu{margin-left:0}}
@media(max-width:760px){.navmenu-panel{position:static;max-width:none;min-width:0;box-shadow:none;border:0;padding:.2rem 0 .2rem .6rem}}
@media (prefers-reduced-motion: reduce){
main,main.id-leaving,.id-js [data-reveal],form label,form input,form select,form textarea,.btn,form button,.id-pane::before,.id-pane::after,.id-tablewrap thead th{animation:none!important;transition:none!important}
.id-js [data-reveal],main.id-leaving{opacity:1!important;transform:none!important}
.btn:active,form button:active{transform:none!important}
}
"#;

// --------------------------------------------------------------- identity ----

/// Counts shown on the identity sub-nav. A count is `None` when that list could not be read on
/// this request, so an unavailable section says `—` instead of pretending to be empty.
#[derive(Debug, Default, Clone, Copy)]
struct IdentityCounts {
    clients: Option<usize>,
    saml_sps: Option<usize>,
    saml_idps: Option<usize>,
    attribute_maps: Option<usize>,
    bridge_routes: Option<usize>,
    sessions: Option<usize>,
}

impl IdentityCounts {
    /// A count for one section. The overview is a map of the estate, not a list of objects, so it
    /// has no honest total: summing clients, SPs, IdPs and sessions would answer no question.
    fn get(&self, key: &str) -> Option<usize> {
        match key {
            "overview" => None,
            "clients" => self.clients,
            "saml-sps" => self.saml_sps,
            "saml-idps" => self.saml_idps,
            "attribute-maps" => self.attribute_maps,
            "bridge-routes" => self.bridge_routes,
            "sessions" => self.sessions,
            _ => None,
        }
    }
}

struct IdentityData {
    clients: Result<AdminList<OidcClient>, AdminError>,
    saml_sps: Result<AdminList<SamlSp>, AdminError>,
    saml_idps: Result<AdminList<SamlIdp>, AdminError>,
    attribute_maps: Result<AdminList<AttributeMap>, AdminError>,
    bridge_routes: Result<AdminList<BridgeRoute>, AdminError>,
    sessions: Result<AdminList<IdentitySession>, AdminError>,
}

impl IdentityData {
    /// Load the six identity lists once. The admin API list endpoints are in-memory filters, so
    /// the sub-nav can show a count for every section without a second round of page-specific
    /// requests. A transport/config failure on the first call is not retried five more times.
    fn load(api: &AdminApi) -> Self {
        let clients = api.clients();
        if let Err(err) = &clients {
            if err.is_transport() || err.is_config() {
                return Self {
                    clients: Err(err.clone()),
                    saml_sps: Err(err.clone()),
                    saml_idps: Err(err.clone()),
                    attribute_maps: Err(err.clone()),
                    bridge_routes: Err(err.clone()),
                    sessions: Err(err.clone()),
                };
            }
        }
        Self {
            saml_sps: api.saml_sps(),
            saml_idps: api.saml_idps(),
            attribute_maps: api.attribute_maps(),
            bridge_routes: api.bridge_routes(),
            sessions: api.sessions(),
            clients,
        }
    }

    fn counts(&self) -> IdentityCounts {
        IdentityCounts {
            clients: self.clients.as_ref().ok().map(|l| l.total),
            saml_sps: self.saml_sps.as_ref().ok().map(|l| l.total),
            saml_idps: self.saml_idps.as_ref().ok().map(|l| l.total),
            attribute_maps: self.attribute_maps.as_ref().ok().map(|l| l.total),
            bridge_routes: self.bridge_routes.as_ref().ok().map(|l| l.total),
            sessions: self.sessions.as_ref().ok().map(|l| l.total),
        }
    }
}

struct MonitoringData {
    idp_health: Result<AdminList<IdpHealth>, AdminError>,
    auth_rate: Result<AdminList<AuthRatePoint>, AdminError>,
    bridge_traffic: Result<BridgeTraffic, AdminError>,
}

impl MonitoringData {
    fn load(api: &AdminApi) -> Self {
        let idp_health = api.idp_health();
        if let Err(err) = &idp_health {
            if err.is_transport() || err.is_config() {
                return Self {
                    idp_health: Err(err.clone()),
                    auth_rate: Err(err.clone()),
                    bridge_traffic: Err(err.clone()),
                };
            }
        }
        let auth_rate = api.auth_rate();
        if let Err(err) = &auth_rate {
            if err.is_transport() || err.is_config() {
                return Self {
                    idp_health,
                    auth_rate: Err(err.clone()),
                    bridge_traffic: Err(err.clone()),
                };
            }
        }
        Self {
            idp_health,
            auth_rate,
            bridge_traffic: api.bridge_traffic(),
        }
    }
}

fn identity_denied(st: &Arc<AppState>, headers: &HeaderMap) -> Option<Response> {
    let (_actor, principal) = authz_actor(st, headers);
    require_session(st, &principal, "viewing identity", "identity")
        .map(|decision| forbidden("Identity denied", &decision, "/identity"))
}

fn count_label(count: Option<usize>) -> String {
    count
        .map(|n| n.to_string())
        .unwrap_or_else(|| "—".to_string())
}

/// Sections that hold a list with an honest count. Overview and Monitoring are views, not lists, so
/// they never carry a count badge (a `—` there would read as "unavailable").
fn section_has_count(key: &str) -> bool {
    !matches!(key, "overview" | "monitoring")
}

const IDENTITY_SECTIONS: [(&str, &str, &str); 8] = [
    ("overview", "/identity", "Overview"),
    ("clients", "/identity/clients", "OIDC Clients"),
    ("saml-sps", "/identity/saml-sps", "SAML SPs"),
    ("saml-idps", "/identity/saml-idps", "SAML IdPs"),
    ("attribute-maps", "/identity/attribute-maps", "Attribute Maps"),
    ("bridge-routes", "/identity/bridge-routes", "Bridge Routes"),
    ("sessions", "/identity/sessions", "Sessions"),
    ("monitoring", "/identity/monitoring", "Monitoring"),
];

/// The compact sub-navigation shown below 1100 px: one row of tabs with count badges, wrapping.
fn identity_tabs(active: &str, counts: &IdentityCounts) -> MaudHtml {
    html! {
        nav class="tabs id-tabs" aria-label="Identity sections" {
            @for (key, href, label) in IDENTITY_SECTIONS {
                a
                    class=(if key == active { "tab active" } else { "tab" })
                    href=(href)
                    aria-current=(if key == active { "page" } else { "false" })
                {
                    (label)
                    @if section_has_count(key) {
                        " "
                        span class="count" { (count_label(counts.get(key))) }
                    }
                }
            }
        }
    }
}

/// The sticky left rail shown at 1100 px and wider: the eight sections, their honest counts and a
/// hairline marker on the active one. There is no count on Overview because it sums nothing.
fn identity_rail(active: &str, counts: &IdentityCounts) -> MaudHtml {
    html! {
        nav class="id-rail" aria-label="Identity sections" {
            div class="id-rail-cap" { "Identity" }
            @for (key, href, label) in IDENTITY_SECTIONS {
                a
                    class=(if key == active { "id-rail-item active" } else { "id-rail-item" })
                    href=(href)
                    aria-current=(if key == active { "page" } else { "false" })
                {
                    span class="id-rail-label" { (label) }
                    @if section_has_count(key) {
                        span class="id-rail-count" { (count_label(counts.get(key))) }
                    }
                }
            }
        }
    }
}

/// Section-specific help, collapsed by default so it never pushes the working content down.
fn identity_help(active: &str) -> MaudHtml {
    let specific = match active {
        "overview" => "Read the trust graph left to right: identity providers, the bridge routes that connect them, then the SAML SPs and OIDC clients receiving the assertions. The strip below counts enabled against total for each object.",
        "clients" => "Each row is an OAuth2/OIDC client. The client id under the name is the value to copy into a relying party. Redirect URIs shows how many are registered and the first host; Grant types is what the client may request.",
        "saml-sps" => "Each row is a SAML service provider that trusts this gateway as its IdP. The entity ID is exactly what the SP publishes in its metadata — copy it from the mono line under the name.",
        "saml-idps" => "Each row is an external SAML IdP the gateway federates with. The entity ID must match the IdP metadata; the SSO URL is where authentication requests are sent.",
        "attribute-maps" => "Each map translates claims between protocols. Mappings is the number of attribute pairs; open Bridge routes to see which route uses the map.",
        "bridge-routes" => "A route takes a source protocol and translates it into a target protocol using an attribute map. Draft routes are not live; disabled routes are live configuration switched off.",
        "sessions" => "Active sessions are currently bridged and can be correlated by the correlation id. Inactive rows are history — expired is normal and shown neutral, not as an error.",
        "monitoring" => "IdP health is what the gateway probes; the reconciliation line explains any difference from the registered SAML IdPs. Auth rate and bridge traffic are samples reported by the admin API.",
        _ => "Counts come from the gateway admin API. Select an identifier to copy it; status is shown as both colour and text.",
    };
    html! {
        details class="id-help" id="help" {
            summary { "How to read this page" }
            p { (specific) }
            p { "Status is never colour alone: green is enabled or healthy, amber is draft, disabled or degraded, red is an error or unhealthy. Select any mono identifier to copy it. Counts on the rail and tabs are the honest totals returned by the admin API." }
            p { "This console is read-only against the gateway admin API; changes are made in the gateway's own admin surface." }
        }
    }
}

fn identity_page_body(
    title: &str,
    lede: &str,
    active: &str,
    counts: &IdentityCounts,
    content: MaudHtml,
) -> MaudHtml {
    html! {
        div class="id-shell" {
            (identity_rail(active, counts))
            div class="id-main" {
                h1 { (title) }
                p .lede { (lede) }
                (identity_tabs(active, counts))
                (identity_help(active))
                (content)
            }
        }
    }
}

fn identity_error_body(
    title: &str,
    lede: &str,
    active: &str,
    current_path: &str,
    api: &AdminApi,
    counts: &IdentityCounts,
    err: &AdminError,
) -> MaudHtml {
    let card = html! {
        div class="banner err id-err" role="alert" {
            p class="id-err-title" { "Identity data is unavailable." }
            p class="id-err-msg mono" { (err.to_string()) }
            p .hint {
                "Check that the gateway admin API is running at " span .mono { (api.base_url()) }
                " and that " span .mono { "IRONSTONE_ADMIN_TOKEN" } " (or "
                span .mono { "IRONSTONE_ADMIN_EMAIL" } " and "
                span .mono { "IRONSTONE_ADMIN_PASSWORD" } ") is configured, then retry."
            }
            p { a class="btn" href=(current_path) { "Retry" } }
        }
    };
    identity_page_body(title, lede, active, counts, card)
}

/// The summary strip: one grammar on every page — a mono tabular value, a micro-label and an
/// optional sub-caption — laid out as a single bordered ledger so 4 cards never orphan at 1440 and
/// always pair 2×2 (or 3 across for a three-card page) at 390.
fn summary_strip(cards: &[(&str, String, &str)]) -> MaudHtml {
    let class = format!("id-strip id-strip-{}", cards.len());
    html! {
        div class=(class) data-reveal="" style="--i:0" {
            @for (label, value, sub) in cards {
                div class="id-card" {
                    span class="id-card-num" data-count=(value) { (value) }
                    span class="id-card-label" { (label) }
                    @if !sub.is_empty() {
                        span class="id-card-sub" { (sub) }
                    }
                }
            }
        }
    }
}

/// A capped scroll pane for long tables on pages outside the identity console. No reveal hook:
/// those pages keep their content, they only gain the pane.
fn scroll_pane(inner: MaudHtml) -> MaudHtml {
    html! {
        div class="id-pane" {
            div class="tablewrap id-tablewrap" { (inner) }
        }
    }
}

fn table_scroll(inner: MaudHtml) -> MaudHtml {
    html! {
        div class="id-pane" data-reveal="" style="--i:1" {
            div class="tablewrap id-tablewrap" { (inner) }
        }
    }
}

/// Status is a pill with a leading dot; the colour lives in `id-pill-*` and the text names the state
/// so colour is never the only channel.
fn id_pill(text: &str, level: &str) -> MaudHtml {
    let class = if level.is_empty() {
        "id-pill id-pill-off".to_string()
    } else {
        format!("id-pill id-pill-{level}")
    };
    html! { span class=(class) { (text) } }
}

fn id_dot(level: &str) -> MaudHtml {
    let class = if level.is_empty() {
        "id-dot id-dot-off".to_string()
    } else {
        format!("id-dot id-dot-{level}")
    };
    html! { span class=(class) aria-hidden="true" {} }
}

fn enabled_badge(enabled: bool) -> MaudHtml {
    if enabled {
        id_pill("enabled", "ok")
    } else {
        id_pill("disabled", "warn")
    }
}

fn route_state_badge(enabled: bool, is_draft: bool) -> MaudHtml {
    if is_draft {
        id_pill("draft", "warn")
    } else if enabled {
        id_pill("enabled", "ok")
    } else {
        id_pill("disabled", "warn")
    }
}

/// An ended session is normal history, not an error: neutral, never red.
fn active_badge(is_active: bool) -> MaudHtml {
    if is_active {
        id_pill("active", "ok")
    } else {
        id_pill("inactive", "off")
    }
}

fn health_level(status: &str) -> &'static str {
    match status.to_ascii_lowercase().as_str() {
        "healthy" | "ok" | "up" => "ok",
        "degraded" | "warning" | "unknown" | "disabled" => "warn",
        "unhealthy" | "down" | "error" | "failed" => "bad",
        _ => "",
    }
}

fn health_badge(status: &str) -> MaudHtml {
    id_pill(status, health_level(status))
}

/// The two-line object cell that opens every identity row: the object's name in ink, its identifier
/// in mono muted underneath, wrapped rather than ellipsised.
fn object_cell(name: &str, id: &str) -> MaudHtml {
    let name = if name.is_empty() { "—" } else { name };
    let id = if id.is_empty() { "—" } else { id };
    html! {
        td class="id-obj" {
            span class="id-obj-name" { (name) }
            span class="id-obj-id" { (id) }
        }
    }
}

fn protocol_label(protocol: &str) -> String {
    match protocol.to_ascii_lowercase().as_str() {
        "saml" => "SAML".to_string(),
        "oidc" => "OIDC".to_string(),
        "wsfed" | "ws-fed" | "ws_fed" => "WS-Fed".to_string(),
        "" => "—".to_string(),
        _ => protocol.to_string(),
    }
}

fn protocol_pill(protocol: &str) -> MaudHtml {
    html! { span class="id-pill id-pill-proto" { (protocol_label(protocol)) } }
}

/// `SAML ▸ OIDC` — the row grammar's protocol pill pair.
fn protocol_pair(source: &str, target: &str) -> MaudHtml {
    html! {
        span class="id-proto" {
            (protocol_pill(source))
            span class="id-proto-sep" aria-hidden="true" { "▸" }
            (protocol_pill(target))
        }
    }
}

fn first_host(uri: &str) -> String {
    let without_scheme = uri.split_once("://").map(|(_, rest)| rest).unwrap_or(uri);
    let hostport = without_scheme.split('/').next().unwrap_or("");
    hostport
        .split([':', '?', '#'])
        .next()
        .unwrap_or(hostport)
        .to_string()
}

fn redirect_summary(uris: &[String]) -> MaudHtml {
    if uris.is_empty() {
        html! { span class="mono" { "—" } }
    } else {
        html! {
            (uris.len()) " "
            span class="mono idwrap" { (first_host(&uris[0])) }
        }
    }
}

fn idp_health_reconciliation(seen: usize, registered: Option<usize>) -> String {
    match registered {
        Some(r) => format!(
            "{seen} IdP{} reported by health checks — {r} registered as SAML IdP{}",
            if seen == 1 { "" } else { "s" },
            if r == 1 { "" } else { "s" }
        ),
        None => format!(
            "{seen} IdP{} reported by health checks",
            if seen == 1 { "" } else { "s" }
        ),
    }
}

/// The IdP health section, captioned with the reconciliation: health checks cover every IdP the
/// gateway probes, which is not the same list as the SAML IdPs registered in the admin API.
fn idp_health_section(items: &[IdpHealth], registered: Option<usize>) -> MaudHtml {
    html! {
        h2 class="id-sec" data-reveal="" style="--i:1" { "IdP health" }
        p class="id-sec-cap" { (idp_health_reconciliation(items.len(), registered)) }
        @if items.is_empty() {
            p .empty { "No IdP health entries are reported by the admin API." }
        } @else {
            (idp_health_table(items))
        }
    }
}

fn idp_health_table(items: &[IdpHealth]) -> MaudHtml {
    table_scroll(html! {
        table class="id-table" {
            thead {
                tr {
                    th scope="col" { "IdP" }
                    th scope="col" { "Status" }
                    th scope="col" class="num" { "Latency" }
                }
            }
            tbody {
                @for h in items {
                    tr {
                        (object_cell(&h.name, &h.entity_id))
                        td { (health_badge(&h.status)) }
                        td .num {
                            @if let Some(ms) = h.avg_latency_ms {
                                (format!("{ms:.0} ms"))
                            } @else {
                                "—"
                            }
                        }
                    }
                }
            }
        }
    })
}

/// The overview's trust graph: IdPs on the left, bridge routes as the hops in the middle, SAML SPs
/// and OIDC clients on the right. CSS grid and mono connectors only — it degrades to a single
/// stacked column at ≤760 px.
fn trust_graph(
    health: &[IdpHealth],
    routes: &[BridgeRoute],
    sps: &[SamlSp],
    clients: &[OidcClient],
    registered_idps: Option<usize>,
) -> MaudHtml {
    let sp_on = sps.iter().filter(|s| s.enabled).count();
    let client_on = clients.iter().filter(|c| c.enabled).count();
    let idp_cap = match registered_idps {
        Some(r) => format!("{} health-checked · {r} registered", health.len()),
        None => format!("{} health-checked", health.len()),
    };
    html! {
        div class="id-graph" role="group" aria-label="Federation trust graph" data-reveal="" style="--i:0" {
            div class="id-graph-col" {
                p class="id-graph-cap" { "Identity providers — " (idp_cap) }
                @if health.is_empty() {
                    p class="id-graph-empty" { "No IdP health entries are reported." }
                }
                @for h in health {
                    div class="id-node" {
                        div class="id-node-top" {
                            span class="id-node-name" { (h.name) }
                            (protocol_pill("saml"))
                        }
                        div class="id-node-meta" {
                            (id_dot(health_level(&h.status)))
                            span { (h.status) }
                            @if let Some(ms) = h.avg_latency_ms {
                                span class="id-node-lat" { (format!("{ms:.0} ms")) }
                            }
                        }
                    }
                }
            }
            div class="id-graph-col" {
                p class="id-graph-cap" { "Bridge routes — hops" }
                @if routes.is_empty() {
                    p class="id-graph-empty" { "No bridge routes are registered." }
                }
                @for r in routes {
                    div class="id-hop" {
                        div class="id-hop-flow" {
                            (protocol_pill(&r.source_protocol))
                            span class="id-hop-arrow" aria-hidden="true" { "──▶" }
                            (protocol_pill(&r.target_protocol))
                            (route_state_badge(r.enabled, r.is_draft))
                        }
                        span class="id-hop-name" { (r.name) }
                        span class="id-hop-meta" { (r.source_id) " ▸ " (r.target_id) }
                    }
                }
            }
            div class="id-graph-col" {
                p class="id-graph-cap" { "Receiving applications" }
                div class="id-graph-group" {
                    div class="id-graph-sub" {
                        span class="id-lab" { "SAML SPs" }
                        span class="id-countpair" { (format!("{sp_on}/{}", sps.len())) " enabled" }
                    }
                    @if sps.is_empty() {
                        p class="id-graph-empty" { "None registered." }
                    }
                    @for s in sps {
                        div class="id-node" {
                            div class="id-node-top" {
                                span class="id-node-name" { (if s.name.is_empty() { "—" } else { &s.name }) }
                                (protocol_pill("saml"))
                            }
                            div class="id-node-meta" {
                                (id_dot(if s.enabled { "ok" } else { "warn" }))
                                span { (if s.enabled { "enabled" } else { "disabled" }) }
                                span class="mono" { (s.id) }
                            }
                        }
                    }
                }
                div class="id-graph-group" {
                    div class="id-graph-sub" {
                        span class="id-lab" { "OIDC clients" }
                        span class="id-countpair" {
                            (format!("{client_on}/{}", clients.len())) " enabled"
                        }
                    }
                    @if clients.is_empty() {
                        p class="id-graph-empty" { "None registered." }
                    }
                    @for c in clients {
                        div class="id-node" {
                            div class="id-node-top" {
                                span class="id-node-name" {
                                    (if c.client_name.is_empty() { "—" } else { &c.client_name })
                                }
                                (protocol_pill("oidc"))
                            }
                            div class="id-node-meta" {
                                (id_dot(if c.enabled { "ok" } else { "warn" }))
                                span { (if c.enabled { "enabled" } else { "disabled" }) }
                                span class="mono" { (c.id) }
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn identity_overview(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(resp) = identity_denied(&st, &headers) {
        return Ok(resp);
    }
    let data = IdentityData::load(&st.admin_api);
    let counts = data.counts();
    let title = "Identity";
    let lede = "OIDC clients, SAML providers, bridge routes and live sessions, as reported by the gateway admin API.";
    let (clients, sps, idps, routes) = match (
        &data.clients,
        &data.saml_sps,
        &data.saml_idps,
        &data.bridge_routes,
    ) {
        (Ok(c), Ok(s), Ok(i), Ok(r)) => (c, s, i, r),
        (Err(err), _, _, _) | (_, Err(err), _, _) | (_, _, Err(err), _) | (_, _, _, Err(err)) => {
            let body =
                identity_error_body(title, lede, "overview", "/identity", &st.admin_api, &counts, err);
            return Ok(Html(page(title, body)).into_response());
        }
    };
    let health = match st.admin_api.idp_health() {
        Ok(health) => health,
        Err(err) => {
            let body = identity_error_body(
                title,
                lede,
                "overview",
                "/identity",
                &st.admin_api,
                &counts,
                &err,
            );
            return Ok(Html(page(title, body)).into_response());
        }
    };
    let clients_enabled = clients.items.iter().filter(|c| c.enabled).count();
    let sps_enabled = sps.items.iter().filter(|s| s.enabled).count();
    let idps_enabled = idps.items.iter().filter(|i| i.enabled).count();
    let routes_enabled = routes.items.iter().filter(|r| r.enabled).count();
    let all_empty = clients.items.is_empty()
        && sps.items.is_empty()
        && idps.items.is_empty()
        && routes.items.is_empty()
        && health.items.is_empty();
    let strip = summary_strip(&[
        ("Clients", format!("{clients_enabled}/{}", clients.total), "enabled / total"),
        ("SAML SPs", format!("{sps_enabled}/{}", sps.total), "enabled / total"),
        ("SAML IdPs", format!("{idps_enabled}/{}", idps.total), "enabled / total"),
        ("Bridge routes", format!("{routes_enabled}/{}", routes.total), "enabled / total"),
    ]);
    let content = html! {
        @if !all_empty {
            div class="id-pane" {
                div class="id-graphscroll" {
                    (trust_graph(
                        &health.items,
                        &routes.items,
                        &sps.items,
                        &clients.items,
                        counts.saml_idps
                    ))
                }
            }
        }
        (strip)
        @if all_empty {
            p .empty { "No identity objects are registered with the admin API." }
        } @else {
            (idp_health_section(&health.items, counts.saml_idps))
        }
    };
    let body = identity_page_body(title, lede, "overview", &counts, content);
    Ok(Html(page(title, body)).into_response())
}

async fn identity_clients(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(resp) = identity_denied(&st, &headers) {
        return Ok(resp);
    }
    let data = IdentityData::load(&st.admin_api);
    let counts = data.counts();
    let title = "OIDC clients";
    let lede = "OAuth2/OIDC clients registered with the gateway admin API.";
    let content = match data.clients {
        Err(err) => identity_error_body(
            title,
            lede,
            "clients",
            "/identity/clients",
            &st.admin_api,
            &counts,
            &err,
        ),
        Ok(list) => {
            let enabled = list.items.iter().filter(|c| c.enabled).count();
            let disabled = list.items.iter().filter(|c| !c.enabled).count();
            let body = html! {
                (summary_strip(&[
                    ("Enabled", enabled.to_string(), ""),
                    ("Disabled", disabled.to_string(), ""),
                    ("Total", list.total.to_string(), ""),
                ]))
                @if list.items.is_empty() {
                    p .empty { "No OIDC clients are registered with the admin API." }
                } @else {
                    (table_scroll(html! {
                        table class="id-table" {
                            thead {
                                tr {
                                    th scope="col" { "Client" }
                                    th scope="col" { "Tenant" }
                                    th scope="col" { "Redirect URIs" }
                                    th scope="col" { "Grant types" }
                                    th scope="col" { "State" }
                                }
                            }
                            tbody {
                                @for c in &list.items {
                                    tr {
                                        (object_cell(&c.client_name, &c.id))
                                        td class="id-id" { (c.tenant_id) }
                                        td class="id-nowrap" { (redirect_summary(&c.redirect_uris)) }
                                        td class="id-id" {
                                            @if c.grant_types.is_empty() {
                                                "—"
                                            } @else {
                                                (c.grant_types.join(", "))
                                            }
                                        }
                                        td { (enabled_badge(c.enabled)) }
                                    }
                                }
                            }
                        }
                    }))
                }
            };
            identity_page_body(title, lede, "clients", &counts, body)
        }
    };
    Ok(Html(page(title, content)).into_response())
}

async fn identity_saml_sps(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(resp) = identity_denied(&st, &headers) {
        return Ok(resp);
    }
    let data = IdentityData::load(&st.admin_api);
    let counts = data.counts();
    let title = "SAML service providers";
    let lede = "SAML 2.0 service providers that use this gateway as their identity provider.";
    let content = match data.saml_sps {
        Err(err) => identity_error_body(
            title,
            lede,
            "saml-sps",
            "/identity/saml-sps",
            &st.admin_api,
            &counts,
            &err,
        ),
        Ok(list) => {
            let enabled = list.items.iter().filter(|s| s.enabled).count();
            let disabled = list.items.iter().filter(|s| !s.enabled).count();
            let body = html! {
                (summary_strip(&[
                    ("Enabled", enabled.to_string(), ""),
                    ("Disabled", disabled.to_string(), ""),
                    ("Total", list.total.to_string(), ""),
                ]))
                @if list.items.is_empty() {
                    p .empty { "No SAML service providers are registered with the admin API." }
                } @else {
                    (table_scroll(html! {
                        table class="id-table id-table-wide" {
                            thead {
                                tr {
                                    th scope="col" { "Service provider" }
                                    th scope="col" { "ACS URL" }
                                    th scope="col" { "Binding" }
                                    th scope="col" { "NameID format" }
                                    th scope="col" { "State" }
                                }
                            }
                            tbody {
                                @for s in &list.items {
                                    tr {
                                        (object_cell(&s.name, &s.entity_id))
                                        td class="id-id" { (s.acs_url) }
                                        td class="id-id" { (s.acs_binding) }
                                        td class="id-id" { (s.name_id_format) }
                                        td { (enabled_badge(s.enabled)) }
                                    }
                                }
                            }
                        }
                    }))
                }
            };
            identity_page_body(title, lede, "saml-sps", &counts, body)
        }
    };
    Ok(Html(page(title, content)).into_response())
}

async fn identity_saml_idps(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(resp) = identity_denied(&st, &headers) {
        return Ok(resp);
    }
    let data = IdentityData::load(&st.admin_api);
    let counts = data.counts();
    let title = "SAML identity providers";
    let lede = "External SAML 2.0 identity providers the gateway federates with.";
    let content = match data.saml_idps {
        Err(err) => identity_error_body(
            title,
            lede,
            "saml-idps",
            "/identity/saml-idps",
            &st.admin_api,
            &counts,
            &err,
        ),
        Ok(list) => {
            let enabled = list.items.iter().filter(|i| i.enabled).count();
            let disabled = list.items.iter().filter(|i| !i.enabled).count();
            let body = html! {
                (summary_strip(&[
                    ("Enabled", enabled.to_string(), ""),
                    ("Disabled", disabled.to_string(), ""),
                    ("Total", list.total.to_string(), ""),
                ]))
                @if list.items.is_empty() {
                    p .empty { "No SAML identity providers are registered with the admin API." }
                } @else {
                    (table_scroll(html! {
                        table class="id-table id-table-wide" {
                            thead {
                                tr {
                                    th scope="col" { "Identity provider" }
                                    th scope="col" { "SSO URL" }
                                    th scope="col" { "Binding" }
                                    th scope="col" { "NameID format" }
                                    th scope="col" { "State" }
                                }
                            }
                            tbody {
                                @for i in &list.items {
                                    tr {
                                        (object_cell(&i.name, &i.entity_id))
                                        td class="id-id" { (i.sso_url) }
                                        td class="id-id" { (i.sso_binding) }
                                        td class="id-id" { (i.name_id_format) }
                                        td { (enabled_badge(i.enabled)) }
                                    }
                                }
                            }
                        }
                    }))
                }
            };
            identity_page_body(title, lede, "saml-idps", &counts, body)
        }
    };
    Ok(Html(page(title, content)).into_response())
}

async fn identity_attribute_maps(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(resp) = identity_denied(&st, &headers) {
        return Ok(resp);
    }
    let data = IdentityData::load(&st.admin_api);
    let counts = data.counts();
    let title = "Attribute maps";
    let lede = "Claim mappings the bridge applies when converting between OIDC and SAML.";
    let content = match data.attribute_maps {
        Err(err) => identity_error_body(
            title,
            lede,
            "attribute-maps",
            "/identity/attribute-maps",
            &st.admin_api,
            &counts,
            &err,
        ),
        Ok(list) => {
            let mappings: usize = list.items.iter().map(|m| m.mappings.len()).sum();
            let body = html! {
                (summary_strip(&[
                    ("Maps", list.total.to_string(), ""),
                    ("Mappings", mappings.to_string(), ""),
                ]))
                @if list.items.is_empty() {
                    p .empty { "No attribute maps are registered with the admin API." }
                } @else {
                    (table_scroll(html! {
                        table class="id-table" {
                            thead {
                                tr {
                                    th scope="col" { "Map" }
                                    th scope="col" { "Description" }
                                    th scope="col" class="num" { "Mappings" }
                                }
                            }
                            tbody {
                                @for m in &list.items {
                                    tr {
                                        (object_cell(&m.name, &m.id))
                                        td { (m.description.as_deref().unwrap_or("—")) }
                                        td .num { (m.mappings.len()) }
                                    }
                                }
                            }
                        }
                    }))
                }
            };
            identity_page_body(title, lede, "attribute-maps", &counts, body)
        }
    };
    Ok(Html(page(title, content)).into_response())
}

async fn identity_bridge_routes(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(resp) = identity_denied(&st, &headers) {
        return Ok(resp);
    }
    let data = IdentityData::load(&st.admin_api);
    let counts = data.counts();
    let title = "Bridge routes";
    let lede = "Protocol bridge routes: which source is translated into which target, and with what map.";
    let content = match data.bridge_routes {
        Err(err) => identity_error_body(
            title,
            lede,
            "bridge-routes",
            "/identity/bridge-routes",
            &st.admin_api,
            &counts,
            &err,
        ),
        Ok(list) => {
            let enabled = list.items.iter().filter(|r| r.enabled).count();
            let drafts = list.items.iter().filter(|r| r.is_draft).count();
            let body = html! {
                (summary_strip(&[
                    ("Enabled", enabled.to_string(), ""),
                    ("Draft", drafts.to_string(), ""),
                    ("Total", list.total.to_string(), ""),
                ]))
                @if list.items.is_empty() {
                    p .empty { "No bridge routes are registered with the admin API." }
                } @else {
                    (table_scroll(html! {
                        table class="id-table" {
                            thead {
                                tr {
                                    th scope="col" { "Route" }
                                    th scope="col" { "Protocol" }
                                    th scope="col" { "Source ▸ Target" }
                                    th scope="col" { "Attribute map" }
                                    th scope="col" { "State" }
                                }
                            }
                            tbody {
                                @for r in &list.items {
                                    tr {
                                        (object_cell(&r.name, &r.id))
                                        td {
                                            (protocol_pair(&r.source_protocol, &r.target_protocol))
                                        }
                                        td class="id-id" {
                                            (r.source_id) " ▸ " (r.target_id)
                                        }
                                        td class="id-id" {
                                            (r.attribute_map_id.as_deref().unwrap_or("—"))
                                        }
                                        td { (route_state_badge(r.enabled, r.is_draft)) }
                                    }
                                }
                            }
                        }
                    }))
                }
            };
            identity_page_body(title, lede, "bridge-routes", &counts, body)
        }
    };
    Ok(Html(page(title, content)).into_response())
}

async fn identity_sessions(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(resp) = identity_denied(&st, &headers) {
        return Ok(resp);
    }
    let data = IdentityData::load(&st.admin_api);
    let counts = data.counts();
    let title = "Sessions";
    let lede = "Bridge sessions reported by the gateway admin API, active and historical.";
    let content = match data.sessions {
        Err(err) => identity_error_body(
            title,
            lede,
            "sessions",
            "/identity/sessions",
            &st.admin_api,
            &counts,
            &err,
        ),
        Ok(list) => {
            let active = list.items.iter().filter(|s| s.is_active).count();
            let body = html! {
                (summary_strip(&[
                    ("Active", active.to_string(), ""),
                    ("Total", list.total.to_string(), ""),
                ]))
                @if list.items.is_empty() {
                    p .empty { "No sessions are recorded by the admin API." }
                } @else {
                    (table_scroll(html! {
                        table class="id-table" {
                            thead {
                                tr {
                                    th scope="col" { "Session" }
                                    th scope="col" { "Protocol" }
                                    th scope="col" { "Expires" }
                                    th scope="col" { "State" }
                                }
                            }
                            tbody {
                                @for s in &list.items {
                                    tr {
                                        td class="id-obj" {
                                            span class="id-obj-name mono" { (s.source_user) }
                                            span class="id-obj-id" { (s.correlation_id) }
                                        }
                                        td {
                                            (protocol_pair(&s.source_protocol, &s.target_protocol))
                                        }
                                        td class="mono id-nowrap" { (s.expires_at) }
                                        td { (active_badge(s.is_active)) }
                                    }
                                }
                            }
                        }
                    }))
                }
            };
            identity_page_body(title, lede, "sessions", &counts, body)
        }
    };
    Ok(Html(page(title, content)).into_response())
}

async fn identity_monitoring(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(resp) = identity_denied(&st, &headers) {
        return Ok(resp);
    }
    let data = IdentityData::load(&st.admin_api);
    let counts = data.counts();
    let title = "Identity monitoring";
    let lede = "IdP health, authentication rate and bridge traffic, as reported by the gateway admin API.";
    let monitoring = MonitoringData::load(&st.admin_api);
    let (health, auth, traffic) = match (
        &monitoring.idp_health,
        &monitoring.auth_rate,
        &monitoring.bridge_traffic,
    ) {
        (Ok(h), Ok(a), Ok(t)) => (h, a, t),
        (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => {
            let body = identity_error_body(
                title,
                lede,
                "monitoring",
                "/identity/monitoring",
                &st.admin_api,
                &counts,
                err,
            );
            return Ok(Html(page(title, body)).into_response());
        }
    };
    let last = auth.items.last();
    let body = html! {
        (summary_strip(&[
            (
                "Requests / s",
                last.map(|p| format!("{:.2}", p.requests_per_sec))
                    .unwrap_or_else(|| "—".to_string()),
                "last sample",
            ),
            (
                "Success %",
                last.map(|p| format!("{:.1}", p.success_rate))
                    .unwrap_or_else(|| "—".to_string()),
                "last sample",
            ),
            (
                "Error %",
                last.map(|p| format!("{:.1}", p.error_rate))
                    .unwrap_or_else(|| "—".to_string()),
                "last sample",
            ),
            ("Bridge sessions", format!("{:.0}", traffic.total), ""),
        ]))
        @if health.items.is_empty() && auth.items.is_empty() && traffic.total == 0.0 {
            p .empty { "No monitoring data is reported by the admin API." }
        } @else {
            (idp_health_section(&health.items, counts.saml_idps))
            h2 class="id-sec" data-reveal="" style="--i:1" { "Auth rate" }
            @if auth.items.is_empty() {
                p .empty { "No auth-rate samples were returned by the admin API." }
            } @else {
                (table_scroll(html! {
                    table class="id-table" {
                        thead {
                            tr {
                                th scope="col" { "Timestamp" }
                                th scope="col" class="num" { "Requests/s" }
                                th scope="col" class="num" { "Success %" }
                                th scope="col" class="num" { "Error %" }
                            }
                        }
                        tbody {
                            @for p in &auth.items {
                                tr {
                                    td class="id-id" { (p.timestamp) }
                                    td .num { (format!("{:.2}", p.requests_per_sec)) }
                                    td .num { (format!("{:.1}", p.success_rate)) }
                                    td .num { (format!("{:.1}", p.error_rate)) }
                                }
                            }
                        }
                    }
                }))
            }
            h2 class="id-sec" data-reveal="" style="--i:1" { "Bridge traffic" }
            (table_scroll(html! {
                table class="id-table id-table-slim" {
                    thead {
                        tr {
                            th scope="col" { "Direction" }
                            th scope="col" class="num" { "Sessions" }
                        }
                    }
                    tbody {
                        tr {
                            td { (protocol_pair("saml", "oidc")) }
                            td .num { (format!("{:.0}", traffic.saml_to_oidc)) }
                        }
                        tr {
                            td { (protocol_pair("oidc", "saml")) }
                            td .num { (format!("{:.0}", traffic.oidc_to_saml)) }
                        }
                        tr {
                            td { (protocol_pair("wsfed", "oidc")) }
                            td .num { (format!("{:.0}", traffic.wsfed_to_oidc)) }
                        }
                        tr {
                            td { (protocol_pair("oidc", "wsfed")) }
                            td .num { (format!("{:.0}", traffic.oidc_to_wsfed)) }
                        }
                        tr {
                            td { "Total" }
                            td .num { (format!("{:.0}", traffic.total)) }
                        }
                    }
                }
            }))
        }
    };
    let with_page = identity_page_body(title, lede, "monitoring", &counts, body);
    Ok(Html(page(title, with_page)).into_response())
}

// -------------------------------------------------------------- releases ----

/// A refusal with a reason, as a 400 — a missing deployment reason is the caller's mistake, not
/// the server's.
fn refused(title: &str, msg: &str, back: &str) -> Response {
    let body = html! {
        h1 { (title) }
        div .error { p { (msg) } }
        p { a .btn href=(back) { "Back" } }
    };
    (StatusCode::BAD_REQUEST, Html(page(title, body))).into_response()
}

/// Stamp the release block onto a document and render it to the exact text that is hashed and
/// delivered.
fn stamp_release(mut doc: serde_json::Value, version: i64, reason: &str) -> String {
    // `export_document` builds an object; there is no other shape it can return.
    let o = doc.as_object_mut().expect("the provisioning document is a JSON object");
    o.insert(
        "release".to_string(),
        serde_json::json!({ "version": version, "reason": reason }),
    );
    document_text(&doc)
}

/// The session cookie the console sets on sign-in.
const SESSION_COOKIE: &str = "iron_dash_session";

fn session_id(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some(v) = part.trim().strip_prefix(&format!("{SESSION_COOKIE}=")) {
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// The signed-in console user behind the request, if any.
fn current_user(st: &Arc<AppState>, headers: &HeaderMap) -> Option<UserRow> {
    let sid = session_id(headers)?;
    let now = dashboard_core::now_rfc3339();
    let store = st.store.lock().unwrap();
    store.session_user(&sid, &now).ok().flatten()
}

/// The actor the settings describe — used for `would_deny` dual-run and for background work.
fn settings_actor(st: &Arc<AppState>) -> dashboard_core::authz::Actor {
    let store = st.store.lock().unwrap();
    let roles = store
        .get_setting("authz.roles")
        .ok()
        .flatten()
        .unwrap_or_else(|| "admin".to_string());
    let mfa = store
        .get_setting("authz.mfa")
        .ok()
        .flatten()
        .map(|v| !v.trim().eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    dashboard_core::authz::Actor::console(&roles, mfa)
}

/// Who is acting: the signed-in console user if there is one, otherwise the settings actor.
/// The second element is the principal name for the relationship check (`user:<email>`), which
/// exists only for a real sign-in.
fn authz_actor(
    st: &Arc<AppState>,
    headers: &HeaderMap,
) -> (dashboard_core::authz::Actor, Option<String>) {
    match current_user(st, headers) {
        Some(u) => (
            dashboard_core::authz::Actor {
                name: u.email.clone(),
                roles: u.roles.clone(),
                mfa: u.mfa_enabled,
                active: u.active,
            },
            Some(u.email),
        ),
        None => (settings_actor(st), None),
    }
}

/// Seed the console user and the relationship tuples the model needs, once, at startup.
/// Idempotent: `INSERT OR IGNORE` on the tuples and a user count check.
fn seed_authz(st: &Arc<AppState>) {
    let now = dashboard_core::now_rfc3339();
    let store = st.store.lock().unwrap();
    if store.user_count().unwrap_or(1) == 0 {
        let email = std::env::var("IRONSTONE_ADMIN_EMAIL").unwrap_or_else(|_| "admin@localhost".into());
        let password =
            std::env::var("IRONSTONE_ADMIN_PASSWORD").unwrap_or_else(|_| "ironstone".into());
        let _ = store.create_user(
            "u-admin",
            &email,
            "Console admin",
            "default",
            "platform-admin,admin",
            &dashboard_core::hash_password(&password),
            &now,
        );
        eprintln!("authz: seeded console admin {email} (set IRONSTONE_ADMIN_PASSWORD to change)");
    }
    let mut rel = st.relations.lock().unwrap();
    if let Ok(users) = store.list_users() {
        for u in users {
            if u.roles.iter().any(|r| r == "admin" || r == "platform-admin") {
                let t = user_is(&u.email, "admin", &format!("tenant:{}", u.tenant));
                let _ = rel.write(&store, &t);
            }
        }
    }
    if let Ok(apis) = store.list() {
        for a in apis {
            let t = api_belongs_to(&a.id, &a.tenant);
            let _ = rel.write(&store, &t);
        }
    }
}

fn rfc3339_in(seconds: u64) -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        + seconds;
    format!("{secs}Z")
}

fn new_session_id() -> String {
    format!("s_{}{}", now_millis(), new_hex(8))
}

/// The Cedar entity attributes the dashboard knows about an API.
fn api_ref_of(api: &dashboard_core::Api) -> dashboard_core::authz::ApiRef {
    dashboard_core::authz::ApiRef {
        id: api.id.clone(),
        tenant: api.tenant.clone(),
        status: api.status.as_str().to_string(),
        base_path: api.base_path.clone(),
        upstream: api.upstream.clone(),
        routes: api.routes.len(),
    }
}

/// `would_deny` (decide and record, the dual-run) or `enforce` (refuse with 403).
fn authz_mode(st: &Arc<AppState>) -> dashboard_core::AuthzMode {
    let setting = {
        let store = st.store.lock().unwrap();
        store.get_setting("authz.mode").ok().flatten()
    };
    dashboard_core::authz::mode(setting.as_deref())
}

/// The outcome of one delivery attempt: the version created (None when authorization refused it
/// in enforce mode), what the target answered, and the authorization decision.
struct Delivered {
    version: Option<i64>,
    outcome: Option<DeployOutcome>,
    decision: dashboard_core::AuthzDecision,
}

/// Authorize, record a new immutable version and deliver it.
///
/// Order matters and is the point of the function: **authorize first, record second, deliver
/// third**. A refusal never creates a version and never touches the target. The store mutex is
/// held only around database work — never across the delivery, which may be a network call.
///
/// The caller has already read the API (it needs the document), so it is passed in: there is no
/// "API vanished" state for this function to answer, and none of the callers can be handed a
/// delivery for an API that does not exist.
fn deliver(
    st: &Arc<AppState>,
    headers: &HeaderMap,
    api: &dashboard_core::Api,
    doc: serde_json::Value,
    reason: &str,
    action: &str,
) -> Result<Delivered, AppError> {
    let api_id = api.id.as_str();
    let (tenant, version, text, sha) = {
        let store = st.store.lock().unwrap();
        let version = store.next_version(api_id)?;
        let text = stamp_release(doc, version, reason);
        let sha = sha256_hex(&text);
        (api.tenant.clone(), version, text, sha)
    };

    // Both engines decide: Cedar on attributes (MFA, reason, tenant status, approval) and the
    // relationship graph on "is this principal a deployer of this API".
    let (actor_ctx, principal) = authz_actor(st, headers);
    let actor = actor_ctx.name.clone();
    let mode = authz_mode(st);
    if let Some(decision) = require_session(st, &principal, action, api_id) {
        return Ok(Delivered {
            version: None,
            outcome: None,
            decision,
        });
    }
    let tenant_ref = dashboard_core::authz::TenantRef::active(&tenant);
    let api_ref = dashboard_core::authz::ApiRef {
        id: api.id.clone(),
        tenant: tenant.clone(),
        status: api.status.as_str().to_string(),
        base_path: api.base_path.clone(),
        upstream: api.upstream.clone(),
        routes: api.routes.len(),
    };
    let release_ref = dashboard_core::authz::ReleaseRef {
        api_id: api.id.clone(),
        tenant: tenant.clone(),
        version,
        sha256: sha.clone(),
        reason: reason.to_string(),
    };
    let ctx = dashboard_core::authz::DeployContext::staging(actor_ctx.mfa, reason);
    let relation_name = "deployer";
    let relation_object = format!("api:{api_id}");
    let related = match &principal {
        Some(email) => {
            let rels = st.relations.lock().unwrap();
            rels.check(&format!("user:{email}"), relation_name, &relation_object)
        }
        None => false,
    };
    let cedar = if action == "rollback" {
        dashboard_core::authz::rollback(&actor_ctx, &tenant_ref, &api_ref, &tenant, &release_ref, &ctx)
    } else {
        dashboard_core::authz::deploy(&actor_ctx, &tenant_ref, &api_ref, &tenant, &release_ref, &ctx)
    };
    // The second engine's answer is folded in: no relationship, no allow.
    let decision = if cedar.is_allow() && !related {
        dashboard_core::AuthzDecision {
            outcome: dashboard_core::AuthzOutcome::Deny,
            policy_ids: Vec::new(),
            detail: format!(
                "no relationship: user:{} is not {relation_name} of {relation_object}",
                principal.clone().unwrap_or_else(|| "(no sign-in)".to_string())
            ),
        }
    } else {
        cedar
    };
    {
        let store = st.store.lock().unwrap();
        let now = dashboard_core::now_rfc3339();
        store.audit(
            &now,
            &actor,
            "authz",
            api_id,
            &format!(
                "{} relation={relation_name}:{} mode={}",
                decision.audit(),
                if related { "yes" } else { "no" },
                mode.as_str()
            ),
        )?;
    }
    if !decision.is_allow() && mode == dashboard_core::AuthzMode::Enforce {
        return Ok(Delivered {
            version: None,
            outcome: None,
            decision,
        });
    }

    {
        let store = st.store.lock().unwrap();
        let now = dashboard_core::now_rfc3339();
        store.record_version(&tenant, api_id, &text, &sha, reason, &actor, &now)?;
        store.audit(
            &now,
            &actor,
            "api.version",
            api_id,
            &format!("v{version} {tenant} — {reason}"),
        )?;
    }
    let requested_at = dashboard_core::now_rfc3339();
    // The gateway's OpenAPI ingest endpoint takes the ORIGINAL spec text; the version ledger keeps
    // the stamped release document. Both come from the same api_id, so a delivery cannot disagree
    // with what was recorded.
    let spec_for_target = {
        let store = st.store.lock().unwrap();
        store.spec_text(api_id).ok().flatten()
    };
    let outcome = st.target.deploy(
        &tenant,
        api_id,
        version,
        reason,
        &text,
        spec_for_target.as_deref(),
    );
    let finished_at = dashboard_core::now_rfc3339();
    let revision = {
        let store = lock_store(st);
        store.record_deployment(&NewDeployment {
            tenant: &tenant,
            api_id,
            version,
            target: &st.target.describe(),
            reason,
            actor: &actor,
            requested_at: &requested_at,
            finished_at: &finished_at,
            ok: outcome.ok,
            http_status: outcome.http_status.map(|c| c as i64),
            detail: &outcome.detail,
            gateway_ref: outcome.gateway_ref.as_deref(),
        })?;
        store.audit(
            &finished_at,
            &actor,
            if outcome.ok {
                "api.deployed"
            } else {
                "api.deploy_failed"
            },
            api_id,
            &format!("v{version} to {} — {}", st.target.describe(), outcome.detail),
        )?;
        // The revision `record_deployment` just bumped (or left alone, for a failed delivery),
        // read under the same lock so the signal cannot carry a value another writer has moved on
        // from. It goes into the Kafka message below; the pull endpoint reads the same column.
        store.revision(&tenant)?
    };
    if outcome.ok {
        // One signal per successful deploy or rollback; a failed delivery changed nothing and
        // publishes nothing. The signal is the wake-up, not the payload: the data plane pulls the
        // documents from `GET /api/control-plane/apis`.
        let signal = ConfigSignal {
            kind: if action == "rollback" {
                SignalKind::ApiRolledBack
            } else {
                SignalKind::ApiDeployed
            },
            tenant: tenant.clone(),
            api_id: api_id.to_string(),
            version,
            revision,
            sha256: sha.clone(),
        };
        if let Err(e) = st.signals.publish(&signal) {
            // One line, no secret and no document. A signal failure never fails the deploy: the
            // pull endpoint is the source of truth.
            eprintln!("config signal: {e}");
        }
    }
    Ok(Delivered {
        version: Some(version),
        outcome: Some(outcome),
        decision,
    })
}

/// While enforcing, a change needs a session: the settings actor is a dual-run fallback, not an
/// identity. Returns the denial to show when there is no session, `None` when the caller is
/// signed in (or when the mode is `would_deny`).
fn require_session(
    st: &Arc<AppState>,
    principal: &Option<String>,
    action: &str,
    target: &str,
) -> Option<dashboard_core::AuthzDecision> {
    if principal.is_some() || authz_mode(st) != dashboard_core::AuthzMode::Enforce {
        return None;
    }
    let decision = dashboard_core::AuthzDecision {
        outcome: dashboard_core::AuthzOutcome::Deny,
        policy_ids: Vec::new(),
        detail: format!("no session: sign in before {action} while enforcing"),
    };
    let store = st.store.lock().unwrap();
    let now = dashboard_core::now_rfc3339();
    let _ = store.audit(&now, "dashboard", "authz", target, &decision.audit());
    Some(decision)
}

/// The gate for an API change (policies, upstream, preset, publish, delete, subscribe, clone).
///
/// `cedar_action` is the Cedar action (`edit` or `publish`), `relation` the OpenFGA relation on
/// `api:<id>`. Returns the denial to show when the change must be refused (392/403 in enforce
/// mode); `None` means carry on — allowed, or recorded-and-allowed in `would_deny`.
fn gate_api_change(
    st: &Arc<AppState>,
    headers: &HeaderMap,
    api: &dashboard_core::Api,
    cedar_action: &str,
    relation: &str,
    target: &str,
) -> Option<dashboard_core::AuthzDecision> {
    let (actor, principal) = authz_actor(st, headers);
    let mode = authz_mode(st);
    if let Some(d) = require_session(st, &principal, cedar_action, target) {
        return Some(d);
    }
    let tenant_ref = dashboard_core::authz::TenantRef::active(&api.tenant);
    let cedar = if cedar_action == "publish" {
        dashboard_core::authz::publish(&actor, &tenant_ref, &api_ref_of(api), &api.tenant)
    } else {
        dashboard_core::authz::edit(&actor, &tenant_ref, &api_ref_of(api), &api.tenant)
    };
    let object = format!("api:{}", api.id);
    let related = match &principal {
        Some(email) => {
            let rels = st.relations.lock().unwrap();
            rels.check(&format!("user:{email}"), relation, &object)
        }
        None => false,
    };
    let decision = if cedar.is_allow() && !related {
        dashboard_core::AuthzDecision {
            outcome: dashboard_core::AuthzOutcome::Deny,
            policy_ids: Vec::new(),
            detail: format!(
                "no relationship: user:{} is not {relation} of {object}",
                principal.clone().unwrap_or_else(|| "(no sign-in)".to_string())
            ),
        }
    } else {
        cedar
    };
    {
        let store = st.store.lock().unwrap();
        let now = dashboard_core::now_rfc3339();
        let _ = store.audit(
            &now,
            &actor.name,
            "authz",
            target,
            &format!(
                "{} relation={relation}:{} mode={}",
                decision.audit(),
                if related { "yes" } else { "no" },
                mode.as_str()
            ),
        );
    }
    if !decision.is_allow() && mode == dashboard_core::AuthzMode::Enforce {
        Some(decision)
    } else {
        None
    }
}

/// The gate for a tenant-level create — an import, a clone, a consumer — Cedar
/// `importSpec`/`manageIdentity` on the tenant and the OpenFGA relation `admin` on
/// `tenant:<slug>`.
fn gate_import(
    st: &Arc<AppState>,
    headers: &HeaderMap,
    tenant: &str,
    spec_sha256: &str,
    cedar_action: &str,
    target: &str,
) -> Option<dashboard_core::AuthzDecision> {
    let (actor, principal) = authz_actor(st, headers);
    let mode = authz_mode(st);
    if let Some(d) = require_session(st, &principal, cedar_action, target) {
        return Some(d);
    }
    let tenant_ref = dashboard_core::authz::TenantRef::active(tenant);
    let cedar = if cedar_action == "manageIdentity" {
        dashboard_core::authz::manage_identity(&actor, &tenant_ref, "consumer")
    } else {
        dashboard_core::authz::import_spec(&actor, &tenant_ref, spec_sha256)
    };
    let object = format!("tenant:{tenant}");
    let related = match &principal {
        Some(email) => {
            let rels = st.relations.lock().unwrap();
            rels.check(&format!("user:{email}"), "admin", &object)
        }
        None => false,
    };
    let decision = if cedar.is_allow() && !related {
        dashboard_core::AuthzDecision {
            outcome: dashboard_core::AuthzOutcome::Deny,
            policy_ids: Vec::new(),
            detail: format!(
                "no relationship: user:{} is not admin of {object}",
                principal.clone().unwrap_or_else(|| "(no sign-in)".to_string())
            ),
        }
    } else {
        cedar
    };
    {
        let store = st.store.lock().unwrap();
        let now = dashboard_core::now_rfc3339();
        let _ = store.audit(
            &now,
            &actor.name,
            "authz",
            target,
            &format!(
                "{} relation=admin:{} mode={}",
                decision.audit(),
                if related { "yes" } else { "no" },
                mode.as_str()
            ),
        );
    }
    if !decision.is_allow() && mode == dashboard_core::AuthzMode::Enforce {
        Some(decision)
    } else {
        None
    }
}

/// Is this API visible to the caller? Cedar `read` **and** the OpenFGA relation `viewer` on
/// `api:<id>`. In `would_deny` everything stays readable (the dual-run); while enforcing, a
/// non-allow is a denial. Reads are not audited — only refusals are, through the 403 page.
fn view_denial(
    st: &Arc<AppState>,
    headers: &HeaderMap,
    id: &str,
    tenant: &str,
) -> Option<dashboard_core::AuthzDecision> {
    if authz_mode(st) != dashboard_core::AuthzMode::Enforce {
        return None;
    }
    let (actor, principal) = authz_actor(st, headers);
    let tenant_ref = dashboard_core::authz::TenantRef::active(tenant);
    let api_ref = dashboard_core::authz::ApiRef {
        id: id.to_string(),
        tenant: tenant.to_string(),
        status: "published".to_string(),
        base_path: String::new(),
        upstream: String::new(),
        routes: 0,
    };
    let cedar = dashboard_core::authz::read(&actor, &tenant_ref, &api_ref, tenant);
    let object = format!("api:{id}");
    let related = match &principal {
        Some(email) => {
            let rels = st.relations.lock().unwrap();
            rels.check(&format!("user:{email}"), "viewer", &object)
        }
        None => false,
    };
    if cedar.is_allow() && related {
        return None;
    }
    Some(if cedar.is_allow() {
        dashboard_core::AuthzDecision {
            outcome: dashboard_core::AuthzOutcome::Deny,
            policy_ids: Vec::new(),
            detail: format!(
                "no relationship: user:{} is not viewer of {object}",
                principal.clone().unwrap_or_else(|| "(no sign-in)".to_string())
            ),
        }
    } else {
        cedar
    })
}

/// 403 with the Cedar decision on the page.
fn forbidden(title: &str, decision: &dashboard_core::AuthzDecision, back: &str) -> Response {
    let body = html! {
        h1 { (title) }
        div .error {
            p { (decision.detail.clone()) }
            p .mono { (decision.audit()) }
        }
        p .hint { "The shared Cedar policy set decided this. See /authz for the mode, the actor and the policies loaded." }
        p { a .btn href=(back) { "Back" } }
    };
    (StatusCode::FORBIDDEN, Html(page(title, body))).into_response()
}

// ------------------------------------------------ control plane (pull) ----

#[derive(Deserialize)]
struct ControlPlaneQuery {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    since: Option<i64>,
}

/// The store behind its mutex, recovering a poisoned lock rather than panicking a request.
fn lock_store(st: &Arc<AppState>) -> std::sync::MutexGuard<'_, Store> {
    st.store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Constant-time comparison of the presented node secret with the configured one.
///
/// The same shape as `verify_password` in dashboard-core: XOR-fold every byte and compare once,
/// so the comparison time does not depend on where the first differing byte is. The length check
/// does reveal the length of the configured secret, the standard trade-off for a fixed bearer
/// token.
fn node_secret_matches(expected: &str, presented: &str) -> bool {
    let a = expected.as_bytes();
    let b = presented.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 401 for the pull endpoint. The reason is fixed on purpose: it never echoes the secret, and the
/// request log line carries only the path, never a header.
fn node_unauthorized() -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "unauthorized",
            "detail": "Authorization: Bearer <node secret> is required on the control-plane endpoint"
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

/// `GET /api/control-plane/apis?tenant=<tenant>&since=<revision>` — the data plane's pull.
///
/// This is the control plane's answer to Tyk's `/system/apis`: the current revision for the
/// tenant and, for every API that has a successful deployment, the stored version document of
/// the latest one. `since` equal to the current revision is `304` with an empty body — the data
/// plane holds what is current, so there is nothing to send.
///
/// Authenticated by the node secret (`IRONSTONE_GATEWAY_NODE_SECRET`), not by a console session:
/// the caller is the data plane. It rides the console's own listener, so the mTLS hop is its
/// transport protection.
async fn control_plane_apis(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<ControlPlaneQuery>,
) -> Response {
    let Some(expected) = st.node_secret.as_deref() else {
        // Without a configured secret there is nothing a caller could present that would be
        // right, so every request is refused. `serve()` logs the unset variable at startup.
        return node_unauthorized();
    };
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    if !presented.is_some_and(|got| node_secret_matches(expected, got)) {
        return node_unauthorized();
    }

    let tenant = query.tenant.unwrap_or_else(|| "default".to_string());
    let store = lock_store(&st);
    let revision = match store.revision(&tenant) {
        Ok(revision) => revision,
        Err(e) => return AppError::from(e).into_response(),
    };
    if query.since == Some(revision) {
        return StatusCode::NOT_MODIFIED.into_response();
    }
    let documents = match store.deployed_documents(&tenant) {
        Ok(documents) => documents,
        Err(e) => return AppError::from(e).into_response(),
    };
    drop(store);

    let mut apis = Vec::with_capacity(documents.len());
    for d in documents {
        match serde_json::from_str::<serde_json::Value>(&d.doc_json) {
            Ok(doc) => apis.push(serde_json::json!({
                "id": d.id,
                "tenant": d.tenant,
                "version": d.version,
                "sha256": d.sha256,
                "doc": doc,
            })),
            Err(e) => eprintln!(
                "control-plane: {}/{} v{}: stored version document is not JSON ({e}); omitted",
                d.tenant, d.id, d.version
            ),
        }
    }
    Json(serde_json::json!({ "revision": revision, "apis": apis })).into_response()
}

#[derive(Deserialize)]
struct DeployForm {
    reason: String,
}

async fn deploy_api(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Form(form): Form<DeployForm>,
) -> Result<Response, AppError> {
    let back = format!("/apis/{id}");
    let reason = match check_reason(&form.reason) {
        Ok(r) => r,
        Err(e) => return Ok(refused("Deployment refused", &e, &back)),
    };
    let (api, doc) = {
        let store = st.store.lock().unwrap();
        match store.get(&id)? {
            Some(api) => (api.clone(), export_document(&api)),
            None => return Ok(not_found(&format!("no API with id '{id}'"))),
        }
    };
    let d = deliver(&st, &headers, &api, doc, &reason, "deploy")?;
    if d.version.is_none() {
        return Ok(forbidden("Deployment denied", &d.decision, &back));
    }
    let v = d.version.unwrap_or_default();
    let ok = d.outcome.map(|o| o.ok).unwrap_or(false);
    Ok(Redirect::to(&format!("/apis/{id}?deployed={v}&ok={}", if ok { 1 } else { 0 })).into_response())
}

#[derive(Deserialize)]
struct RollbackForm {
    version: i64,
    reason: String,
}

/// Roll back by deploying an older version's document as a *new* version. Nothing is rewritten:
/// the history is linear, and "what was live" stays answerable.
async fn rollback_api(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Form(form): Form<RollbackForm>,
) -> Result<Response, AppError> {
    let back = format!("/apis/{id}/versions");
    let reason = match check_reason(&form.reason) {
        Ok(r) => r,
        Err(e) => return Ok(refused("Rollback refused", &e, &back)),
    };
    let (api, old) = {
        let store = st.store.lock().unwrap();
        (store.get(&id)?, store.get_version(&id, form.version)?)
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    let Some(old) = old else {
        return Ok(not_found(&format!(
            "no version v{} of '{id}'",
            form.version
        )));
    };
    let doc: serde_json::Value =
        serde_json::from_str(&old.doc_json).unwrap_or_else(|_| serde_json::json!({}));
    let why = format!("rollback to v{}: {}", form.version, reason);
    let d = deliver(&st, &headers, &api, doc, &why, "rollback")?;
    if d.version.is_none() {
        return Ok(forbidden("Rollback denied", &d.decision, &back));
    }
    let v = d.version.unwrap_or_default();
    let ok = d.outcome.map(|o| o.ok).unwrap_or(false);
    Ok(Redirect::to(&format!("/apis/{id}?deployed={v}&ok={}", if ok { 1 } else { 0 })).into_response())
}

#[derive(Deserialize)]
struct DeployAllForm {
    reason: String,
    #[serde(default)]
    tenant: Option<String>,
}

/// Deploy every published API with one reason. Sequential on purpose: an operator who picks this
/// wants a per-API result they can read, not a fan-out they cannot trace.
async fn deploy_all(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<DeployAllForm>,
) -> Result<Response, AppError> {
    let reason = match check_reason(&form.reason) {
        Ok(r) => r,
        Err(e) => return Ok(refused("Deployment refused", &e, "/deployments")),
    };
    let tenant_filter = form.tenant.clone().filter(|t| !t.trim().is_empty());
    let ids: Vec<(String, String)> = {
        let store = st.store.lock().unwrap();
        store
            .list()?
            .into_iter()
            .filter(|a| a.status == "published")
            .filter(|a| {
                tenant_filter
                    .as_deref()
                    .map_or(true, |t| a.tenant == t.trim())
            })
            .map(|a| (a.tenant, a.id))
            .collect()
    };
    let mut rows: Vec<(String, String, i64, bool, String)> = Vec::new();
    for (tenant, id) in &ids {
        let api = {
            let store = st.store.lock().unwrap();
            store.get(id)?
        };
        // The list was read moments ago; an API deleted since then is simply not part of this run.
        let Some(api) = api else { continue };
        let doc = export_document(&api);
        let d = deliver(&st, &headers, &api, doc, &reason, "deploy")?;
        match (d.version, d.outcome) {
            (Some(v), Some(out)) => rows.push((tenant.clone(), id.clone(), v, out.ok, out.detail)),
            _ => rows.push((tenant.clone(), id.clone(), 0, false, d.decision.audit())),
        }
    }
    let ok = rows.iter().filter(|r| r.3).count();
    let failed = rows.len() - ok;
    let body = html! {
        p .crumb { a href="/deployments" { "Deployments" } " / deployment run" }
        h1 { "Deployment run" }
        p .meta {
            @if let Some(t) = &tenant_filter { "tenant " span .mono { (t) } " · " }
            (rows.len()) " published APIs · " span .good { (ok) " deployed" }
            " · " span .bad { (failed) " failed" }
            " · reason " span .mono { (reason) }
        }
        @if rows.is_empty() {
            p .empty { "No published APIs to deploy. Publish an API first, then deploy." }
        } @else {
            table {
                thead { tr { th { "Tenant" } th { "API" } th { "Version" } th { "Result" } th { "Detail" } } }
                tbody {
                    @for (tenant, id, v, ok, detail) in &rows {
                        tr {
                            td .mono { (tenant) }
                            td { a href={ "/apis/" (id) } { (id) } }
                            td .num { "v" (v) }
                            td {
                                @if *ok {
                                    span .badge.published { "deployed" }
                                } @else {
                                    span .badge.draft { "failed" }
                                }
                            }
                            td .mono { (detail) }
                        }
                    }
                }
            }
        }
        p { a .btn.ghost href="/deployments" { "Deployment ledger" } }
    };
    Ok(Html(page("Deployment run", body)).into_response())
}

async fn versions_page(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let (api, versions, deployed) = {
        let store = st.store.lock().unwrap();
        (store.get(&id)?, store.list_versions(&id)?, store.latest_deployed(&id)?)
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    // Version documents are the API's content: the same viewer relationship as its page.
    if let Some(d) = view_denial(&st, &headers, &api.id, &api.tenant) {
        return Ok(forbidden("Not visible", &d, "/apis"));
    }
    let live = deployed.as_ref().map(|d| d.version);
    let body = html! {
        p .crumb { a href="/apis" { "APIs" } " / " a href={ "/apis/" (api.id) } { (api.title) } " / versions" }
        div .row {
            div {
                h1 { "Versions of " (api.title) }
                p .meta {
                    span .mono { (api.id) } " · " (versions.len()) " version(s) · "
                    @match &deployed {
                        Some(d) => {
                            "gateway is serving " span .mono { "v" (d.version) } " since " span .mono { (d.finished_at) }
                        }
                        None => { "never deployed" }
                    }
                }
            }
            a .btn.ghost href={ "/apis/" (api.id) } { "Back to the API" }
        }
        @if versions.is_empty() {
            p .empty { "No deployments yet. A version is created every time the API is deployed." }
        } @else {
            (scroll_pane(html! {
                table {
                    thead { tr { th { "Version" } th { "Reason" } th { "Actor" } th { "At" } th { "SHA-256" } th { "Live" } th { "" } } }
                    tbody {
                        @for v in &versions {
                            tr {
                                td .num { "v" (v.version) }
                                td { (v.reason) }
                                td .mono { (v.actor) }
                                td .mono { (v.created_at) }
                                td .mono { (v.sha256.chars().take(12).collect::<String>()) }
                                td {
                                    @if live == Some(v.version) {
                                        span .badge.published { "live" }
                                    }
                                }
                                td { a href={ "/apis/" (api.id) "/versions/" (v.version) } { "inspect" } }
                            }
                        }
                    }
                }
            }))
        }
        p .hint { "Every deployment is an immutable version — there is no cap, nothing is overwritten, and the version number never restarts." }
    };
    Ok(Html(page(&format!("{} versions", api.title), body)).into_response())
}

async fn version_page(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((id, n)): AxumPath<(String, i64)>,
) -> Result<Response, AppError> {
    let (api, this, prev) = {
        let store = st.store.lock().unwrap();
        (store.get(&id)?, store.get_version(&id, n)?, store.get_version(&id, n - 1)?)
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
    if let Some(d) = view_denial(&st, &headers, &api.id, &api.tenant) {
        return Ok(forbidden("Not visible", &d, "/apis"));
    }
    let Some(this) = this else {
        return Ok(not_found(&format!("no version v{n} of '{id}'")));
    };
    let doc = dashboard_core::release::parse_document(&this.doc_json);
    let diff: Vec<String> = match (&prev, &doc) {
        (Some(p), Some(new)) => match dashboard_core::release::parse_document(&p.doc_json) {
            Some(old) => diff_documents(&old, new),
            None => vec!["previous version is not readable".to_string()],
        },
        (None, _) => vec!["first version — nothing before it".to_string()],
        _ => vec!["this version is not readable".to_string()],
    };
    let pretty = doc
        .as_ref()
        .map(dashboard_core::release::pretty)
        .unwrap_or_else(|| this.doc_json.clone());
    let body = html! {
        p .crumb {
            a href="/apis" { "APIs" } " / "
            a href={ "/apis/" (api.id) } { (api.title) } " / "
            a href={ "/apis/" (api.id) "/versions" } { "versions" } " / v" (this.version)
        }
        h1 { (api.title) " v" (this.version) }
        p .meta {
            "reason " span .mono { (this.reason) } " · deployed by " span .mono { (this.actor) }
            " · " span .mono { (this.created_at) }
        }
        p .hint { "SHA-256 " span .mono { (this.sha256) } " — over the exact document bytes delivered." }
        div .panel {
            h2 { "Changes in this version" }
            @if diff.is_empty() {
                p .empty { "No change against v" (this.version - 1) "." }
            } @else {
                pre .diff {
                    @for line in &diff {
                        (line) "\n"
                    }
                }
            }
        }
        div .panel {
            h2 { "Roll back to this version" }
            form class="inline" method="post" action={ "/apis/" (api.id) "/rollback" } {
                input type="hidden" name="version" value=(this.version);
                input type="text" name="reason" placeholder="why — at least 8 characters" data-reveal="" style="--i:0";
                button .btn type="submit" data-reveal="" style="--i:1" { "Deploy v" (this.version) " again" }
            }
            p .hint { "Rolling back records a new version with this version's document. Nothing is rewritten and the history stays linear." }
        }
        div .panel {
            h2 { "Document" }
            pre { (pretty) }
        }
    };
    Ok(Html(page(&format!("{} v{}", api.title, this.version), body)).into_response())
}

#[derive(Deserialize)]
struct DeployQuery {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    api: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
}

async fn deployments_page(
    State(st): State<Arc<AppState>>,
    Query(q): Query<DeployQuery>,
) -> Result<Html<String>, AppError> {
    let limit = match q.limit {
        Some(0) => None,
        Some(n) => Some(n),
        None => Some(500),
    };
    let api_filter = q.api.clone().filter(|a| !a.trim().is_empty());
    let tenant_filter = q.tenant.clone().filter(|t| !t.trim().is_empty());
    let (rows, totals, published, tenants) = {
        let store = st.store.lock().unwrap();
        let published = store
            .list()?
            .into_iter()
            .filter(|a| a.status == "published")
            .filter(|a| tenant_filter.as_deref().map_or(true, |t| a.tenant == t))
            .count();
        (
            store.list_deployments(tenant_filter.as_deref(), api_filter.as_deref(), limit)?,
            store.deployment_totals(tenant_filter.as_deref())?,
            published,
            store.tenants()?,
        )
    };
    let body = html! {
        div .row {
            div {
                h1 { "Deployments" }
                p .meta {
                    @if let Some(t) = &tenant_filter { "tenant " span .mono { (t) } " · " }
                    (totals.0) " successful · " (totals.1) " failed · target "
                    span .mono { (st.target.describe()) }
                }
            }
        }
        div .panel {
            h2 { "Tenant" }
            p {
                a .btn.ghost href="/deployments" { "All tenants" }
                " "
                @for t in &tenants {
                    a .btn.ghost href={ "/deployments?tenant=" (t) } { (t) }
                    " "
                }
            }
            p .hint { "Every version and every deployment carries its tenant; the deploy target is namespaced by it." }
        }
        div .panel {
            h2 { "Deploy every published API" }
            form class="inline" method="post" action="/deploy-all" {
                @if let Some(t) = &tenant_filter {
                    input type="hidden" name="tenant" value=(t);
                }
                input type="text" name="reason" placeholder="reason for the whole run — at least 8 characters" data-reveal="" style="--i:0";
                button .btn type="submit" data-reveal="" style="--i:1" { "Deploy all published (" (published) ")" }
            }
            p .hint { "Runs one deployment per published API, in order, and reports each result. Every API gets its own new version." }
        }
        @if rows.is_empty() {
            p .empty { "No deployments yet. Open an API and deploy it with a reason." }
        } @else {
            (scroll_pane(html! {
                table {
                    thead { tr { th { "When" } th { "Tenant" } th { "API" } th { "Version" } th { "Result" } th { "Reason" } th { "Target" } th { "Detail" } } }
                    tbody {
                        @for d in &rows {
                            tr {
                                td .mono { (d.finished_at) }
                                td .mono { (d.tenant) }
                                td { a href={ "/apis/" (d.api_id) } { (d.api_id) } }
                                td .num { a href={ "/apis/" (d.api_id) "/versions/" (d.version) } { "v" (d.version) } }
                                td {
                                    @if d.ok {
                                        span .badge.published { "ok" }
                                    } @else {
                                        span .badge.draft { "failed" }
                                    }
                                }
                                td { (d.reason) }
                                td .mono { (d.target) }
                                td .mono { (d.detail.chars().take(120).collect::<String>()) }
                            }
                        }
                    }
                }
            }))
        }
        p .hint {
            a href="/deployments?limit=0" { "Every deployment ever recorded" }
            " — the ledger is not capped."
        }
    };
    Ok(Html(page("Deployments", body)))
}

// ------------------------------------------------------------- authority ----

async fn authz_page(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Html<String>, AppError> {
    let (actor, principal) = authz_actor(&st, &headers);
    let mode = authz_mode(&st);
    let (apis, roles_setting, mfa_setting) = {
        let store = st.store.lock().unwrap();
        (
            store.list()?,
            store
                .get_setting("authz.roles")?
                .unwrap_or_else(|| "admin".to_string()),
            store
                .get_setting("authz.mfa")?
                .unwrap_or_else(|| "true".to_string()),
        )
    };
    let policies = dashboard_core::authz::policy_ids();

    // A sample of decisions against the first API, so the dual-run has something to read.
    let sample_api = apis
        .first()
        .and_then(|a| st.store.lock().unwrap().get(&a.id).ok().flatten());
    let mut samples: Vec<(String, dashboard_core::AuthzDecision)> = Vec::new();
    if let Some(api) = &sample_api {
        let t = dashboard_core::authz::TenantRef::active(&api.tenant);
        let a = api_ref_of(api);
        let rel = dashboard_core::authz::ReleaseRef {
            api_id: api.id.clone(),
            tenant: api.tenant.clone(),
            version: 0,
            sha256: String::new(),
            reason: "sample".to_string(),
        };
        let ok_ctx = dashboard_core::authz::DeployContext::staging(actor.mfa, "sample reason");
        samples.push((
            "the configured actor, MFA on, a reason given".to_string(),
            dashboard_core::authz::deploy(&actor, &t, &a, &api.tenant, &rel, &ok_ctx),
        ));
        samples.push((
            "the same actor without MFA".to_string(),
            dashboard_core::authz::deploy(
                &dashboard_core::authz::Actor::console("admin", false),
                &t,
                &a,
                &api.tenant,
                &rel,
                &dashboard_core::authz::DeployContext::staging(false, "sample reason"),
            ),
        ));
        samples.push((
            "a viewer attempted a deploy".to_string(),
            dashboard_core::authz::deploy(
                &dashboard_core::authz::Actor::console("viewer", true),
                &t,
                &a,
                &api.tenant,
                &rel,
                &ok_ctx,
            ),
        ));
        samples.push((
            "the configured actor with no reason".to_string(),
            dashboard_core::authz::deploy(
                &actor,
                &t,
                &a,
                &api.tenant,
                &rel,
                &dashboard_core::authz::DeployContext::staging(actor.mfa, ""),
            ),
        ));
        samples.push((
            "the same actor in another tenant".to_string(),
            dashboard_core::authz::deploy(&actor, &t, &a, "some-other-tenant", &rel, &ok_ctx),
        ));
    }

    let body = html! {
        div .row {
            div {
                h1 { "Authorization" }
                p .lede {
                    "The shared Cedar policy set ("
                    span .mono { "ironstone-gateway-core/plans/authz/cedar/gateway.cedar" }
                    ") compiled into the dashboard, and evaluated on every deploy, rollback, signed export and PQ rotation."
                }
            }
        }
        div .panel {
            h2 { "Mode" }
            p {
                "Mode is " span .mono { (mode.as_str()) } ". In " span .mono { "would_deny" }
                " the decision is made and recorded and the change still happens; in "
                span .mono { "enforce" } " a non-allow is refused with 403."
            }
            @if mode == dashboard_core::AuthzMode::WouldDeny {
                p .warn { "Dual-run: decisions are being recorded, not enforced. Read the audit lines, seed the tuples and roles, then switch to enforce." }
            } @else {
                p .good { "Enforcing: a non-allow is refused." }
            }
            form class="inline" method="post" action="/authz/settings" {
                input type="hidden" name="mode" value=(if mode == dashboard_core::AuthzMode::WouldDeny { "enforce" } else { "would_deny" });
                button .btn type="submit" data-reveal="" style="--i:0" {
                    @if mode == dashboard_core::AuthzMode::WouldDeny { "Switch to enforce" } @else { "Switch to would_deny" }
                }
            }
        }
        div .panel {
            h2 { "Actor" }
            @if let Some(email) = &principal {
                p .good { "Signed in as " span .mono { (email) } "." }
            } @else {
                p .warn {
                    "Not signed in — the actor falls back to settings and the relationship check cannot pass. "
                    a href="/login" { "Sign in" }
                }
            }
            p {
                "Acting as " span .mono { (actor.name) } " with roles " span .mono { (actor.roles.join(",")) }
                " and MFA " span .mono { (if actor.mfa { "on" } else { "off" }) }
            }
            form class="inline" method="post" action="/authz/settings" {
                label .num data-reveal="" style="--i:0" { "roles " input type="text" name="roles" value=(roles_setting); }
                label .num data-reveal="" style="--i:1" { "mfa " input type="text" name="mfa" value=(mfa_setting); }
                button .btn type="submit" data-reveal="" style="--i:2" { "Save actor" }
            }
        }
        div .panel {
            h2 { "Session" }
            @if principal.is_some() {
                form class="inline" method="post" action="/logout" {
                    button .btn.ghost type="submit" data-reveal="" style="--i:0" { "Sign out" }
                }
            } @else {
                p { a .btn href="/login" { "Sign in" } }
            }
            p .hint { "Users and roles live in the users table; the relationship tuples are in the tuples table (OpenFGA shape) and this process evaluates them." }
        }
        div .panel {
            h2 { "Sample decisions" }
            @if samples.is_empty() {
                p .empty { "Import an API to see sample decisions." }
            } @else {
                table {
                    thead { tr { th { "Request" } th { "Decision" } th { "Policies" } th { "Detail" } } }
                    tbody {
                        @for (label, d) in &samples {
                            tr {
                                td { (label) }
                                td {
                                    @if d.is_allow() {
                                        span .badge.published { "allow" }
                                    } @else {
                                        span .badge.draft { (d.outcome_str()) }
                                    }
                                }
                                td .mono { (d.policy_ids.join(", ")) }
                                td .mono { (d.detail.clone()) }
                            }
                        }
                    }
                }
            }
        }
        div .panel {
            h2 { "Policies loaded (" (policies.len()) ")" }
            div class="id-pane" {
                div class="id-scrollbox" { (policies.join("  ")) }
            }
            p .hint { "Read from the compiled policy set, so this is what the engine actually evaluates — not a document." }
        }
    };
    Ok(Html(page("Authorization", body)))
}

#[derive(Deserialize)]
struct AuthzSettingsForm {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    roles: Option<String>,
    #[serde(default)]
    mfa: Option<String>,
}

async fn authz_settings(
    State(st): State<Arc<AppState>>,
    Form(form): Form<AuthzSettingsForm>,
) -> Result<Response, AppError> {
    let now = dashboard_core::now_rfc3339();
    let store = st.store.lock().unwrap();
    if let Some(mode) = form.mode.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        store.set_setting("authz.mode", mode)?;
        store.audit(&now, "dashboard", "authz.mode", "authz.mode", mode)?;
    }
    if let Some(roles) = form.roles.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
        store.set_setting("authz.roles", roles)?;
        store.audit(&now, "dashboard", "authz.roles", "authz.roles", roles)?;
    }
    if let Some(mfa) = form.mfa.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        store.set_setting("authz.mfa", mfa)?;
        store.audit(&now, "dashboard", "authz.mfa", "authz.mfa", mfa)?;
    }
    Ok(Redirect::to("/authz").into_response())
}

// --------------------------------------------------------------- sign-in ----

async fn login_form() -> Html<String> {
    let body = html! {
        h1 { "Sign in" }
        p .lede { "The console principal. A session lasts 12 hours; the cookie is HttpOnly and SameSite=Lax." }
        form method="post" action="/login" {
            div class="id-field" data-reveal="" style="--i:0" {
                label for="email" { "Email" }
                input id="email" name="email" type="email" placeholder="admin@localhost" autocomplete="username";
            }
            div class="id-field" data-reveal="" style="--i:1" {
                label for="password" { "Password" }
                input id="password" name="password" type="password" autocomplete="current-password";
            }
            button .btn type="submit" data-reveal="" style="--i:2" { "Sign in" }
        }
        p .hint {
            "Seeded on first run from " span .mono { "IRONSTONE_ADMIN_EMAIL" } " and "
            span .mono { "IRONSTONE_ADMIN_PASSWORD" } " (defaults admin@localhost / ironstone)."
        }
    };
    Html(page("Sign in", body))
}

#[derive(Deserialize)]
struct LoginForm {
    email: String,
    password: String,
}

async fn login_submit(
    State(st): State<Arc<AppState>>,
    Form(form): Form<LoginForm>,
) -> Result<Response, AppError> {
    let now = dashboard_core::now_rfc3339();
    let user = {
        let store = st.store.lock().unwrap();
        store.user_by_email(&form.email)?
    };
    let ok = match &user {
        Some(u) if u.active => dashboard_core::verify_password(&u.password_hash, &form.password),
        _ => false,
    };
    if !ok {
        let body = html! {
            h1 { "Sign in failed" }
            div .error { p { "Wrong email or password." } }
            p { a .btn href="/login" { "Try again" } }
        };
        return Ok((StatusCode::UNAUTHORIZED, Html(page("Sign in", body))).into_response());
    }
    let user = user.unwrap_or_else(|| unreachable!());
    let sid = new_session_id();
    let expires = rfc3339_in(12 * 3600);
    {
        let store = st.store.lock().unwrap();
        store.create_session(&sid, &user.id, &now, &expires)?;
        store.audit(
            &now,
            &user.email,
            "auth.login",
            &user.id,
            &format!("session expires {expires}"),
        )?;
    }
    let mut resp = Redirect::to("/authz").into_response();
    let cookie = format!("{SESSION_COOKIE}={sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200");
    // The session id is hex and the rest is literal: the value is always a valid header.
    let v = HeaderValue::from_str(&cookie).expect("the session cookie is ASCII");
    resp.headers_mut().insert(header::SET_COOKIE, v);
    Ok(resp)
}

async fn logout(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let now = dashboard_core::now_rfc3339();
    if let Some(sid) = session_id(&headers) {
        let store = st.store.lock().unwrap();
        store.delete_session(&sid)?;
        store.audit(&now, "dashboard", "auth.logout", &sid, "")?;
    }
    let mut resp = Redirect::to("/login").into_response();
    let cookie = format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
    let v = HeaderValue::from_str(&cookie).expect("the clearing cookie is ASCII");
    resp.headers_mut().insert(header::SET_COOKIE, v);
    Ok(resp)
}

/// Bind and serve. `artifacts` is unused today; kept in the signature so `serve()` matches the
/// other dashboard binaries (scottish-mathematics) and a future static-asset directory is a
/// one-line change.
///
/// TLS is chosen by the environment (`tls::TlsMode`): `IRONSTONE_TLS_CERT`,
/// `IRONSTONE_TLS_KEY` and `IRONSTONE_TLS_CLIENT_CA` all set → HTTPS on this address with client
/// certificates **required**; none set → plain HTTP exactly as before; some set → a clear error
/// and a non-zero exit, never a silent downgrade.
pub async fn serve(db_path: &PathBuf, addr: &str) -> Result<(), Box<dyn std::error::Error>> {
    // `IRONSTONE_DB_URL` selects Postgres; unset or empty keeps the SQLite file exactly as before.
    // The URL carries the role's password, so the startup line names the backend, never the URL.
    let store = match std::env::var("IRONSTONE_DB_URL") {
        Ok(url) if !url.trim().is_empty() => {
            let store = Store::connect_pg(url.trim())?;
            eprintln!("store: {}", store.backend_name());
            store
        }
        _ => {
            let store = Store::open(db_path)?;
            eprintln!("store: {} {}", store.backend_name(), db_path.display());
            store
        }
    };
    let store_note = match store.backend_name() {
        "postgres" => "postgres".to_string(),
        name => format!("{name} {}", db_path.display()),
    };
    let target = Target::from_env();
    eprintln!("deploy target: {}", target.describe());
    let auto_deploy = auto_deploy_from_env();
    eprintln!(
        "auto-deploy: {}",
        if auto_deploy {
            "on — import and publish deliver through the target"
        } else {
            "off"
        }
    );
    let admin_api = AdminApi::from_env();
    eprintln!("identity admin API: {}", admin_api.describe());
    let tls_mode = match tls::TlsMode::from_env() {
        Ok(mode) => mode,
        Err(e) => {
            eprintln!("tls: {e}");
            return Err(e.into());
        }
    };
    let relations = Relations::load(&store)?;
    // `IRONSTONE_GATEWAY_NODE_SECRET`: the shared secret the data plane presents on the pull
    // endpoint and the key the Kafka signal is signed with. Only whether it is set is logged —
    // never the value, and never the value of any header that carries it.
    let node_secret = std::env::var("IRONSTONE_GATEWAY_NODE_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match &node_secret {
        Some(secret) => eprintln!(
            "control plane: node secret configured ({} characters, value not logged)",
            secret.len()
        ),
        None => eprintln!(
            "control plane: IRONSTONE_GATEWAY_NODE_SECRET is unset — GET /api/control-plane/apis will answer 401 and no config signal will be published"
        ),
    }
    // Kafka is optional: no node secret or no broker list means the no-op sink, so the console
    // starts, deploys and serves exactly as before with nothing to publish to.
    let signals = signal::sink_from_env(node_secret.clone(), tokio::runtime::Handle::current());
    let state = Arc::new(AppState {
        store: Mutex::new(store),
        target,
        relations: Mutex::new(relations),
        admin_api,
        auto_deploy,
        node_secret,
        signals,
    });
    seed_authz(&state);
    seed_pq_identity(&state);
    let app = router(state);
    match tls_mode {
        tls::TlsMode::Off => {
            eprintln!("tls: off");
            let listener = tokio::net::TcpListener::bind(addr).await?;
            eprintln!("ironstone-dashboard listening on http://{addr} (db: {store_note})");
            axum::serve(listener, app).await?;
        }
        tls::TlsMode::On(paths) => {
            let config = match tls::build_server_config(&paths) {
                Ok(config) => config,
                Err(e) => {
                    eprintln!("tls: {e}");
                    return Err(e.into());
                }
            };
            eprintln!(
                "tls: on (client certificates required, CA {})",
                paths.client_ca.display()
            );
            let sock_addr = addr
                .parse::<std::net::SocketAddr>()
                .map_err(|e| format!("--addr {addr}: {e}"))?;
            eprintln!(
                "ironstone-dashboard listening on https://{addr} (client certificates required, db: {store_note})"
            );
            let rustls_config = axum_server::tls_rustls::RustlsConfig::from_config(config);
            axum_server::bind_rustls(sock_addr, rustls_config)
                .serve(app.into_make_service())
                .await?;
        }
    }
    Ok(())
}

/// `IRONSTONE_PQ_SEED` (64 hex characters = the 32-byte seed) pins the dashboard's post-quantum
/// identity for a fresh store, so an environment has a known ML-DSA-65 address to verify against —
/// the equivalent of a certificate fingerprint the estate can check out of band.
///
/// A seed already in the store always wins: a rotation made in the console is not undone by the
/// process environment on the next restart.
fn seed_pq_identity(state: &Arc<AppState>) {
    let raw = match std::env::var("IRONSTONE_PQ_SEED") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => return,
    };
    let id = match PqIdentity::from_hex(raw.trim()) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("IRONSTONE_PQ_SEED is not a 32-byte hex seed ({e}); ignoring it");
            return;
        }
    };
    let store = state.store.lock().unwrap();
    match store.get_setting("pq_seed") {
        Ok(Some(_)) => {
            if let Ok(existing) = store.pq_identity() {
                eprintln!(
                    "pq identity: from the store ({}) — IRONSTONE_PQ_SEED not applied",
                    existing.address().unwrap_or_default()
                );
            }
        }
        _ => {
            if let Err(e) = store.set_setting("pq_seed", &id.to_hex()) {
                eprintln!("could not store IRONSTONE_PQ_SEED: {e}");
                return;
            }
            eprintln!(
                "pq identity: seeded from IRONSTONE_PQ_SEED ({})",
                id.address().unwrap_or_default()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_traceparent() {
        let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let (trace, parent, sampled) = parse_traceparent(tp).expect("parse");
        assert_eq!(trace, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parent, "00f067aa0ba902b7");
        assert!(sampled);
    }

    #[test]
    fn rejects_a_zero_or_malformed_traceparent() {
        assert!(parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none());
        assert!(parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none());
        assert!(parse_traceparent("garbage").is_none());
    }

    #[test]
    fn route_families_are_low_cardinality() {
        assert_eq!(route_family("/apis/pet-store"), "api-detail");
        assert_eq!(route_family("/apis/other"), "api-detail");
        assert_eq!(route_family("/identity/clients"), "identity");
        assert_eq!(route_family("/identity"), "identity");
        assert_eq!(route_family("/"), "home");
    }

    #[test]
    fn escapes_html_in_text() {
        assert_eq!(esc("<script>"), format!("{}script{}", concat!("&","lt;"), concat!("&","gt;")));
        assert_eq!(esc("a & b"), format!("a {} b", concat!("&","amp;")));
    }

    #[test]
    fn rfc3339_in_is_in_the_future_and_ends_with_z() {
        assert!(rfc3339_in(60).ends_with('Z'));
        assert!(rfc3339_in(0) <= rfc3339_in(60));
    }

    #[test]
    fn session_id_reads_the_console_cookie_out_of_a_cookie_header() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; iron_dash_session=s_abc; b=2"));
        assert_eq!(session_id(&h).as_deref(), Some("s_abc"));
        let mut empty = HeaderMap::new();
        empty.insert(header::COOKIE, HeaderValue::from_static("iron_dash_session=; x=1"));
        assert!(session_id(&empty).is_none());
        assert!(session_id(&HeaderMap::new()).is_none());
    }

    #[test]
    fn api_ref_of_carries_the_attributes_cedar_reads() {
        let api = dashboard_core::Api {
            id: "pets".into(),
            title: "Pets".into(),
            version: "1.0.0".into(),
            description: None,
            openapi_version: "3.0.0".into(),
            base_path: "/pets".into(),
            upstream: "http://up".into(),
            tenant: "default".into(),
            status: Status::Published,
            spec_sha256: "x".into(),
            routes: Vec::new(),
            created_at: String::new(),
            updated_at: String::new(),
        };
        let r = api_ref_of(&api);
        assert_eq!(r.id, "pets");
        assert_eq!(r.status, "published");
        assert_eq!(r.routes, 0);
    }

    #[test]
    fn identity_counts_cover_known_sections_and_report_unknown_as_none() {
        let none = IdentityCounts::default();
        assert_eq!(none.get("overview"), None);
        assert_eq!(none.get("clients"), None);
        assert_eq!(none.get("nope"), None);

        let some = IdentityCounts {
            clients: Some(2),
            saml_sps: Some(3),
            saml_idps: Some(1),
            attribute_maps: Some(4),
            bridge_routes: Some(5),
            sessions: Some(6),
        };
        assert_eq!(some.get("overview"), None, "the overview has no honest total");
        assert_eq!(some.get("clients"), Some(2));
        assert_eq!(some.get("saml-sps"), Some(3));
        assert_eq!(some.get("saml-idps"), Some(1));
        assert_eq!(some.get("attribute-maps"), Some(4));
        assert_eq!(some.get("bridge-routes"), Some(5));
        assert_eq!(some.get("sessions"), Some(6));
        assert_eq!(some.get("nope"), None);
        assert_eq!(count_label(None), "—");
        assert_eq!(count_label(Some(7)), "7");
    }

    #[test]
    fn identity_helpers_map_hosts_health_states_and_badges() {
        assert_eq!(first_host("https://pets.example/callback"), "pets.example");
        assert_eq!(first_host("https://pets.example:8443/callback"), "pets.example");
        assert_eq!(first_host("pets.example/path"), "pets.example");
        assert_eq!(first_host(""), "");
        assert!(redirect_summary(&[]).into_string().contains("—"));
        assert!(
            redirect_summary(&["https://one.example/a".to_string()])
                .into_string()
                .contains("one.example")
        );

        for (status, level) in [
            ("healthy", "ok"),
            ("OK", "ok"),
            ("up", "ok"),
            ("degraded", "warn"),
            ("warning", "warn"),
            ("unknown", "warn"),
            ("disabled", "warn"),
            ("unhealthy", "bad"),
            ("down", "bad"),
            ("error", "bad"),
            ("failed", "bad"),
            ("mystery", ""),
        ] {
            assert_eq!(health_level(status), level, "{status}");
        }
        assert!(health_badge("healthy").into_string().contains("id-pill id-pill-ok"));
        assert!(health_badge("mystery").into_string().contains("id-pill id-pill-off"));

        assert!(enabled_badge(true).into_string().contains("id-pill-ok"));
        assert!(enabled_badge(false).into_string().contains("id-pill-warn"));
        assert!(route_state_badge(false, true).into_string().contains("draft"));
        assert!(route_state_badge(true, false).into_string().contains("id-pill-ok"));
        assert!(route_state_badge(false, false).into_string().contains("disabled"));
        assert!(active_badge(true).into_string().contains("active"));
        let inactive = active_badge(false).into_string();
        assert!(inactive.contains("inactive"));
        assert!(inactive.contains("id-pill-off"), "an ended session is neutral: {inactive}");
        assert!(!inactive.contains("id-pill-bad"), "an ended session is never red: {inactive}");

        assert_eq!(protocol_label("saml"), "SAML");
        assert_eq!(protocol_label("OIDC"), "OIDC");
        assert_eq!(protocol_label("wsfed"), "WS-Fed");
        assert_eq!(protocol_label(""), "—");
        assert_eq!(protocol_label("custom"), "custom");
        let pair = protocol_pair("saml", "oidc").into_string();
        assert!(pair.contains(">SAML<"), "{pair}");
        assert!(pair.contains(">OIDC<"), "{pair}");
        assert!(pair.contains("▸"), "{pair}");

        let cell = object_cell("Pets SP", "sp-pets").into_string();
        assert!(cell.contains("id-obj-name"), "{cell}");
        assert!(cell.contains("id-obj-id"), "{cell}");
        assert!(cell.contains("sp-pets"), "{cell}");
        assert!(object_cell("", "").into_string().contains("—"));
        assert!(id_dot("ok").into_string().contains("id-dot-ok"));
        assert!(id_dot("").into_string().contains("id-dot-off"));

        assert_eq!(
            idp_health_reconciliation(3, Some(2)),
            "3 IdPs reported by health checks — 2 registered as SAML IdPs"
        );
        assert_eq!(
            idp_health_reconciliation(1, Some(1)),
            "1 IdP reported by health checks — 1 registered as SAML IdP"
        );
        assert_eq!(idp_health_reconciliation(2, None), "2 IdPs reported by health checks");

        let empty_graph = trust_graph(&[], &[], &[], &[], None).into_string();
        assert!(empty_graph.contains("0 health-checked"), "{empty_graph}");
        assert!(empty_graph.contains("No bridge routes are registered."), "{empty_graph}");

        assert!(!section_has_count("overview"), "the overview is a map, not a list");
        assert!(!section_has_count("monitoring"), "monitoring is a view, not a list");
        for key in ["clients", "saml-sps", "saml-idps", "attribute-maps", "bridge-routes", "sessions"] {
            assert!(section_has_count(key), "{key} has a count");
        }
    }

    #[test]
    fn identity_styles_keep_the_rail_strip_and_accessibility_rules() {
        assert!(STYLE.contains("--amber-ink:#8a4f00"), "scoped amber ink token");
        assert!(STYLE.contains(".id-rail{display:none}"), "rail hidden below 1100 px");
        assert!(STYLE.contains("@media(min-width:1100px)"), "rail breakpoint");
        assert!(STYLE.contains(".id-rail-item.active"), "active rail marker");
        assert!(STYLE.contains(".id-strip{display:grid"), "strip is a grid");
        assert!(STYLE.contains(".id-table th.num"), "numeric headers align right");
        assert!(STYLE.contains(".id-pill-ok"), "status pill colour classes");
        assert!(STYLE.contains(".id-hop::before"), "trust graph mono connectors");
        assert!(STYLE.contains(":focus-visible"), "focus-visible rules exist");
        assert!(STYLE.contains(".tab:hover"), "tab hover rule exists");
        assert!(STYLE.contains("@media(max-width:1240px)"), "header wraps before it overflows");
    }
}

/// In-process HTTP tests: the whole axum router driven through `tower::ServiceExt::oneshot` on an
/// in-memory SQLite store and a throwaway deploy directory. Every route is called at least once;
/// the authorization gates are called without a session in `enforce` mode and expected to refuse.
#[cfg(test)]
mod http_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use http_body_util::BodyExt;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;
    use tower::ServiceExt;

    struct Harness {
        app: Router,
        state: Arc<AppState>,
        dir: PathBuf,
    }

    fn temp_dir() -> PathBuf {
        let n = SPAN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("dash-http-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    fn harness() -> Harness {
        harness_with_admin(AdminApi::new(
            "http://127.0.0.1:9",
            Some("test-token".to_string()),
            None,
            None,
        ))
    }

    fn harness_with_admin(admin_api: AdminApi) -> Harness {
        harness_with(admin_api, false)
    }

    /// A harness with `IRONSTONE_AUTO_DEPLOY` on, as `serve()` would build it from the environment.
    fn harness_auto_deploy() -> Harness {
        harness_with(
            AdminApi::new(
                "http://127.0.0.1:9",
                Some("test-token".to_string()),
                None,
                None,
            ),
            true,
        )
    }

    fn harness_with(admin_api: AdminApi, auto_deploy: bool) -> Harness {
        harness_for(admin_api, auto_deploy, None, Arc::new(signal::NoopSink))
    }

    /// A harness whose control-plane endpoint knows `secret` (or none) and whose signal sink is
    /// `sink` — a `RecordingSink` when a test needs to read what would have been published.
    fn harness_control_plane(secret: Option<&str>, sink: Arc<dyn SignalSink>) -> Harness {
        harness_for(
            AdminApi::new(
                "http://127.0.0.1:9",
                Some("test-token".to_string()),
                None,
                None,
            ),
            false,
            secret.map(|s| s.to_string()),
            sink,
        )
    }

    fn harness_for(
        admin_api: AdminApi,
        auto_deploy: bool,
        node_secret: Option<String>,
        signals: Arc<dyn SignalSink>,
    ) -> Harness {
        let dir = temp_dir();
        let store = Store::open_in_memory().expect("in-memory store");
        let relations = Relations::load(&store).expect("relations");
        let state = Arc::new(AppState {
            store: Mutex::new(store),
            target: Target::File { dir: dir.clone() },
            relations: Mutex::new(relations),
            admin_api,
            auto_deploy,
            node_secret,
            signals,
        });
        seed_authz(&state);
        seed_authz(&state); // idempotent: second call must not add a second admin
        let app = router(state.clone());
        Harness { app, state, dir }
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let resp = app.clone().oneshot(req).await.expect("router call");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        (status, headers, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn get(path: &str, cookie: &str) -> Request<Body> {
        let mut b = Request::builder().method(Method::GET).uri(path);
        if !cookie.is_empty() {
            b = b.header("cookie", cookie);
        }
        b.body(Body::empty()).expect("request")
    }

    fn post(path: &str, body: String, cookie: &str) -> Request<Body> {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("content-type", "application/x-www-form-urlencoded");
        if !cookie.is_empty() {
            b = b.header("cookie", cookie);
        }
        b.body(Body::from(body)).expect("request")
    }

    fn pct(s: &str) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char)
                }
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    }

    fn form(pairs: &[(&str, &str)]) -> String {
        pairs
            .iter()
            .map(|(k, v)| format!("{}={}", pct(k), pct(v)))
            .collect::<Vec<_>>()
            .join("&")
    }

    async fn login_as(app: &Router, email: &str, password: &str) -> String {
        let (st, hdrs, _) = send(
            app,
            post("/login", form(&[("email", email), ("password", password)]), ""),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER, "login must redirect");
        let set = hdrs
            .get("set-cookie")
            .expect("set-cookie on login")
            .to_str()
            .expect("ascii cookie")
            .to_string();
        assert!(set.starts_with("iron_dash_session="), "unexpected cookie: {set}");
        set.split(';').next().unwrap().to_string()
    }

    async fn login(app: &Router) -> String {
        login_as(app, "admin@localhost", "ironstone").await
    }

    fn petstore() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/petstore.yaml");
        std::fs::read_to_string(path).expect("examples/petstore.yaml")
    }

    fn route_id(st: &Arc<AppState>, api: &str) -> String {
        let store = st.store.lock().unwrap();
        store.get(api).unwrap().unwrap().routes[0].id.clone()
    }

    async fn import_pets(app: &Router, cookie: &str) {
        let (st, _, _) = send(
            app,
            post(
                "/apis/import",
                form(&[("spec", &petstore()), ("id", "pets")]),
                cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER, "import redirects");
    }

    #[tokio::test]
    async fn health_static_home_style_and_not_found() {
        let h = harness();
        let (st, hdrs, body) = send(&h.app, get("/health", "")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("\"status\":\"ok\""), "health body: {body}");
        assert!(hdrs.contains_key("traceparent"), "traceparent must come back");

        // A caller-supplied traceparent is accepted and echoed back.
        let req = Request::builder()
            .uri("/health")
            .header("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .body(Body::empty())
            .unwrap();
        let (st, hdrs, _) = send(&h.app, req).await;
        assert_eq!(st, StatusCode::OK);
        let out = hdrs.get("traceparent").unwrap().to_str().unwrap().to_string();
        // The same trace id, the caller's parent as this request's parent, a fresh span id.
        assert!(out.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"), "traceparent out: {out}");
        assert!(out.ends_with("-01"), "sampled flag preserved: {out}");

        let (st, _, css) = send(&h.app, get("/style.css", "")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(css.contains("body"), "stylesheet should be css");

        let (st, _, html) = send(&h.app, get("/", "")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(html.contains("Ironstone"), "home page title");

        let (st, _, _page) = send(&h.app, get("/nope/nowhere", "")).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "axum's own 404 for an unregistered path");

        let (st, _, _) = send(&h.app, get("/apis/missing", "")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn login_wrong_password_and_logout() {
        let h = harness();
        let (st, _, page) = send(&h.app, get("/login", "")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Sign in"));

        let (st, _, page) = send(&h.app, post("/login", form(&[("email", "admin@localhost"), ("password", "nope")]), "")).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert!(page.contains("Wrong email or password"));

        let (st, _, _) = send(&h.app, post("/login", form(&[("email", "nobody@localhost"), ("password", "x")]), "")).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "unknown user refuses too");

        let cookie = login(&h.app).await;
        let (st, _, page) = send(&h.app, get("/authz", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Signed in as"));

        let (st, _, _) = send(&h.app, post("/logout", String::new(), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, page) = send(&h.app, get("/authz", "")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Not signed in"));
    }

    #[tokio::test]
    async fn import_lists_and_the_api_page() {
        let h = harness();
        let cookie = login(&h.app).await;

        let (st, _, form_page) = send(&h.app, get("/apis/import", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(form_page.contains("Import"));

        // A spec that disagrees with itself is refused with the reason, not guessed at.
        let bad = "openapi: 3.0.0\ninfo:\n  title: Bad\n  version: 1\npaths:\n  /x:\n    get:\n      operationId: dup\n  /y:\n    get:\n      operationId: dup\n";
        let (st, _, page) = send(&h.app, post("/apis/import", form(&[("spec", bad), ("id", "bad")]), &cookie)).await;
        assert!(st.is_client_error(), "invalid import refused, got {st}: {page}");
        assert!(page.to_lowercase().contains("duplicate") || page.contains("dup"), "the reason names the duplicate: {page}");
        let (_, _, list) = send(&h.app, get("/apis", &cookie)).await;
        assert!(!list.contains(">bad<"), "a refused import creates nothing");

        // Swagger 2.0 is refused by name.
        let swagger = "swagger: \"2.0\"\ninfo:\n  title: Old\n  version: 1\npaths: {}\n";
        let (st, _, page) = send(&h.app, post("/apis/import", form(&[("spec", swagger), ("id", "old")]), &cookie)).await;
        assert!(st.is_client_error(), "swagger refused, got {st}");
        assert!(page.contains("Swagger") || page.contains("2.0"), "swagger refused by name: {page}");

        import_pets(&h.app, &cookie).await;
        // Re-importing the same id replaces the routes rather than duplicating the API.
        import_pets(&h.app, &cookie).await;

        let (st, _, list) = send(&h.app, get("/apis", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(list.contains("pets"));

        let (st, _, detail) = send(&h.app, get("/apis/pets", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(detail.contains("pets"));
        assert!(detail.contains("policies") || detail.contains("Policies"));
    }

    #[tokio::test]
    async fn status_upstream_policies_preset_and_clone() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let rid = route_id(&h.state, "pets");

        let (st, _, _) = send(&h.app, post("/apis/pets/status", form(&[("status", "published")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, post("/apis/pets/status", form(&[("status", "draft")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, post("/apis/pets/status", form(&[("status", "bogus")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER, "unknown status falls back to draft");

        let (st, _, _) = send(&h.app, post("/apis/pets/upstream", form(&[("upstream", "http://127.0.0.1:9001")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, post("/apis/pets/upstream", form(&[("upstream", "  ")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER, "empty upstream is still a redirect");

        // Every switch on, then every switch off, for the same route.
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/policies",
                form(&[
                    ("route", &rid),
                    ("auth_required", "on"),
                    ("cache", "on"),
                    ("otel", "on"),
                    ("cors", "on"),
                    ("rate_enabled", "on"),
                    ("rate_requests", "30"),
                    ("rate_window", "60"),
                    ("quota_enabled", "on"),
                    ("quota_requests", "1000"),
                    ("quota_period", "3600"),
                    ("spike_arrest", "on"),
                    ("validate_request", "on"),
                    ("mock_enabled", "on"),
                    ("mock_status", "201"),
                    ("mock_body", "{\"ok\":true}"),
                    ("pq_required", "on"),
                ]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, post("/apis/pets/policies", form(&[("route", &rid)]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        // Mock enabled but no status/body: the defaults must apply.
        let (st, _, _) = send(&h.app, post("/apis/pets/policies", form(&[("route", &rid), ("mock_enabled", "on"), ("rate_enabled", "on"), ("quota_enabled", "on")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        for preset in ["public", "internal", "cached"] {
            let (st, _, _) = send(&h.app, post("/apis/pets/preset", form(&[("preset", preset)]), &cookie)).await;
            assert_eq!(st, StatusCode::SEE_OTHER, "preset {preset}");
        }
        let (st, _, page) = send(&h.app, post("/apis/pets/preset", form(&[("preset", "nonsense")]), &cookie)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(page.contains("unknown preset"));

        let (st, _, _) = send(&h.app, post("/apis/pets/clone", String::new(), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (_, _, list) = send(&h.app, get("/apis", &cookie)).await;
        assert!(list.contains("pets-copy") || list.contains("copy"), "clone should appear in the list: {list}");

        // The clone can be deleted; the original stays.
        let cloned = {
            let store = h.state.store.lock().unwrap();
            store.list().unwrap().into_iter().map(|a| a.id).find(|id| id != "pets")
        };
        let cloned = cloned.expect("a cloned API id");
        let (st, _, _) = send(&h.app, post(&format!("/apis/{cloned}/delete"), String::new(), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, get("/apis/pets", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn consumers_subscribe_and_revoke() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;

        let (st, _, page) = send(&h.app, get("/consumers", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Consumers"));

        let (st, _, _) = send(&h.app, post("/consumers", form(&[("name", "Acme"), ("email", "ops@acme.test"), ("api", "pets")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        let consumers = { h.state.store.lock().unwrap().list_consumers().unwrap() };
        assert_eq!(consumers.len(), 1, "one consumer created");
        let cid = consumers[0].id.clone();

        let (st, _, _) = send(&h.app, post("/apis/pets/subscribers", form(&[("consumer", &cid), ("action", "unsubscribe")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, post("/apis/pets/subscribers", form(&[("consumer", &cid), ("action", "subscribe")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        let (st, _, _) = send(&h.app, post(&format!("/consumers/{cid}/revoke"), String::new(), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn playground_renders_and_simulates() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;

        let (st, _, page) = send(&h.app, get("/try", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Try a route"));

        let (st, _, page) = send(&h.app, post("/try", form(&[("api", "pets"), ("method", "GET"), ("path", "/pets")]), &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("pets"), "the playground answers about the API it was given");

        // A path the route table does not know: the simulation must say so, not invent a 200.
        let (st, _, page) = send(&h.app, post("/try", form(&[("api", "pets"), ("method", "GET"), ("path", "/not-a-route")]), &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("404") || page.contains("not"), "unknown path answered");

        let (st, _, _) = send(&h.app, post("/try", form(&[("api", "nope"), ("method", "GET"), ("path", "/")]), &cookie)).await;
        assert_ne!(st, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn portal_search_analytics_and_audit_pages() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;

        let (st, _, page) = send(&h.app, get("/portal/pets", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("pets"));

        let (st, hdrs, md) = send(&h.app, get("/portal/pets/reference.md", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(hdrs.get("content-type").unwrap().to_str().unwrap().contains("markdown"));
        assert!(md.contains("pets"));

        let (st, _, _page) = send(&h.app, get("/search", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, page) = send(&h.app, get("/search?q=pet", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("pets"));

        let (st, _, page) = send(&h.app, get("/analytics", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Analytics"));

        let (st, _, page) = send(&h.app, get("/audit", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Audit"));
    }

    #[tokio::test]
    async fn exports_json_yaml_sig_pq_and_spec() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;

        let (st, hdrs, json) = send(&h.app, get("/apis/pets/export.json", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(hdrs.get("content-type").unwrap().to_str().unwrap().contains("json"));
        let doc: serde_json::Value = serde_json::from_str(&json).expect("export.json parses");
        assert!(doc.get("api").is_some() || doc.get("routes").is_some(), "export document shape: {json}");

        let (st, hdrs, yaml) = send(&h.app, get("/apis/pets/export.yaml", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(hdrs.get("content-type").unwrap().to_str().unwrap().contains("yaml"));
        assert!(yaml.contains("routes") || yaml.contains("pets"));

        let (st, _, spec) = send(&h.app, get("/apis/pets/spec", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(spec.contains("openapi"));

        let (st, hdrs, sig) = send(&h.app, get("/apis/pets/export.sig", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(hdrs.contains_key("x-pq-address"), "signed export carries the PQ address");
        assert!(!sig.is_empty());

        // The signature must verify over the bytes /export.json actually serves — a consumer that
        // downloads both and checks them must not have to re-serialise anything.
        let (st, _, doc) = send(&h.app, get("/apis/pets/export.json", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        let sig_bytes = hex::decode(sig.trim()).expect("the signature is hex");
        let vk = pq_of(&h.state).unwrap().verifying_key_bytes().unwrap();
        assert!(
            dashboard_core::pq::verify(&vk, doc.as_bytes(), &sig_bytes),
            "the ML-DSA-65 signature must verify over the served export bytes"
        );
        assert!(
            !dashboard_core::pq::verify(&vk, format!("{doc} ").as_bytes(), &sig_bytes),
            "a single trailing byte must break the signature"
        );
        assert_eq!(
            hdrs.get("x-pq-address").unwrap().to_str().unwrap(),
            pq_of(&h.state).unwrap().address().unwrap(),
            "the address header is the identity that signed"
        );

        let (st, _, pq) = send(&h.app, get("/apis/pets/export.pq", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(!pq.is_empty(), "sealed export has a body");

        // A missing API is 404 on every export, not a panic.
        for path in ["/apis/nope/export.json", "/apis/nope/export.yaml", "/apis/nope/spec", "/apis/nope/export.sig", "/apis/nope/export.pq"] {
            let (st, _, _) = send(&h.app, get(path, &cookie)).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[tokio::test]
    async fn deploy_rollback_versions_ledger_and_deploy_all() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let (st, _, _) = send(&h.app, post("/apis/pets/status", form(&[("status", "published")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        // The reason is required and has a minimum length.
        let (st, _, page) = send(&h.app, post("/apis/pets/deploy", form(&[("reason", "")]), &cookie)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(page.contains("reason"));
        let (st, _, page) = send(&h.app, post("/apis/pets/deploy", form(&[("reason", "wip")]), &cookie)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(page.contains("short"));

        let (st, _, _) = send(&h.app, post("/apis/pets/deploy", form(&[("reason", "first deployment with a real reason")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let v1 = h.dir.join("default/pets/v1.json");
        assert!(v1.exists(), "v1 written under <tenant>/<api_id>/");

        let (st, _, page) = send(&h.app, get("/apis/pets/versions", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("v1"));

        let (st, _, page) = send(&h.app, get("/apis/pets/versions/1", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("SHA-256") || page.contains("sha256"));
        let (st, _, _) = send(&h.app, get("/apis/pets/versions/999", &cookie)).await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Rollback records a new version and keeps v1 in place.
        let (st, _, _) = send(&h.app, post("/apis/pets/rollback", form(&[("version", "1"), ("reason", "roll back to v1 after review")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        assert!(h.dir.join("default/pets/v2.json").exists());
        assert!(v1.exists());
        let (st, _, _) = send(&h.app, post("/apis/pets/rollback", form(&[("version", "1"), ("reason", "")]), &cookie)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "rollback needs a reason too");

        let (st, _, page) = send(&h.app, get("/deployments", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("pets"));
        let (st, _, _) = send(&h.app, get("/deployments?limit=0&api=pets&tenant=default", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = send(&h.app, get("/deployments?limit=5&api=nope", &cookie)).await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, page) = send(&h.app, post("/deploy-all", form(&[("reason", "batch deploy for the default tenant"), ("tenant", "default")]), &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("pets"));
        // A tenant with nothing published reports that, rather than failing.
        let (st, _, page) = send(&h.app, post("/deploy-all", form(&[("reason", "batch deploy for acme only"), ("tenant", "acme")]), &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("No published"));
        let (st, _, page) = send(&h.app, post("/deploy-all", form(&[("reason", "")]), &cookie)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(page.contains("reason"));
    }

    #[tokio::test]
    async fn pq_page_and_rotation() {
        let h = harness();
        let cookie = login(&h.app).await;

        let (st, _, page) = send(&h.app, get("/pq", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Post-quantum"));
        assert!(page.contains("irst1"), "the PQ address is shown");

        let before = pq_of(&h.state).unwrap().address().unwrap();
        let (st, _, _) = send(&h.app, post("/pq/rotate", String::new(), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let after = pq_of(&h.state).unwrap().address().unwrap();
        assert_ne!(before, after, "rotation changes the identity");
    }

    #[tokio::test]
    async fn enforce_refuses_every_gated_mutation_without_a_session() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let rid = route_id(&h.state, "pets");
        let (st, _, _) = send(&h.app, post("/apis/pets/status", form(&[("status", "published")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let cid = {
            let (st, _, _) = send(&h.app, post("/consumers", form(&[("name", "Acme"), ("api", "pets")]), &cookie)).await;
            assert_eq!(st, StatusCode::SEE_OTHER);
            h.state.store.lock().unwrap().list_consumers().unwrap()[0].id.clone()
        };
        let (st, _, _) = send(&h.app, post("/apis/pets/deploy", form(&[("reason", "seed v1 so rollback has a target")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        let (st, _, _) = send(&h.app, post("/authz/settings", form(&[("mode", "enforce")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        // Every mutation, without a cookie, in enforce mode: 403 and the word "session".
        let mutations: Vec<(&str, String)> = vec![
            ("/apis/pets/status", form(&[("status", "draft")])),
            ("/apis/pets/upstream", form(&[("upstream", "http://127.0.0.1:9001")])),
            ("/apis/pets/policies", form(&[("route", &rid), ("cache", "on")])),
            ("/apis/pets/preset", form(&[("preset", "public")])),
            ("/apis/pets/clone", String::new()),
            ("/apis/pets/subscribers", form(&[("consumer", &cid), ("action", "subscribe")])),
            ("/apis/pets/delete", String::new()),
            ("/consumers", form(&[("name", "Sneaky")])),
        ];
        for (path, body) in &mutations {
            let (st, _, page) = send(&h.app, post(path, body.clone(), "")).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "anonymous {path} must be refused: {page}");
            assert!(page.to_lowercase().contains("session"), "refusal names the reason on {path}");
        }
        let revoke = format!("/consumers/{cid}/revoke");
        let (st, _, page) = send(&h.app, post(&revoke, String::new(), "")).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert!(page.to_lowercase().contains("session"));

        for (path, body) in [
            ("/apis/pets/deploy", form(&[("reason", "anonymous deploy in enforce mode")])),
            ("/apis/pets/rollback", form(&[("version", "1"), ("reason", "anonymous rollback in enforce mode")])),
            ("/pq/rotate", String::new()),
        ] {
            let (st, _, page) = send(&h.app, post(path, body, "")).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "anonymous {path}");
            assert!(page.to_lowercase().contains("session"), "on {path}: {page}");
        }
        // deploy-all answers with a per-API ledger, so a refusal is a failed row, not a 403.
        let (st, _, page) = send(&h.app, post("/deploy-all", form(&[("reason", "anonymous batch deploy in enforce mode"), ("tenant", "default")]), "")).await;
        assert_eq!(st, StatusCode::OK, "deploy-all reports per API");
        assert!(page.contains("failed"), "the row says failed: {page}");
        assert!(page.to_lowercase().contains("session"), "and why: {page}");
        assert!(!h.dir.join("default/pets/v2.json").exists(), "no version written by a refused batch");

        // Reads are gated too while enforcing: without a session the Cedar allow cannot be paired
        // with a relationship (the fallback actor has no principal), so the read is refused.
        let (st, _, page) = send(&h.app, get("/apis/pets/export.sig", "")).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert!(page.to_lowercase().contains("session"));
        let (st, _, _) = send(&h.app, get("/apis/pets/export.json", "")).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "a cross-tenant-shaped read needs a principal under enforce");
        let (st, _, _) = send(&h.app, get("/apis/pets/export.json", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "the signed-in viewer reads its own API");

        // With the session back, the same deploy goes through and creates v2.
        let (st, _, _) = send(&h.app, post("/apis/pets/deploy", form(&[("reason", "signed in, MFA on, reason given")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        assert!(h.dir.join("default/pets/v2.json").exists());
    }

    #[tokio::test]
    async fn cedar_mfa_forbid_is_recorded_in_would_deny_mode() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let (st, _, _) = send(&h.app, post("/apis/pets/status", form(&[("status", "published")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        // Fallback actor with MFA off: Cedar forbids the write; would_deny records it and lets it past.
        let (st, _, _) = send(&h.app, post("/authz/settings", form(&[("mode", "would_deny")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, post("/authz/settings", form(&[("mfa", "false")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, post("/apis/pets/deploy", form(&[("reason", "fallback actor with mfa off must be denied by Cedar")]), "")).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (_, _, audit) = send(&h.app, get("/audit", &cookie)).await;
        assert!(audit.contains("forbid-write-without-mfa"), "the Cedar deny is in the audit page");

        // Roles switch: a viewer cannot publish.
        let (st, _, _) = send(&h.app, post("/authz/settings", form(&[("mfa", "true"), ("roles", "viewer")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, post("/apis/pets/deploy", form(&[("reason", "a viewer must not be allowed to deploy")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER, "would_deny still lets it through");
        let (_, _, audit) = send(&h.app, get("/audit", &cookie)).await;
        assert!(audit.contains("deny") || audit.contains("forbid"), "the viewer deny was recorded");
        let _ = send(&h.app, post("/authz/settings", form(&[("roles", "admin")]), &cookie)).await;
    }

    #[tokio::test]
    async fn another_tenants_reads_are_403_and_unlisted() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        // A second API in a second tenant: the admin of `default` is not its admin.
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/import",
                form(&[("spec", &petstore()), ("id", "pets-acme"), ("tenant", "acme")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        // In would_deny the cross-tenant read is recorded and allowed, and the list is unfiltered.
        let (st, _, _) = send(&h.app, get("/apis/pets-acme", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "would_deny dual-run lets the read through");
        let (_, _, list) = send(&h.app, get("/apis", &cookie)).await;
        assert!(list.contains("pets"), "own API listed");
        assert!(list.contains("pets-acme"), "would_deny does not filter the list");

        // Under enforce the list is filtered by tenant and the page itself is 403.
        let (st, _, _) = send(&h.app, post("/authz/settings", form(&[("mode", "enforce")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (_, _, list) = send(&h.app, get("/apis", &cookie)).await;
        assert!(list.contains("pets"), "own API still listed under enforce");
        assert!(!list.contains("pets-acme"), "the other tenant's API is hidden under enforce");
        for path in ["/apis/pets-acme", "/apis/pets-acme/export.json", "/apis/pets-acme/export.yaml", "/apis/pets-acme/spec", "/apis/pets-acme/export.sig", "/apis/pets-acme/export.pq"] {
            let (st, _, page) = send(&h.app, get(path, &cookie)).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{path} for another tenant: {page}");
            assert!(page.contains("Not visible") || page.to_lowercase().contains("relationship"), "{path}: {page}");
        }
        let (st, _, _) = send(&h.app, post("/apis/pets-acme/status", form(&[("status", "published")]), &cookie)).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = send(&h.app, post("/apis/pets-acme/deploy", form(&[("reason", "admin of default must not deploy acme")]), &cookie)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "cross-tenant deploy under enforce");
        assert!(!h.dir.join("default/pets-acme").exists(), "nothing written for a refused deploy");
        let (st, _, page) = send(&h.app, get("/apis/pets-acme/versions", &cookie)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "another tenant's versions page: {page}");
    }

    #[tokio::test]
    async fn missing_ids_answer_404_on_every_route() {
        let h = harness();
        let cookie = login(&h.app).await;
        for path in [
            "/apis/nope",
            "/apis/nope/export.json",
            "/apis/nope/export.yaml",
            "/apis/nope/spec",
            "/apis/nope/export.sig",
            "/apis/nope/export.pq",
            "/apis/nope/versions",
            "/apis/nope/versions/1",
            "/portal/nope",
            "/portal/nope/reference.md",
            "/search?q=nothing",
        ] {
            let (st, _, page) = send(&h.app, get(path, &cookie)).await;
            if path.starts_with("/search") {
                assert_eq!(st, StatusCode::OK, "GET {path} is a page, not a 404: {page}");
            } else {
                assert_eq!(st, StatusCode::NOT_FOUND, "GET {path}: {page}");
            }
        }
        for (path, body) in [
            ("/apis/nope/status", form(&[("status", "published")])),
            ("/apis/nope/upstream", form(&[("upstream", "http://x")])),
            ("/apis/nope/policies", form(&[("route", "GET:/x")])),
            ("/apis/nope/preset", form(&[("preset", "public")])),
            ("/apis/nope/subscribers", form(&[("consumer", "c-1"), ("action", "subscribe")])),
            ("/apis/nope/clone", String::new()),
            ("/apis/nope/delete", String::new()),
            ("/apis/nope/deploy", form(&[("reason", "a reason long enough to pass")])),
            ("/apis/nope/rollback", form(&[("version", "1"), ("reason", "a reason long enough to pass")])),
        ] {
            let (st, _, page) = send(&h.app, post(path, body, &cookie)).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "POST {path}: {page}");
        }
        // Revoking an unknown consumer is idempotent: it redirects back to the list.
        let (st, _, _) = send(&h.app, post("/consumers/c-nope/revoke", String::new(), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn import_warnings_and_detail_banners() {
        let h = harness();
        let cookie = login(&h.app).await;
        // No operationId: the spec is imported with a warning and the redirect carries the count.
        let spec = "openapi: 3.0.0\ninfo:\n  title: Warned\n  version: \"1\"\npaths:\n  /ping:\n    get:\n      responses:\n        \"200\":\n          description: ok\n";
        let (st, hdrs, _) = send(&h.app, post("/apis/import", form(&[("spec", spec), ("id", "warned")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let loc = hdrs.get("location").unwrap().to_str().unwrap().to_string();
        assert!(loc.contains("warnings="), "redirect carries the warning count: {loc}");

        let (st, _, page) = send(&h.app, get("/apis/warned?warnings=1", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Imported with"), "the warning banner renders");
        let (st, _, page) = send(&h.app, get("/apis/warned?deployed=2&ok=1", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Deployed v"), "the success banner renders");
        let (st, _, page) = send(&h.app, get("/apis/warned?deployed=2&ok=0", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("failed"), "the failure banner renders");
        // Importing over an existing id replaces it, and the detail page still renders.
        let (st, _, _) = send(&h.app, post("/apis/import", form(&[("spec", &petstore()), ("id", "warned")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn consumers_page_playground_with_a_key_and_analytics_with_calls() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let (st, _, _) = send(&h.app, post("/consumers", form(&[("name", "Acme"), ("email", "ops@acme.test"), ("api", "pets")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let key = { h.state.store.lock().unwrap().list_consumers().unwrap()[0].key.clone() };
        let (st, _, page) = send(&h.app, get("/consumers", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Acme"), "the consumer row renders");

        // The playground with a subscribed key and a parameterised path, then an unknown key.
        let (st, _, page) = send(&h.app, post("/try", form(&[("api", "pets"), ("method", "GET"), ("path", "/pets/42"), ("key", &key), ("pq", "yes")]), &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Playground"));
        let (st, _, _) = send(&h.app, post("/try", form(&[("api", "pets"), ("method", "GET"), ("path", "/pets"), ("key", "isk_not_a_key")]), &cookie)).await;
        assert_eq!(st, StatusCode::OK);

        // Analytics renders status cards, per-API counts and recent calls.
        {
            let store = h.state.store.lock().unwrap();
            store.record_call("2026-12-23T00:00:00Z", "pets", None, "GET", "/pets", 500, "test").unwrap();
            store.record_call("2026-12-23T00:00:01Z", "pets", None, "POST", "/pets", 201, "test").unwrap();
        }
        let (st, _, page) = send(&h.app, get("/analytics", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("500"), "the status card renders: {page}");
        let (st, _, _page) = send(&h.app, get("/analytics", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn enforce_refuses_import_rotation_and_signed_export_for_a_viewer() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        // A second console user: viewer only. The signed-in user's own roles decide, not the
        // settings fallback, so this is how a real viewer is exercised.
        {
            let store = h.state.store.lock().unwrap();
            store
                .create_user(
                    "u-viewer",
                    "viewer@localhost",
                    "Viewer",
                    "default",
                    "viewer",
                    &dashboard_core::hash_password("viewer-pw"),
                    &dashboard_core::now_rfc3339(),
                )
                .unwrap();
        }
        let viewer = login_as(&h.app, "viewer@localhost", "viewer-pw").await;
        let (st, _, _) = send(&h.app, post("/authz/settings", form(&[("mode", "enforce")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        let (st, _, page) = send(&h.app, post("/apis/import", form(&[("spec", &petstore()), ("id", "another")]), &viewer)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "viewer import: {page}");
        let (st, _, page) = send(&h.app, post("/pq/rotate", String::new(), &viewer)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "viewer rotation: {page}");
        let (st, _, page) = send(&h.app, get("/apis/pets/export.sig", &viewer)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "viewer signed export: {page}");
        // The viewer is not the API's admin, so it cannot publish either.
        let (st, _, page) = send(&h.app, post("/apis/pets/status", form(&[("status", "published")]), &viewer)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "viewer publish: {page}");
        // The admin still can.
        let (st, _, _) = send(&h.app, post("/apis/pets/status", form(&[("status", "published")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn auto_deploy_delivers_an_import_and_a_publish_without_a_second_click() {
        // `IRONSTONE_AUTO_DEPLOY` is read once by `serve()`; the harness passes the same flag.
        let h = harness_auto_deploy();
        let cookie = login(&h.app).await;

        // An import is delivered straight away: v1 exists and the gateway is serving it.
        import_pets(&h.app, &cookie).await;
        {
            let store = h.state.store.lock().unwrap();
            assert_eq!(store.version_count("pets").unwrap(), 1, "the import created v1");
            let latest = store
                .latest_deployed("pets")
                .unwrap()
                .expect("a successful deployment");
            assert_eq!(latest.version, 1);
            assert_eq!(latest.reason, AUTO_DEPLOY_IMPORT_REASON);
            assert!(latest.ok);
        }
        let (st, _, page) = send(&h.app, get("/apis/pets", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("The gateway is serving"), "no second click: {page}");

        // Publishing delivers again, as v2, and redirects with the deployment result.
        let (st, hdrs, _) = send(
            &h.app,
            post("/apis/pets/status", form(&[("status", "published")]), &cookie),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let loc = hdrs
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            loc.starts_with("/apis/pets?deployed=2&ok="),
            "publish deploy redirect: {loc}"
        );
        {
            let store = h.state.store.lock().unwrap();
            assert_eq!(store.version_count("pets").unwrap(), 2, "the publish created v2");
            let latest = store.latest_deployed("pets").unwrap().expect("a deployment");
            assert_eq!(latest.version, 2);
            assert_eq!(latest.reason, AUTO_DEPLOY_PUBLISH_REASON);
        }

        // Going back to draft does not deploy: only an import or a publish does.
        let (st, _, _) = send(
            &h.app,
            post("/apis/pets/status", form(&[("status", "draft")]), &cookie),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        assert_eq!(h.state.store.lock().unwrap().version_count("pets").unwrap(), 2);
    }

    #[tokio::test]
    async fn auto_deploy_is_off_by_default_so_an_import_only_stores() {
        // Without the flag (the default, and every other test's harness) an import creates no
        // version and no deployment: the manual deploy step is unchanged.
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let store = h.state.store.lock().unwrap();
        assert_eq!(store.version_count("pets").unwrap(), 0);
        assert!(store.latest_deployed("pets").unwrap().is_none());
    }

    #[tokio::test]
    async fn a_store_failure_renders_the_500_page_and_a_bad_traceparent_is_ignored() {
        let h = harness();
        let req = Request::builder()
            .uri("/health")
            .header("traceparent", "00-zzzz-bbbb-cc")
            .body(Body::empty())
            .unwrap();
        let (st, hdrs, _) = send(&h.app, req).await;
        assert_eq!(st, StatusCode::OK);
        let out = hdrs.get("traceparent").unwrap().to_str().unwrap().to_string();
        assert!(!out.contains("zzzz"), "a bad traceparent is not echoed: {out}");
        assert!(parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-zz").is_none());

        // Break the schema underneath the handlers: the AppError path renders the 500 page.
        {
            let store = h.state.store.lock().unwrap();
            store
                .conn_lite()
                .expect("sqlite store")
                .execute_batch("DROP TABLE consumers")
                .unwrap();
        }
        let (st, _, page) = send(&h.app, get("/consumers", "")).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(page.contains("Something went wrong"), "the 500 page: {page}");
    }

    #[tokio::test]
    async fn home_lists_own_apis_hides_other_tenants_under_enforce_and_authz_samples_decisions() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/import",
                form(&[("spec", &petstore()), ("id", "pets-acme"), ("tenant", "acme")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        // home renders the recent-APIs table: a row per API with title, version and upstream
        let (st, _, home) = send(&h.app, get("/", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(home.contains("/apis/pets"), "home links each API");
        assert!(home.contains("Pet Store"), "home shows the title");
        assert!(home.contains("https://pets.internal"), "home shows the upstream");
        assert!(home.contains("pets-acme"), "would_deny does not hide a tenant's API on home");

        // /authz evaluates its sample decisions against an API that exists
        let (st, _, page) = send(&h.app, get("/authz", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("Sample decisions"));
        assert!(page.contains("the configured actor, MFA on, a reason given"));
        assert!(page.contains("a viewer attempted a deploy"));
        assert!(page.contains("allowed by Cedar"), "an allow is rendered");
        assert!(page.contains("deny"), "a deny is rendered");

        // under enforce the home page filters too
        let (st, _, _) = send(&h.app, post("/authz/settings", form(&[("mode", "enforce")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (_, _, home) = send(&h.app, get("/", &cookie)).await;
        assert!(home.contains("/apis/pets"), "own API on home");
        assert!(!home.contains("pets-acme"), "the other tenant's API is hidden on home too");
    }

    #[tokio::test]
    async fn the_deployment_banner_shows_and_version_pages_diff_documents() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let (st, _, _) = send(&h.app, post("/apis/pets/status", form(&[("status", "published")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, post("/apis/pets/deploy", form(&[("reason", "first deploy worth diffing")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        // the API page says what the gateway is serving
        let (st, _, page) = send(&h.app, get("/apis/pets", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("The gateway is serving"), "{page}");
        assert!(page.contains("default/pets@v1"), "the gateway ref is shown: {page}");

        // change the upstream and deploy again: v2's page diffs it against v1
        let (st, _, _) = send(&h.app, post("/apis/pets/upstream", form(&[("upstream", "https://pets-v2.internal")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(&h.app, post("/apis/pets/deploy", form(&[("reason", "second deploy moves upstream")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, page) = send(&h.app, get("/apis/pets/versions/2", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("api.upstream"), "the diff names the changed field: {page}");
        let (st, _, page) = send(&h.app, get("/apis/pets/versions/1", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("first version"), "{page}");

        // the same document deployed again: "no change against v2"
        let (st, _, _) = send(&h.app, post("/apis/pets/deploy", form(&[("reason", "same document deployed again")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, page) = send(&h.app, get("/apis/pets/versions/3", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("No change against v2"), "{page}");

        // a corrupted document in the store: the page says so instead of failing, and shows the raw text
        {
            let store = h.state.store.lock().unwrap();
            let conn = store.conn_lite().expect("sqlite store");
            for v in [1_i64, 2] {
                conn.execute(
                    "UPDATE versions SET doc_json = 'not json' WHERE api_id = 'pets' AND version = ?1",
                    [v],
                )
                .unwrap();
            }
        }
        let (st, _, page) = send(&h.app, get("/apis/pets/versions/3", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("previous version is not readable"), "{page}");
        let (st, _, page) = send(&h.app, get("/apis/pets/versions/2", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("this version is not readable"), "{page}");
        assert!(page.contains("not json"), "the raw document text is shown: {page}");
    }

    #[tokio::test]
    async fn mutations_on_a_missing_api_answer_404_or_redirect_without_effect() {
        let h = harness();
        let cookie = login(&h.app).await;
        // a preset on an API that does not exist: 404 (and an unknown preset is a 400 before that)
        let (st, _, _) = send(&h.app, post("/apis/nope/preset", form(&[("preset", "public")]), &cookie)).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        for path in ["/apis/nope/clone", "/apis/nope/deploy", "/apis/nope/rollback"] {
            let body = form(&[("reason", "a reason long enough"), ("version", "1")]);
            let (st, _, page) = send(&h.app, post(path, body, &cookie)).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{path}: {page}");
        }
        let (st, _, _) = send(&h.app, get("/apis/nope/spec", &cookie)).await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // an API that exists with a version that does not
        import_pets(&h.app, &cookie).await;
        let (st, _, page) = send(&h.app, post("/apis/pets/rollback", form(&[("version", "7"), ("reason", "a reason long enough")]), &cookie)).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{page}");
        assert!(page.contains("no version v7"), "{page}");

        // a consumer with no API needs no subscription
        let (st, _, _) = send(&h.app, post("/consumers", form(&[("name", "NoApi")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        assert_eq!(h.state.store.lock().unwrap().list_consumers().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_admin_without_mfa_is_refused_the_signed_export_under_enforce() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let (st, _, _) = send(&h.app, post("/authz/settings", form(&[("mode", "enforce")]), &cookie)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        // The same admin, with MFA off: it can still view the API, but export_signed is a write.
        {
            let store = h.state.store.lock().unwrap();
            store.set_user_mfa("u-admin", false).unwrap();
        }
        let (st, _, page) = send(&h.app, get("/apis/pets/export.sig", &cookie)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{page}");
        assert!(page.contains("Signed export denied"), "{page}");
        assert!(page.contains("forbid-write-without-mfa") || page.contains("mfa"), "{page}");
        // the unsigned export is a read and is still served
        let (st, _, _) = send(&h.app, get("/apis/pets/export.json", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn seeding_again_writes_the_api_tenant_tuple_and_skips_a_non_admin_user() {
        let h = harness();
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        {
            let store = h.state.store.lock().unwrap();
            store
                .create_user(
                    "u-viewer",
                    "viewer@localhost",
                    "Viewer",
                    "default",
                    "viewer",
                    &dashboard_core::hash_password("viewer-pw"),
                    &dashboard_core::now_rfc3339(),
                )
                .unwrap();
        }
        seed_authz(&h.state);
        let rels = h.state.relations.lock().unwrap();
        assert!(rels.check("user:admin@localhost", "viewer", "api:pets"), "the tenant admin is the API's viewer");
        assert!(!rels.check("user:viewer@localhost", "viewer", "api:pets"), "a viewer-only user is not");
    }

    #[test]
    fn esc_handles_quotes() {
        assert_eq!(esc("a\"b"), format!("a{}b", concat!("&", "quot;")));
    }

    #[tokio::test]
    async fn an_anonymous_change_in_would_deny_is_recorded_and_allowed() {
        // The default mode is would_deny: the gate runs with no principal and lets the change
        // through — the `None => false` arm of gate_api_change and gate_import.
        let h = harness();
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/import",
                form(&[("spec", &petstore()), ("id", "anon")]),
                "",
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER, "would_deny lets an anonymous import through");
        let (st, _, _) = send(
            &h.app,
            post("/apis/anon/status", form(&[("status", "published")]), ""),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER, "would_deny lets an anonymous status change through");
    }

    #[tokio::test]
    async fn logout_without_a_session_still_clears_the_cookie_and_redirects() {
        let h = harness();
        let (st, headers, _) = send(&h.app, post("/logout", String::new(), "")).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/login")
        );
        let cookie = headers
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(cookie.starts_with(SESSION_COOKIE), "the session cookie is expired: {cookie}");
        assert!(cookie.contains("Max-Age=0"), "{cookie}");
    }

    #[tokio::test]
    async fn serve_binds_and_answers_health_on_a_real_socket() {
        // `serve()` is the binary's entry to the same router. The process test drives the binary
        // and a child's profile is not merged, so it is exercised here in-process.
        let dir = temp_dir();
        let db = dir.join("dashboard.db");
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
        let addr = probe.local_addr().expect("addr").to_string();
        drop(probe);
        let task = tokio::spawn({
            let db = db.clone();
            let addr = addr.clone();
            // The Result is swallowed: `Box<dyn Error>` is not Send, and the task's output type is
            // what `tokio::spawn` requires to be Send.
            async move {
                let _ = serve(&db, &addr).await;
            }
        });
        let mut got = String::new();
        for _ in 0..50 {
            // Async I/O throughout: a blocking std TcpStream read on this single-threaded test
            // runtime starves the task that is serving — the test then hangs, which is how this
            // was found (05:43Z).
            if let Ok(mut s) = tokio::net::TcpStream::connect(&addr).await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let _ = s
                    .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .await;
                let mut buf = String::new();
                let _ = s.read_to_string(&mut buf).await;
                if buf.contains("200 OK") {
                    got = buf;
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        task.abort();
        assert!(got.contains("200 OK"), "GET /health on the served socket: {got:?}");
    }

    // ---------------------------------------------------------- identity ----

    #[derive(Clone, Copy, Debug)]
    enum FakeAdminMode {
        Populated,
        Empty,
        Http500,
    }

    /// A loopback fake of the gateway admin API. It answers any number of requests until dropped,
    /// so the identity pages can fetch the sub-nav counts and their own list in one test.
    struct FakeAdmin {
        url: String,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    /// Read one HTTP request off a blocking socket: the header block up to `\r\n\r\n`, plus a
    /// `Content-Length` body when there is one.
    ///
    /// Leaving the accepted socket non-blocking is a race, not a speed-up: on macOS the accepted
    /// socket can inherit the listener's `O_NONBLOCK`, the first read then returns `WouldBlock`
    /// before the client's bytes land, and a reply written on a close-with-unread-data sends the
    /// client an RST ("Connection reset by peer") instead of an answer.
    fn read_http_request(sock: &mut std::net::TcpStream) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match sock.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                        let len: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + len {
                            break;
                        }
                    }
                }
                Err(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    break;
                }
                Err(_) => break,
            }
        }
        buf
    }

    impl FakeAdmin {
        fn start(mode: FakeAdminMode) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake admin");
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).expect("nonblocking");
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let reqs = requests.clone();
            let stop_thread = stop.clone();
            let handle = std::thread::spawn(move || {
                while !stop_thread.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut sock, _)) => {
                            let _ = sock.set_nonblocking(false);
                            let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                            let buf = read_http_request(&mut sock);
                            let req = String::from_utf8_lossy(&buf).to_string();
                            let path = req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/")
                                .to_string();
                            reqs.lock().unwrap().push(req);
                            let (status, body) = fake_admin_response(mode, &path);
                            let reply = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(reply.as_bytes());
                            let _ = sock.flush();
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => {
                            // A queued connection aborted before accept is not a reason to stop
                            // serving the rest of the run.
                            if stop_thread.load(Ordering::Relaxed) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    }
                }
            });
            Self {
                url: format!("http://127.0.0.1:{port}"),
                requests,
                stop,
                handle: Some(handle),
            }
        }

        fn url(&self) -> String {
            self.url.clone()
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for FakeAdmin {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn fake_json(data: serde_json::Value, total: usize) -> String {
        serde_json::json!({"data": data, "total": total, "offset": 0, "limit": 100}).to_string()
    }

    fn fake_admin_response(mode: FakeAdminMode, path: &str) -> (u16, String) {
        if matches!(mode, FakeAdminMode::Http500) {
            return (500, serde_json::json!({"error": "admin exploded"}).to_string());
        }
        let empty = matches!(mode, FakeAdminMode::Empty);
        let body = match path {
            "/api/admin/login" => {
                serde_json::json!({"token": "fake-jwt", "admin_id": "admin-001"}).to_string()
            }
            "/api/admin/identity/clients" if empty => fake_json(serde_json::json!([]), 0),
            "/api/admin/identity/clients" => fake_json(
                serde_json::json!([
                    {
                        "id": "client-pets",
                        "tenant_id": "default",
                        "client_name": "Pet Portal",
                        "redirect_uris": ["https://pets.example/callback"],
                        "grant_types": ["authorization_code", "refresh_token"],
                        "enabled": true
                    },
                    {
                        "id": "client-legacy",
                        "tenant_id": "default",
                        "client_name": "Legacy Portal",
                        "redirect_uris": [],
                        "grant_types": [],
                        "enabled": false
                    }
                ]),
                2,
            ),
            "/api/admin/identity/saml/sps" if empty => fake_json(serde_json::json!([]), 0),
            "/api/admin/identity/saml/sps" => fake_json(
                serde_json::json!([
                    {
                        "id": "sp-pets",
                        "tenant_id": "default",
                        "entity_id": "https://sp.example/metadata",
                        "name": "Pets SP",
                        "acs_url": "https://sp.example/acs",
                        "acs_binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
                        "name_id_format": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
                        "enabled": true
                    },
                    {
                        "id": "sp-legacy",
                        "tenant_id": "default",
                        "entity_id": "https://legacy.example/metadata",
                        "name": "Legacy SP",
                        "acs_url": "https://legacy.example/acs",
                        "acs_binding": "HTTP-POST",
                        "name_id_format": "persistent",
                        "enabled": false
                    }
                ]),
                2,
            ),
            "/api/admin/identity/saml/idps" if empty => fake_json(serde_json::json!([]), 0),
            "/api/admin/identity/saml/idps" => fake_json(
                serde_json::json!([
                    {
                        "id": "idp-corp",
                        "tenant_id": "default",
                        "entity_id": "https://idp.example/metadata",
                        "name": "Corp IdP",
                        "sso_url": "https://idp.example/sso",
                        "sso_binding": "HTTP-Redirect",
                        "name_id_format": "emailAddress",
                        "enabled": true
                    },
                    {
                        "id": "idp-backup",
                        "tenant_id": "default",
                        "entity_id": "https://backup-idp.example/metadata",
                        "name": "Backup IdP",
                        "sso_url": "https://backup-idp.example/sso",
                        "sso_binding": "HTTP-Redirect",
                        "name_id_format": "persistent",
                        "enabled": false
                    }
                ]),
                2,
            ),
            "/api/admin/identity/bridge/attribute-maps" if empty => {
                fake_json(serde_json::json!([]), 0)
            }
            "/api/admin/identity/bridge/attribute-maps" => fake_json(
                serde_json::json!([
                    {
                        "id": "am-1",
                        "tenant_id": "default",
                        "name": "Pet Claims",
                        "description": "Map SAML attributes to OIDC claims",
                        "mappings": [
                            {"source_attribute": "mail", "target_claim": "email"},
                            {"source_attribute": "uid", "target_claim": "sub"}
                        ]
                    }
                ]),
                1,
            ),
            "/api/admin/identity/bridge/routes" if empty => fake_json(serde_json::json!([]), 0),
            "/api/admin/identity/bridge/routes" => fake_json(
                serde_json::json!([
                    {
                        "id": "route-1",
                        "tenant_id": "default",
                        "name": "SAML to OIDC",
                        "source_protocol": "saml",
                        "target_protocol": "oidc",
                        "source_id": "sp-pets",
                        "target_id": "client-pets",
                        "attribute_map_id": "am-1",
                        "enabled": true,
                        "is_draft": false
                    },
                    {
                        "id": "route-2",
                        "tenant_id": "default",
                        "name": "Draft OIDC to SAML",
                        "source_protocol": "oidc",
                        "target_protocol": "saml",
                        "source_id": "client-pets",
                        "target_id": "sp-pets",
                        "attribute_map_id": null,
                        "enabled": false,
                        "is_draft": true
                    }
                ]),
                2,
            ),
            "/api/admin/identity/sessions" if empty => fake_json(serde_json::json!([]), 0),
            "/api/admin/identity/sessions" => fake_json(
                serde_json::json!([
                    {
                        "id": "sess-1",
                        "tenant_id": "default",
                        "correlation_id": "corr-1234",
                        "source_protocol": "saml",
                        "target_protocol": "oidc",
                        "source_user": "alice@example.com",
                        "expires_at": "2026-12-23T13:00:00Z",
                        "is_active": true
                    },
                    {
                        "id": "sess-2",
                        "tenant_id": "default",
                        "correlation_id": "corr-5678",
                        "source_protocol": "oidc",
                        "target_protocol": "saml",
                        "source_user": "bob@example.com",
                        "expires_at": "2026-12-23T13:00:00Z",
                        "is_active": false
                    }
                ]),
                2,
            ),
            "/api/admin/monitoring/idp-health" if empty => serde_json::json!([]).to_string(),
            "/api/admin/monitoring/idp-health" => serde_json::json!([
                {
                    "id": "idp-corp",
                    "name": "Corp IdP",
                    "entity_id": "https://idp.example/metadata",
                    "sso_url": "https://idp.example/sso",
                    "binding": "HTTP-Redirect",
                    "enabled": true,
                    "status": "healthy",
                    "error_count": 0,
                    "last_seen": null,
                    "avg_latency_ms": 12.0
                },
                {
                    "id": "idp-backup",
                    "name": "Backup IdP",
                    "entity_id": "https://backup-idp.example/metadata",
                    "sso_url": "https://backup-idp.example/sso",
                    "binding": "HTTP-Redirect",
                    "enabled": false,
                    "status": "degraded",
                    "error_count": 3,
                    "last_seen": null,
                    "avg_latency_ms": 48.0
                },
                {
                    "id": "idp-new",
                    "name": "No Metrics IdP",
                    "entity_id": "https://new-idp.example/metadata",
                    "sso_url": "https://new-idp.example/sso",
                    "binding": "HTTP-Redirect",
                    "enabled": true,
                    "status": "unknown",
                    "error_count": 0,
                    "last_seen": null
                }
            ])
            .to_string(),
            "/api/admin/monitoring/auth-rate" if empty => serde_json::json!([]).to_string(),
            "/api/admin/monitoring/auth-rate" => serde_json::json!([
                {
                    "timestamp": "2026-12-23T11:50:00Z",
                    "requests_per_sec": 1.0,
                    "success_rate": 99.0,
                    "error_rate": 1.0
                },
                {
                    "timestamp": "2026-12-23T12:00:00Z",
                    "requests_per_sec": 1.5,
                    "success_rate": 99.5,
                    "error_rate": 0.5
                }
            ])
            .to_string(),
            "/api/admin/monitoring/bridge-traffic" if empty => serde_json::json!({
                "saml_to_oidc": 0, "oidc_to_saml": 0, "wsfed_to_oidc": 0,
                "oidc_to_wsfed": 0, "total": 0
            })
            .to_string(),
            "/api/admin/monitoring/bridge-traffic" => serde_json::json!({
                "saml_to_oidc": 2, "oidc_to_saml": 1, "wsfed_to_oidc": 0,
                "oidc_to_wsfed": 0, "total": 3
            })
            .to_string(),
            _ => return (404, serde_json::json!({"error": "not found"}).to_string()),
        };
        (200, body)
    }

    const IDENTITY_PATHS: [&str; 8] = [
        "/identity",
        "/identity/clients",
        "/identity/saml-sps",
        "/identity/saml-idps",
        "/identity/attribute-maps",
        "/identity/bridge-routes",
        "/identity/sessions",
        "/identity/monitoring",
    ];

    fn identity_harness(mode: FakeAdminMode) -> (FakeAdmin, Harness) {
        let fake = FakeAdmin::start(mode);
        let admin = AdminApi::new(
            fake.url(),
            Some("test-token".to_string()),
            None,
            None,
        );
        let h = harness_with_admin(admin);
        (fake, h)
    }

    #[tokio::test]
    async fn identity_pages_render_populated_rows_and_counts() {
        let (_fake, h) = identity_harness(FakeAdminMode::Populated);
        let cookie = login(&h.app).await;

        let (st, _, page) = send(&h.app, get("/identity", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "overview: {page}");
        assert!(page.contains("Corp IdP"), "overview health row: {page}");
        assert!(
            page.contains("data-count=\"1/2\"") && page.contains(">1/2</span>"),
            "clients enabled/total on the overview: {page}"
        );
        assert!(page.contains("class=\"tabs id-tabs\""), "identity tabs on the overview: {page}");
        assert!(page.contains("class=\"id-rail\""), "desktop rail on the overview: {page}");
        assert!(page.contains("class=\"id-graph\""), "trust graph on the overview: {page}");
        assert!(page.contains("class=\"id-hop\""), "a bridge route hop in the graph: {page}");
        assert!(
            page.contains("3 IdPs reported by health checks — 2 registered as SAML IdPs"),
            "IdP health reconciles with the SAML IdP count: {page}"
        );
        assert!(
            !page.contains("class=\"count\">11"),
            "the overview badge must not sum six unrelated sections: {page}"
        );

        let (st, _, page) = send(&h.app, get("/identity/clients", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "clients: {page}");
        assert!(page.contains("Pet Portal"), "{page}");
        assert!(page.contains("Legacy Portal"), "{page}");
        assert!(page.contains("pets.example"), "the first redirect host is shown: {page}");
        assert!(
            page.contains("data-count=\"2\"") && page.contains(">2</span>"),
            "clients total: {page}"
        );
        assert!(page.contains("class=\"count\">2</span>"), "tab count: {page}");
        assert!(page.contains("class=\"id-obj-name\">Pet Portal</span>"), "object cell: {page}");
        assert!(page.contains("class=\"id-obj-id\">client-pets</span>"), "id under the name: {page}");

        let (st, _, page) = send(&h.app, get("/identity/saml-sps", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "saml sps: {page}");
        assert!(page.contains("Pets SP"), "{page}");
        assert!(page.contains("https://sp.example/metadata"), "{page}");
        assert!(
            page.contains("data-count=\"2\"") && page.contains(">2</span>"),
            "SP total: {page}"
        );

        let (st, _, page) = send(&h.app, get("/identity/saml-idps", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "saml idps: {page}");
        assert!(page.contains("Corp IdP"), "{page}");
        assert!(page.contains("https://idp.example/sso"), "{page}");
        assert!(
            page.contains("data-count=\"2\"") && page.contains(">2</span>"),
            "IdP total: {page}"
        );

        let (st, _, page) = send(&h.app, get("/identity/attribute-maps", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "attribute maps: {page}");
        assert!(page.contains("Pet Claims"), "{page}");
        assert!(page.contains("Map SAML attributes to OIDC claims"), "{page}");
        assert!(
            page.contains("data-count=\"2\"") && page.contains(">2</span>"),
            "mappings total: {page}"
        );
        assert!(
            page.contains("<th scope=\"col\" class=\"num\">Mappings</th>"),
            "the numeric header sits over its values: {page}"
        );

        let (st, _, page) = send(&h.app, get("/identity/bridge-routes", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "bridge routes: {page}");
        assert!(page.contains("SAML to OIDC"), "{page}");
        assert!(page.contains("Draft OIDC to SAML"), "{page}");
        assert!(page.contains("am-1"), "{page}");
        assert!(page.contains(">SAML<") && page.contains(">OIDC<"), "protocol pills: {page}");
        assert!(page.contains("id-proto-sep"), "protocol pill pair separator: {page}");
        assert!(
            page.contains("data-count=\"2\"") && page.contains(">2</span>"),
            "route total: {page}"
        );

        let (st, _, page) = send(&h.app, get("/identity/sessions", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "sessions: {page}");
        assert!(page.contains("alice@example.com"), "{page}");
        assert!(page.contains("corr-1234"), "{page}");
        assert!(page.contains("inactive"), "{page}");
        assert!(
            page.contains("data-count=\"2\"") && page.contains(">2</span>"),
            "session total: {page}"
        );

        let (st, _, page) = send(&h.app, get("/identity/monitoring", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "monitoring: {page}");
        assert!(page.contains("Corp IdP"), "{page}");
        assert!(page.contains("healthy"), "{page}");
        assert!(page.contains("No Metrics IdP"), "{page}");
        assert!(page.contains("12 ms"), "latency: {page}");
        assert!(page.contains("1.50"), "last requests/s: {page}");
        assert!(page.contains("99.5"), "last success rate: {page}");
        assert!(page.contains(">SAML<") && page.contains(">OIDC<"), "bridge traffic pills: {page}");
        assert!(
            page.contains("data-count=\"3\"") && page.contains(">3</span>"),
            "bridge total: {page}"
        );
        assert!(
            page.contains("<th scope=\"col\" class=\"num\">"),
            "numeric headers align with their cells: {page}"
        );
    }

    #[tokio::test]
    async fn identity_navigation_renders_rail_tabs_and_aria_current() {
        let (_fake, h) = identity_harness(FakeAdminMode::Populated);
        let cookie = login(&h.app).await;
        for (path, active_href) in [
            ("/identity", "/identity"),
            ("/identity/clients", "/identity/clients"),
            ("/identity/saml-sps", "/identity/saml-sps"),
            ("/identity/saml-idps", "/identity/saml-idps"),
            ("/identity/attribute-maps", "/identity/attribute-maps"),
            ("/identity/bridge-routes", "/identity/bridge-routes"),
            ("/identity/sessions", "/identity/sessions"),
            ("/identity/monitoring", "/identity/monitoring"),
        ] {
            let (st, _, page) = send(&h.app, get(path, &cookie)).await;
            assert_eq!(st, StatusCode::OK, "{path}: {page}");
            assert!(page.contains("class=\"id-rail\""), "{path} lost the rail: {page}");
            assert!(page.contains("class=\"tabs id-tabs\""), "{path} lost the tabs: {page}");
            assert_eq!(
                page.matches("aria-current=\"page\"").count(),
                2,
                "{path} marks the active rail item and the active tab: {page}"
            );
            assert!(
                page.contains(&format!("href=\"{active_href}\" aria-current=\"page\"")),
                "{path} marks the wrong section as current: {page}"
            );
            assert!(
                !page.contains("Overview <span class=\"count\""),
                "{path}: the overview tab carries no sum: {page}"
            );
            assert!(
                !page.contains("Monitoring <span class=\"count\""),
                "{path}: monitoring is a view, not a counted list: {page}"
            );
            assert!(
                page.contains("SAML SPs <span class=\"count\">2</span>"),
                "{path}: counted sections keep their badge: {page}"
            );
        }
    }

    #[tokio::test]
    async fn identity_tables_mark_every_header_as_a_column() {
        let (_fake, h) = identity_harness(FakeAdminMode::Populated);
        let cookie = login(&h.app).await;
        for path in IDENTITY_PATHS {
            let (st, _, page) = send(&h.app, get(path, &cookie)).await;
            assert_eq!(st, StatusCode::OK, "{path}: {page}");
            let headers = page.matches("<th ").count();
            assert!(headers > 0, "{path} has table headers: {page}");
            assert_eq!(
                headers,
                page.matches("<th scope=\"col\"").count(),
                "{path}: every th carries scope=col: {page}"
            );
        }
    }

    #[tokio::test]
    async fn identity_sessions_never_paint_an_inactive_session_red() {
        let (_fake, h) = identity_harness(FakeAdminMode::Populated);
        let cookie = login(&h.app).await;
        let (st, _, page) = send(&h.app, get("/identity/sessions", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "{page}");
        assert!(
            page.contains("<span class=\"id-pill id-pill-off\">inactive</span>"),
            "an ended session is neutral: {page}"
        );
        assert!(!page.contains("id-pill-bad"), "no red pill on the sessions page: {page}");
        assert!(!page.contains("badge err"), "no red badge on the sessions page: {page}");
    }

    #[tokio::test]
    async fn identity_pages_render_named_empty_messages() {
        let (_fake, h) = identity_harness(FakeAdminMode::Empty);
        let cookie = login(&h.app).await;
        for (path, message) in [
            ("/identity", "No identity objects are registered with the admin API."),
            ("/identity/clients", "No OIDC clients are registered with the admin API."),
            (
                "/identity/saml-sps",
                "No SAML service providers are registered with the admin API.",
            ),
            (
                "/identity/saml-idps",
                "No SAML identity providers are registered with the admin API.",
            ),
            (
                "/identity/attribute-maps",
                "No attribute maps are registered with the admin API.",
            ),
            (
                "/identity/bridge-routes",
                "No bridge routes are registered with the admin API.",
            ),
            ("/identity/sessions", "No sessions are recorded by the admin API."),
            (
                "/identity/monitoring",
                "No monitoring data is reported by the admin API.",
            ),
        ] {
            let (st, _, page) = send(&h.app, get(path, &cookie)).await;
            assert_eq!(st, StatusCode::OK, "{path}: {page}");
            assert!(page.contains(message), "{path} should say {message:?}: {page}");
        }
    }

    #[tokio::test]
    async fn identity_pages_show_the_error_banner_when_the_admin_api_is_down() {
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.local_addr().unwrap().port()
        };
        let admin = AdminApi::new(
            format!("http://127.0.0.1:{port}"),
            Some("test-token".to_string()),
            None,
            None,
        );
        let h = harness_with_admin(admin);
        let cookie = login(&h.app).await;
        for path in IDENTITY_PATHS {
            let (st, _, page) = send(&h.app, get(path, &cookie)).await;
            assert_eq!(st, StatusCode::OK, "{path} must render the error, not 500: {page}");
            assert!(
                page.contains("class=\"banner err id-err\""),
                "{path} missing the error card: {page}"
            );
            assert!(page.contains("role=\"alert\""), "{path} error card is announced: {page}");
            assert!(
                page.contains("connect 127.0.0.1"),
                "{path} missing the measured error: {page}"
            );
            assert!(page.contains("class=\"tabs id-tabs\""), "{path} lost the tabs: {page}");
            assert!(page.contains("class=\"id-rail\""), "{path} lost the rail: {page}");
            assert!(page.contains("Retry"), "{path} missing the retry link: {page}");
        }
    }

    #[tokio::test]
    async fn identity_pages_show_the_measured_http_error() {
        let (_fake, h) = identity_harness(FakeAdminMode::Http500);
        let cookie = login(&h.app).await;
        let (st, _, page) = send(&h.app, get("/identity/clients", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("class=\"banner err id-err\""), "{page}");
        assert!(page.contains("HTTP 500"), "the measured status: {page}");
        assert!(page.contains("admin exploded"), "the measured body: {page}");
    }

    #[tokio::test]
    async fn identity_pages_refuse_an_anonymous_reader_while_enforcing() {
        let (fake, h) = identity_harness(FakeAdminMode::Populated);
        let cookie = login(&h.app).await;
        let (st, _, _) = send(
            &h.app,
            post("/authz/settings", form(&[("mode", "enforce")]), &cookie),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        let before = fake.requests().len();
        for path in IDENTITY_PATHS {
            let (st, _, page) = send(&h.app, get(path, "")).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "anonymous {path} must be refused: {page}");
            assert!(
                page.to_lowercase().contains("session"),
                "refusal reason on {path}: {page}"
            );
            assert!(!page.contains("Pet Portal"), "no data rendered on {path}: {page}");
        }
        assert_eq!(
            fake.requests().len(),
            before,
            "anonymous requests must not call the admin API"
        );

        let (st, _, page) = send(&h.app, get("/identity/clients", &cookie)).await;
        assert_eq!(st, StatusCode::OK, "signed-in enforce read: {page}");
        assert!(page.contains("Pet Portal"));
    }

    #[tokio::test]
    async fn app_js_is_served_as_javascript_with_the_motion_guards() {
        let h = harness();
        let (st, hdrs, body) = send(&h.app, get("/app.js", "")).await;
        assert_eq!(st, StatusCode::OK);
        let ct = hdrs
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/javascript"), "content-type: {ct}");
        assert_eq!(
            hdrs.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert!(body.contains("IntersectionObserver"), "reveal uses IO: {body}");
        assert!(body.contains("prefers-reduced-motion"), "reduced-motion guard: {body}");
        assert!(body.contains("threshold: 0.12"), "the reveal threshold: {body}");
        assert!(body.contains("data-count"), "count-up hook: {body}");
        assert!(body.contains("id-leaving"), "link fade-out: {body}");
        assert!(body.contains("id-js"), "reveal gate class: {body}");
    }

    #[tokio::test]
    async fn the_three_skins_are_scoped_data_theme_blocks_with_a_persisted_toggle() {
        // The three themes the estate ships (../ironexis/themes/*.json), each a scoped token
        // block: the unscoped `:root` above stays the default, and a skin cannot restyle another.
        let corporate = "html[data-theme=\"corporate\"]{--ink:#1d1f24;--muted:#61646d;--line:#e3e0d8;--bg:#fbfaf7;--paper:#ffffff;--accent:#2f4f7f;--red:#a52a2a;--green:#1f7a4d;--amber:#9a6b00}";
        let store = "html[data-theme=\"store\"]{--ink:#241a13;--muted:#7a6350;--line:#f0ddc9;--bg:#fff8f0;--paper:#ffffff;--accent:#b4471f;--red:#b3261e;--green:#2f7d32;--amber:#a86200}";
        let merix = "html[data-theme=\"merixconnect\"]{--ink:#e8eaf0;--muted:#98a0b3;--line:#262b36;--bg:#0f1115;--paper:#171a21;--accent:#34d1c4;--red:#ff7b7b;--green:#48d18b;--amber:#e6b455;--amber-ink:#e6b455}";
        for block in [corporate, store, merix] {
            assert!(STYLE.contains(block), "skin block missing: {block}");
        }
        assert!(
            STYLE.starts_with(":root{--ink:#0f1b2d;"),
            "the default tokens stay unscoped, so no skin has to be chosen to be readable"
        );

        // `/theme.js` applies the saved skin before the stylesheet paints; the header carries the
        // switch with the same ids as the CSS and the same localStorage key.
        let h = harness();
        let (st, hdrs, js) = send(&h.app, get("/theme.js", "")).await;
        assert_eq!(st, StatusCode::OK);
        let ct = hdrs
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/javascript"), "content-type: {ct}");
        assert!(js.contains("iron_dash_theme"), "the persisted key: {js}");
        assert!(js.contains("setAttribute('data-theme'"), "{js}");

        let (st, _, page) = send(&h.app, get("/login", "")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            page.contains("id=\"theme-switch\""),
            "the skin switch is in the header: {page}"
        );
        for id in ["corporate", "store", "merixconnect"] {
            assert!(
                page.contains(&format!("<option value=\"{id}\"")),
                "{id} option: {page}"
            );
        }
        assert!(
            page.contains("<script src=\"/theme.js\"></script>"),
            "the skin bootstrap is in the head: {page}"
        );
    }

    #[tokio::test]
    async fn pages_load_app_js_and_identity_pages_carry_reveal_and_count_hooks() {
        let (_fake, h) = identity_harness(FakeAdminMode::Populated);
        let cookie = login(&h.app).await;
        for path in IDENTITY_PATHS {
            let (st, _, page) = send(&h.app, get(path, &cookie)).await;
            assert_eq!(st, StatusCode::OK, "{path}: {page}");
            assert!(
                page.contains("<script src=\"/app.js\" defer"),
                "{path} loads the one script: {page}"
            );
            assert!(page.contains("data-reveal"), "{path} has reveal hooks: {page}");
            assert!(page.contains("data-count"), "{path} has count-up hooks: {page}");
            assert!(
                page.contains("class=\"id-pane\""),
                "{path} keeps the scroll panes: {page}"
            );
        }
        let (st, _, page) = send(&h.app, get("/login", "")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(page.contains("data-reveal"), "login fields reveal: {page}");
        assert!(page.contains("style=\"--i:0\""), "login stagger index 0: {page}");
        assert!(page.contains("style=\"--i:1\""), "login stagger index 1: {page}");
    }

    #[test]
    fn motion_styles_are_scoped_and_switch_off_under_reduced_motion() {
        assert!(STYLE.contains("@keyframes id-enter"), "page-enter keyframes");
        assert!(STYLE.contains("main.id-leaving"), "link fade-out");
        assert!(STYLE.contains(".id-js [data-reveal]"), "reveal scoped behind id-js");
        assert!(STYLE.contains(".id-tablewrap{max-height:min(68vh,720px)"), "capped tables");
        assert!(STYLE.contains("position:sticky"), "sticky table header");
        assert!(STYLE.contains(".id-graphscroll{max-height"), "capped trust graph");
        assert!(STYLE.contains(".id-scrollbox{max-height"), "capped policy list");
        assert!(STYLE.contains("form input:user-invalid"), ":user-invalid rule");
        assert!(
            STYLE.contains("@media (prefers-reduced-motion: reduce)"),
            "reduced-motion guard"
        );
    }

    /// Write the identity pages to `docs/design/snapshots/` with the stylesheet inlined, so a
    /// reviewer can open them in a browser without starting the dashboard or a fake admin API.
    ///
    /// Ignored by default: it writes files, so it is not part of the ordinary test run.
    #[tokio::test]
    #[ignore = "writes docs/design/snapshots/identity-*.html for design review"]
    async fn write_identity_page_snapshots() {
        let dir = PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/design/snapshots"
        ));
        std::fs::create_dir_all(&dir).expect("snapshot directory");
        let inline = |page: String| {
            page.replace(
                "<link rel=\"stylesheet\" href=\"/style.css\">",
                &format!("<style>{STYLE}</style>"),
            )
        };

        let (_fake, h) = identity_harness(FakeAdminMode::Populated);
        let cookie = login(&h.app).await;
        for (path, name) in [
            ("/identity", "identity"),
            ("/identity/clients", "identity-clients"),
            ("/identity/saml-sps", "identity-saml-sps"),
            ("/identity/saml-idps", "identity-saml-idps"),
            ("/identity/attribute-maps", "identity-attribute-maps"),
            ("/identity/bridge-routes", "identity-bridge-routes"),
            ("/identity/sessions", "identity-sessions"),
            ("/identity/monitoring", "identity-monitoring"),
        ] {
            let (st, _, page) = send(&h.app, get(path, &cookie)).await;
            assert_eq!(st, StatusCode::OK, "{path}");
            std::fs::write(dir.join(format!("{name}.html")), inline(page))
                .expect("write populated snapshot");
        }

        let (_empty, h) = identity_harness(FakeAdminMode::Empty);
        let cookie = login(&h.app).await;
        let (st, _, page) = send(&h.app, get("/identity/clients", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        std::fs::write(dir.join("identity-clients-empty.html"), inline(page))
            .expect("write empty snapshot");

        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.local_addr().unwrap().port()
        };
        let h = harness_with_admin(AdminApi::new(
            format!("http://127.0.0.1:{port}"),
            Some("test-token".to_string()),
            None,
            None,
        ));
        let cookie = login(&h.app).await;
        let (st, _, page) = send(&h.app, get("/identity", &cookie)).await;
        assert_eq!(st, StatusCode::OK);
        std::fs::write(dir.join("identity-admin-api-down.html"), inline(page))
            .expect("write error snapshot");
    }

    // ------------------------------------------------- control plane (S1/S2) ----

    fn get_bearer(path: &str, token: &str) -> Request<Body> {
        Request::builder()
            .method(Method::GET)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request")
    }

    fn version_sha(state: &Arc<AppState>, api_id: &str, version: i64) -> String {
        let store = state.store.lock().unwrap();
        store
            .get_version(api_id, version)
            .unwrap()
            .expect("the version row exists")
            .sha256
    }

    #[test]
    fn the_node_secret_comparison_is_exact() {
        assert!(node_secret_matches("abc123", "abc123"));
        assert!(!node_secret_matches("abc123", "abc124"));
        assert!(!node_secret_matches("abc123", "abc12"));
        assert!(!node_secret_matches("abc123", "abc1234"));
        assert!(!node_secret_matches("abc123", ""));
    }

    #[tokio::test]
    async fn control_plane_pull_refuses_without_the_node_secret() {
        let secret = "s3cret-node-token";
        let h = harness_control_plane(Some(secret), Arc::new(signal::NoopSink));

        // No header at all.
        let (st, _, body) = send(&h.app, get("/api/control-plane/apis", "")).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert!(
            !body.contains(secret),
            "the 401 never echoes the secret: {body}"
        );
        // The wrong token.
        let (st, _, body) = send(
            &h.app,
            get_bearer("/api/control-plane/apis", "wrong-token-here"),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert!(!body.contains("wrong-token-here"));
        // The right secret without the `Bearer ` prefix.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/control-plane/apis")
            .header("authorization", secret)
            .body(Body::empty())
            .expect("request");
        let (st, _, _) = send(&h.app, req).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "the Bearer prefix is required"
        );

        // The secret is not configured on this console: refused even with a bearer.
        let h_none = harness_control_plane(None, Arc::new(signal::NoopSink));
        let (st, _, _) = send(&h_none.app, get_bearer("/api/control-plane/apis", secret)).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "an unset node secret refuses every caller"
        );

        // And with the right secret the endpoint answers.
        let (st, _, _) = send(&h.app, get_bearer("/api/control-plane/apis", secret)).await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn control_plane_pull_serves_the_latest_deployed_document_and_304s_when_current() {
        let secret = "s3cret-node-token";
        let h = harness_control_plane(Some(secret), Arc::new(signal::NoopSink));
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/status",
                form(&[("status", "published")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        // Before anything is deployed: revision 0 and no APIs. `tenant` defaults to `default`.
        let (st, _, body) = send(&h.app, get_bearer("/api/control-plane/apis", secret)).await;
        assert_eq!(st, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(json["revision"], 0);
        assert_eq!(json["apis"].as_array().map(|a| a.len()), Some(0));

        // Deploy v1: revision 1, one API, the stored stamped release document.
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/deploy",
                form(&[("reason", "first deployment with a real reason")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, body) = send(
            &h.app,
            get_bearer("/api/control-plane/apis?tenant=default", secret),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(json["revision"], 1);
        let apis = json["apis"].as_array().expect("apis");
        assert_eq!(apis.len(), 1);
        assert_eq!(apis[0]["id"], "pets");
        assert_eq!(apis[0]["tenant"], "default");
        assert_eq!(apis[0]["version"], 1);
        assert_eq!(apis[0]["sha256"], version_sha(&h.state, "pets", 1).as_str());
        assert_eq!(
            apis[0]["doc"]["release"]["version"], 1,
            "the doc is the stamped release document stored for v1: {}",
            apis[0]["doc"]
        );
        assert!(
            apis[0]["doc"]["routes"].is_array(),
            "and it carries the routes: {}",
            apis[0]["doc"]
        );

        // `since` equal to the current revision: 304 and an empty body.
        let (st, _, body) = send(
            &h.app,
            get_bearer("/api/control-plane/apis?tenant=default&since=1", secret),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty(), "304 carries no body, got: {body}");
        // An older `since` still gets the body.
        let (st, _, _) = send(
            &h.app,
            get_bearer("/api/control-plane/apis?tenant=default&since=0", secret),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // A second deploy: revision 2, and the latest document, not the first.
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/deploy",
                form(&[("reason", "second deployment with a real reason")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, body) = send(
            &h.app,
            get_bearer("/api/control-plane/apis?tenant=default", secret),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(json["revision"], 2);
        let apis = json["apis"].as_array().expect("apis");
        assert_eq!(apis.len(), 1, "one entry per API, not one per deployment");
        assert_eq!(
            apis[0]["version"], 2,
            "the latest successfully deployed version"
        );
        assert_eq!(apis[0]["sha256"], version_sha(&h.state, "pets", 2).as_str());
        assert_eq!(apis[0]["doc"]["release"]["version"], 2);

        // A rollback is a deployment: it bumps the revision and its new version is the latest.
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/rollback",
                form(&[("version", "1"), ("reason", "roll back to v1 after review")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, body) = send(
            &h.app,
            get_bearer("/api/control-plane/apis?tenant=default", secret),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(json["revision"], 3, "the rollback bumped the revision");
        assert_eq!(json["apis"][0]["version"], 3);
        assert_eq!(json["apis"][0]["doc"]["release"]["version"], 3);
        let (st, _, _) = send(
            &h.app,
            get_bearer("/api/control-plane/apis?tenant=default&since=3", secret),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_MODIFIED);

        // Another tenant's revision is its own, and it has no APIs.
        let (st, _, body) = send(
            &h.app,
            get_bearer("/api/control-plane/apis?tenant=acme", secret),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(json["revision"], 0);
        assert_eq!(json["apis"].as_array().map(|a| a.len()), Some(0));
    }

    #[tokio::test]
    async fn a_failed_deployment_neither_bumps_the_revision_nor_appears_in_the_pull() {
        let secret = "s3cret-node-token";
        let sink = Arc::new(signal::RecordingSink::new(secret));
        let h = harness_control_plane(Some(secret), sink.clone());
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/status",
                form(&[("status", "published")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        // Break the file target: `<dir>/default/pets` is a regular file, so the deployment
        // directory cannot be created and `write_release` fails.
        std::fs::create_dir_all(h.dir.join("default")).expect("dir");
        std::fs::write(h.dir.join("default/pets"), b"not a directory").expect("blocker");

        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/deploy",
                form(&[("reason", "a deployment that the target will refuse")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        {
            let store = h.state.store.lock().unwrap();
            let ledger = store
                .list_deployments(Some("default"), Some("pets"), None)
                .unwrap();
            assert_eq!(ledger.len(), 1);
            assert!(!ledger[0].ok, "the ledger recorded the failure");
            assert_eq!(
                store.revision("default").unwrap(),
                0,
                "a failed delivery did not change the desired state"
            );
        }
        let (st, _, body) = send(
            &h.app,
            get_bearer("/api/control-plane/apis?tenant=default", secret),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(json["revision"], 0);
        assert_eq!(
            json["apis"].as_array().map(|a| a.len()),
            Some(0),
            "an API with no successful deployment is not served: {body}"
        );
        assert!(
            sink.sent().is_empty(),
            "a failed deployment emits no signal"
        );

        // The target works again: the deployment succeeds, the revision moves and the API appears.
        std::fs::remove_file(h.dir.join("default/pets")).expect("unblock");
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/deploy",
                form(&[("reason", "a deployment that will succeed now")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, body) = send(
            &h.app,
            get_bearer("/api/control-plane/apis?tenant=default", secret),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(json["revision"], 1);
        assert_eq!(
            json["apis"][0]["version"], 2,
            "v1 was the failed attempt, v2 is the successful one"
        );
        assert_eq!(sink.sent().len(), 1);
    }

    #[tokio::test]
    async fn a_successful_deploy_and_rollback_each_emit_one_signed_signal() {
        let secret = "s3cret-node-token";
        let sink = Arc::new(signal::RecordingSink::new(secret));
        let h = harness_control_plane(Some(secret), sink.clone());
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/status",
                form(&[("status", "published")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);

        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/deploy",
                form(&[("reason", "first deployment with a real reason")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let sent = sink.sent();
        assert_eq!(sent.len(), 1, "one signal per successful deploy");
        let first = &sent[0];
        assert_eq!(first.signal.kind, signal::SignalKind::ApiDeployed);
        assert_eq!(first.signal.tenant, "default");
        assert_eq!(first.signal.api_id, "pets");
        assert_eq!(first.signal.version, 1);
        assert_eq!(first.signal.revision, 1);
        assert_eq!(first.signal.sha256, version_sha(&h.state, "pets", 1));
        assert!(
            signal::verify(secret, &first.body, &first.signature),
            "the signature verifies over the exact body bytes with the node secret"
        );
        assert!(
            !signal::verify(secret, &first.body, &format!("{}00", first.signature)),
            "and over nothing else"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&first.body).expect("body json");
        assert_eq!(parsed["type"], "ApiDeployed");
        assert_eq!(parsed["tenant"], "default");
        assert_eq!(parsed["api_id"], "pets");
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["revision"], 1);
        assert_eq!(parsed["sha256"], first.signal.sha256.as_str());
        assert!(
            parsed.get("doc").is_none(),
            "the signal carries no document: {parsed}"
        );

        // A failed deployment emits nothing.
        std::fs::remove_dir_all(h.dir.join("default/pets")).expect("remove");
        std::fs::write(h.dir.join("default/pets"), b"not a directory").expect("blocker");
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/deploy",
                form(&[("reason", "a deployment that the target will refuse")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        assert_eq!(sink.sent().len(), 1, "a failed deployment emits no signal");
        std::fs::remove_file(h.dir.join("default/pets")).expect("unblock");

        // Rollback: a second signal with its own type, version and revision.
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/rollback",
                form(&[("version", "1"), ("reason", "roll back to v1 after review")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let sent = sink.sent();
        assert_eq!(sent.len(), 2);
        let second = &sent[1];
        assert_eq!(second.signal.kind, signal::SignalKind::ApiRolledBack);
        assert_eq!(
            second.signal.version, 3,
            "the failed attempt took v2, the rollback is v3"
        );
        assert_eq!(
            second.signal.revision, 2,
            "the failed deployment did not bump; two successes did"
        );
        assert_eq!(second.signal.sha256, version_sha(&h.state, "pets", 3));
        assert!(signal::verify(secret, &second.body, &second.signature));
        let parsed: serde_json::Value = serde_json::from_slice(&second.body).expect("body json");
        assert_eq!(parsed["type"], "ApiRolledBack");
    }

    #[tokio::test]
    async fn a_sink_error_does_not_fail_the_deploy() {
        let h = harness_control_plane(
            Some("s3cret-node-token"),
            Arc::new(signal::RecordingSink::failing()),
        );
        let cookie = login(&h.app).await;
        import_pets(&h.app, &cookie).await;
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/status",
                form(&[("status", "published")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let (st, _, _) = send(
            &h.app,
            post(
                "/apis/pets/deploy",
                form(&[("reason", "a deploy with a failing signal sink")]),
                &cookie,
            ),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::SEE_OTHER,
            "the deploy still redirects as deployed"
        );
        let store = h.state.store.lock().unwrap();
        let latest = store
            .latest_deployed("pets")
            .unwrap()
            .expect("the deployment was recorded");
        assert!(latest.ok);
        assert_eq!(
            store.revision("default").unwrap(),
            1,
            "the revision moved regardless of the sink"
        );
    }
}
