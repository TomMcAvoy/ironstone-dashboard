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
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use dashboard_core::PqIdentity;
use axum::{Json, Router};
use dashboard_core::model::{Method, Mock, Policies, Preset, Quota, RateLimit, Status};
use dashboard_core::{otel, simulate_with};
use dashboard_core::relations::{api_belongs_to, user_is};
use dashboard_core::{
    check_reason, diff_documents, document_text, export_document, export_yaml, import_document,
    sha256_hex, DeployOutcome, NewDeployment, Relations, Store, Target, UserRow,
};
use maud::{html, Html as MaudHtml, DOCTYPE};
use serde::Deserialize;

pub static SPAN_COUNTER: AtomicU64 = AtomicU64::new(1);

pub struct AppState {
    pub store: Mutex<Store>,
    /// Where a deployment goes: the gateway's provisioning directory, or its admin API.
    pub target: Target,
    /// The relationship graph (OpenFGA's half of the model), held in this process.
    pub relations: Mutex<Relations>,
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
        .route("/try", get(try_form).post(try_submit))
        .route("/health", get(health))
        .route("/style.css", get(style_css))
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
                link rel="stylesheet" href="/style.css";
            }
            body {
                header .top {
                    a href="/" .brand { "Ironstone Dashboard" }
                    nav {
                        a href="/" { "Overview" }
                        a href="/apis" { "APIs" }
                        a href="/apis/import" { "Import" }
                        a href="/deployments" { "Deployments" }
                        a href="/consumers" { "Consumers" }
                        a href="/try" { "Playground" }
                        a href="/analytics" { "Analytics" }
                        a href="/pq" { "PQ" }
                        a href="/authz" { "Authz" }
                        a href="/audit" { "Audit" }
                    }
                    form class="navsearch" method="get" action="/search" {
                        input type="search" name="q" placeholder="Search APIs and routes";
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
            label for="spec" { "OpenAPI 3.x document" }
            textarea id="spec" name="spec" rows="16" spellcheck="false" placeholder="openapi: 3.0.3\ninfo:\n  title: Pet Store\n  version: '1.0.0'\npaths: ..." {}
            div .grid2 {
                div {
                    label for="id" { "API id (optional — derived from the title)" }
                    input id="id" name="id" type="text" placeholder="pet-store";
                }
                div {
                    label for="upstream" { "Upstream (optional — default when the spec has no servers)" }
                    input id="upstream" name="upstream" type="text" placeholder="https://pets.internal";
                }
            }
            div .grid2 {
                div {
                    label for="tenant" { "Tenant (optional — default when blank)" }
                    input id="tenant" name="tenant" type="text" placeholder="default";
                }
            }
            button .btn type="submit" { "Validate and save" }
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
                let _ = rels.write(store.conn(), &api_belongs_to(&id, &tenant));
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
                        button .btn.ghost type="submit" { "Unpublish" }
                    } @else {
                        input type="hidden" name="status" value="published";
                        button .btn type="submit" { "Publish" }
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
                input type="text" name="upstream" value=(api.upstream) placeholder="https://pets.internal";
                button .btn type="submit" { "Save upstream" }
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
                input type="text" name="reason" placeholder="why — at least 8 characters";
                button .btn type="submit" { "Deploy v" (next_version) " to the gateway" }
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
                select name="preset" {
                    option value="public" { "Public — no auth, rate limit, CORS, OTel" }
                    option value="internal" { "Internal — auth, rate limit, daily quota, spike arrest, validate, OTel" }
                    option value="cached" { "Cached — auth, rate limit, response cache, OTel" }
                }
                button .btn type="submit" { "Apply preset" }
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
                                    form class="policies" method="post" action={ "/apis/" (api.id) "/policies" } {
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
        if let Some(api) = store.get(&id)? {
            let p = preset.policies();
            for r in &api.routes {
                store.set_route_policies(&id, &r.id, &p, &now)?;
            }
            store.audit(&now, "dashboard", "api.preset", &id, &form.preset)?;
        }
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
        serde_json::to_string_pretty(&doc).unwrap_or_default(),
    )
        .into_response())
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
    let Some(text) = text else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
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
            select name="api" {
                @for a in &apis {
                    option value=(a.id) { (a.title) " (" (a.id) ")" }
                }
            }
            select name="method" {
                @for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
                    option value=(m) { (m) }
                }
            }
            input type="text" name="path" placeholder="/pets/42" value="/pets/42";
            input type="text" name="key" placeholder="API key (optional)";
            label { input type="checkbox" name="pq" { " " } "PQ envelope" }
            button .btn type="submit" { "Match" }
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
            input type="text" name="name" placeholder="Consumer name (e.g. Reporting Service)" required;
            input type="text" name="email" placeholder="owner@example.com (optional)";
            select name="api" {
                option value="" { "No subscription yet" }
                @for a in &apis { option value=(a.id) { (a.title) " (" (a.id) ")" } }
            }
            button .btn type="submit" { "Create consumer" }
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
                                        button .btn.ghost type="submit" { "Revoke" }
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
            input type="search" name="q" value=(needle) placeholder="pets, getPet, /orders/{id}";
            button .btn type="submit" { "Search" }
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
            button .btn.ghost type="submit" { "Rotate the PQ identity" }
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
    let bytes = serde_json::to_vec(&doc).unwrap_or_default();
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
    let bytes = serde_json::to_vec(&doc).unwrap_or_default();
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
    let stats = {
        let store = st.store.lock().unwrap();
        store.stats()?
    };
    Ok(Json(serde_json::json!({
        "status": "ok",
        "service": "ironstone-dashboard",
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

const STYLE: &str = r#":root{--ink:#0f1b2d;--muted:#5b6b7f;--line:#d8dee7;--bg:#ffffff;--paper:#f6f8fb;--accent:#0e7c86;--red:#b3261e;--green:#1f7a4d;--amber:#b46a00}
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
input[type=text],select,textarea{width:100%;padding:.5rem .6rem;border:1px solid var(--line);border-radius:6px;font-size:.95rem;font-family:inherit}
textarea{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.82rem}
.inline{display:flex;gap:.5rem;align-items:center}
.inline input[type=text]{flex:1}
.inline select{width:auto}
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
.foot{border-top:1px solid var(--line);padding:1rem 1.25rem;color:var(--muted);font-size:.82rem}
.navsearch{display:inline-flex;margin-left:1rem}.navsearch input{width:15rem;padding:.3rem .5rem;font-size:.85rem}
.status{font-size:1.05rem}.status.s200,.status.s201{color:var(--green)}.status.s401,.status.s403,.status.s404,.status.s429{color:var(--red)}
.trace{margin:.4rem 0 0;padding-left:1.2rem;font-size:.9rem}
.portal{background:var(--paper);border:1px solid var(--line);border-radius:8px;padding:1rem;white-space:pre-wrap;font-size:.85rem;line-height:1.45}
@media(max-width:760px){.inline{flex-direction:column;align-items:stretch}.grid2{grid-template-columns:1fr}.row{flex-direction:column}}
"#;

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
    if let Some(o) = doc.as_object_mut() {
        o.insert(
            "release".to_string(),
            serde_json::json!({ "version": version, "reason": reason }),
        );
    }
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
                let _ = rel.write(store.conn(), &t);
            }
        }
    }
    if let Ok(apis) = store.list() {
        for a in apis {
            let t = api_belongs_to(&a.id, &a.tenant);
            let _ = rel.write(store.conn(), &t);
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

/// Authorize, record a new immutable version and deliver it. `None` when the API does not exist.
///
/// Order matters and is the point of the function: **authorize first, record second, deliver
/// third**. A refusal never creates a version and never touches the target. The store mutex is
/// held only around database work — never across the delivery, which may be a network call.
fn deliver(
    st: &Arc<AppState>,
    headers: &HeaderMap,
    api_id: &str,
    doc: serde_json::Value,
    reason: &str,
    action: &str,
) -> Result<Option<Delivered>, AppError> {
    let (api, tenant, version, text, sha) = {
        let store = st.store.lock().unwrap();
        let Some(api) = store.get(api_id)? else {
            return Ok(None);
        };
        let version = store.next_version(api_id)?;
        let text = stamp_release(doc, version, reason);
        let sha = sha256_hex(&text);
        let tenant = api.tenant.clone();
        (api, tenant, version, text, sha)
    };

    // Both engines decide: Cedar on attributes (MFA, reason, tenant status, approval) and the
    // relationship graph on "is this principal a deployer of this API".
    let (actor_ctx, principal) = authz_actor(st, headers);
    let actor = actor_ctx.name.clone();
    let mode = authz_mode(st);
    if let Some(decision) = require_session(st, &principal, action, api_id) {
        return Ok(Some(Delivered {
            version: None,
            outcome: None,
            decision,
        }));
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
        return Ok(Some(Delivered {
            version: None,
            outcome: None,
            decision,
        }));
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
    let outcome = st.target.deploy(&tenant, api_id, version, reason, &text);
    let finished_at = dashboard_core::now_rfc3339();
    {
        let store = st.store.lock().unwrap();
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
    }
    Ok(Some(Delivered {
        version: Some(version),
        outcome: Some(outcome),
        decision,
    }))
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
    let doc = {
        let store = st.store.lock().unwrap();
        match store.get(&id)? {
            Some(api) => export_document(&api),
            None => return Ok(not_found(&format!("no API with id '{id}'"))),
        }
    };
    match deliver(&st, &headers, &id, doc, &reason, "deploy")? {
        None => Ok(not_found(&format!("no API with id '{id}'"))),
        Some(d) if d.version.is_none() => Ok(forbidden("Deployment denied", &d.decision, &back)),
        Some(d) => {
            let v = d.version.unwrap_or_default();
            let ok = d.outcome.map(|o| o.ok).unwrap_or(false);
            Ok(Redirect::to(&format!(
                "/apis/{id}?deployed={v}&ok={}",
                if ok { 1 } else { 0 }
            ))
            .into_response())
        }
    }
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
    let old = {
        let store = st.store.lock().unwrap();
        store.get_version(&id, form.version)?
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
    match deliver(&st, &headers, &id, doc, &why, "rollback")? {
        None => Ok(not_found(&format!("no API with id '{id}'"))),
        Some(d) if d.version.is_none() => Ok(forbidden("Rollback denied", &d.decision, &back)),
        Some(d) => {
            let v = d.version.unwrap_or_default();
            let ok = d.outcome.map(|o| o.ok).unwrap_or(false);
            Ok(Redirect::to(&format!(
                "/apis/{id}?deployed={v}&ok={}",
                if ok { 1 } else { 0 }
            ))
            .into_response())
        }
    }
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
        let doc = {
            let store = st.store.lock().unwrap();
            store.get(id)?.map(|a| export_document(&a))
        };
        let Some(doc) = doc else { continue };
        if let Some(d) = deliver(&st, &headers, id, doc, &reason, "deploy")? {
            match (d.version, d.outcome) {
                (Some(v), Some(out)) => rows.push((tenant.clone(), id.clone(), v, out.ok, out.detail)),
                _ => rows.push((tenant.clone(), id.clone(), 0, false, d.decision.audit())),
            }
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
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let (api, versions, deployed) = {
        let store = st.store.lock().unwrap();
        (store.get(&id)?, store.list_versions(&id)?, store.latest_deployed(&id)?)
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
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
        }
        p .hint { "Every deployment is an immutable version — there is no cap, nothing is overwritten, and the version number never restarts." }
    };
    Ok(Html(page(&format!("{} versions", api.title), body)).into_response())
}

async fn version_page(
    State(st): State<Arc<AppState>>,
    AxumPath((id, n)): AxumPath<(String, i64)>,
) -> Result<Response, AppError> {
    let (api, this, prev) = {
        let store = st.store.lock().unwrap();
        (store.get(&id)?, store.get_version(&id, n)?, store.get_version(&id, n - 1)?)
    };
    let Some(api) = api else {
        return Ok(not_found(&format!("no API with id '{id}'")));
    };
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
                input type="text" name="reason" placeholder="why — at least 8 characters";
                button .btn type="submit" { "Deploy v" (this.version) " again" }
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
                input type="text" name="reason" placeholder="reason for the whole run — at least 8 characters";
                button .btn type="submit" { "Deploy all published (" (published) ")" }
            }
            p .hint { "Runs one deployment per published API, in order, and reports each result. Every API gets its own new version." }
        }
        @if rows.is_empty() {
            p .empty { "No deployments yet. Open an API and deploy it with a reason." }
        } @else {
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
                button .btn type="submit" {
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
                label .num { "roles " input type="text" name="roles" value=(roles_setting); }
                label .num { "mfa " input type="text" name="mfa" value=(mfa_setting); }
                button .btn type="submit" { "Save actor" }
            }
        }
        div .panel {
            h2 { "Session" }
            @if principal.is_some() {
                form class="inline" method="post" action="/logout" {
                    button .btn.ghost type="submit" { "Sign out" }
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
            p .mono { (policies.join("  ")) }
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
            label for="email" { "Email" }
            input id="email" name="email" type="email" placeholder="admin@localhost";
            label for="password" { "Password" }
            input id="password" name="password" type="password";
            button .btn type="submit" { "Sign in" }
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
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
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
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    Ok(resp)
}

/// Bind and serve. `artifacts` is unused today; kept in the signature so `serve()` matches the
/// other dashboard binaries (scottish-mathematics) and a future static-asset directory is a
/// one-line change.
pub async fn serve(db_path: &PathBuf, addr: &str) -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::open(db_path)?;
    let target = Target::from_env();
    eprintln!("deploy target: {}", target.describe());
    let relations = { Relations::load(store.conn())? };
    let state = Arc::new(AppState {
        store: Mutex::new(store),
        target,
        relations: Mutex::new(relations),
    });
    seed_authz(&state);
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!(
        "ironstone-dashboard listening on http://{addr} (db: {})",
        db_path.display()
    );
    axum::serve(listener, app).await?;
    Ok(())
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
        assert_eq!(route_family("/"), "home");
    }

    #[test]
    fn escapes_html_in_text() {
        assert_eq!(esc("<script>"), format!("{}script{}", concat!("&","lt;"), concat!("&","gt;")));
        assert_eq!(esc("a & b"), format!("a {} b", concat!("&","amp;")));
    }
}
