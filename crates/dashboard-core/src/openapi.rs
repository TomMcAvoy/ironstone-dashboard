//! OpenAPI 3.x in, routes out — the same inputs and the same three refusals as the gateway's
//! importer (`gateway-engine/src/openapi.rs`):
//!
//! 1. every `{param}` in a path must be declared as a path parameter, `required: true`;
//! 2. `operationId` must be unique (a missing one is synthesised and warned about);
//! 3. the source document is recorded by SHA-256, so "which spec produced these routes" is
//!    answerable without keeping a second copy.
//!
//! Not here on purpose: `$ref` resolution across documents and Swagger 2.0. A spec that uses
//! them gets a warning that names it, not a guess.

use crate::model::{
    match_template, path_param_names, Api, Method, MtlsPolicy, Param, ParamLocation, Policies,
    Route, Status,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("could not parse the document: {0}")]
    Unparseable(String),
    #[error("not an OpenAPI 3.x document: {0}")]
    NotOpenApi(String),
    #[error("{} problem(s) in the spec: {}", .0.len(), .0.join("; "))]
    Invalid(Vec<String>),
}

/// What was imported — shown in the UI without re-reading the document.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ImportReport {
    pub openapi_version: String,
    pub title: String,
    pub version: String,
    pub base_path: String,
    pub upstream: String,
    pub operations: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ImportOutcome {
    pub api: Api,
    pub report: ImportReport,
}

fn parse(text: &str) -> Result<Value, ImportError> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        serde_json::from_str(text).map_err(|e| ImportError::Unparseable(e.to_string()))
    } else {
        serde_yaml_ng::from_str::<Value>(text).map_err(|e| ImportError::Unparseable(e.to_string()))
    }
}

fn sha256_hex(text: &str) -> String {
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// A readable id out of a title: lower case, non-alphanumerics to `-`, trimmed.
pub fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut last_dash = true;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "api".to_string()
    } else {
        trimmed
    }
}

/// Split a server URL into (upstream, base path). `https://pets.internal/v1` →
/// (`https://pets.internal`, `/v1`). A URL with no path gives `/`.
pub fn split_server_url(url: &str) -> (String, String) {
    let url = url.trim();
    if let Some(pos) = url.find("://") {
        let after = &url[pos + 3..];
        match after.find('/') {
            Some(slash) => {
                let host = &url[..pos + 3 + slash];
                let path = after[slash..].trim_end_matches('/').to_string();
                let path = if path.is_empty() { "/".to_string() } else { path };
                (host.to_string(), path)
            }
            None => (url.to_string(), "/".to_string()),
        }
    } else if url.starts_with('/') {
        (String::new(), url.trim_end_matches('/').to_string())
    } else {
        (url.to_string(), "/".to_string())
    }
}

/// Import an OpenAPI 3.x document. `id` is the API id the dashboard should use; `upstream`
/// is the default upstream when the spec's `servers` do not name one.
pub fn import_document(
    text: &str,
    id: Option<&str>,
    upstream_default: &str,
    now: &str,
) -> Result<ImportOutcome, ImportError> {
    let root = parse(text)?;
    let obj = root
        .as_object()
        .ok_or_else(|| ImportError::NotOpenApi("the document is not an object".into()))?;

    let openapi_version = obj
        .get("openapi")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !openapi_version.starts_with("3.") {
        let swagger = obj.get("swagger").and_then(Value::as_str).unwrap_or("");
        let msg = if openapi_version.is_empty() && !swagger.is_empty() {
            format!("swagger {swagger} — convert to OpenAPI 3 first")
        } else if openapi_version.starts_with("2.") {
            format!("swagger {openapi_version} — convert to OpenAPI 3 first")
        } else if openapi_version.is_empty() {
            "no `openapi:` field".to_string()
        } else {
            format!("`openapi: {openapi_version}` is not 3.x")
        };
        return Err(ImportError::NotOpenApi(msg));
    }

    let info = obj.get("info").and_then(Value::as_object);
    let title = info
        .and_then(|i| i.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let version = info
        .and_then(|i| i.get("version"))
        .and_then(Value::as_str)
        .unwrap_or("0.0.0")
        .to_string();
    let description = info
        .and_then(|i| i.get("description"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string());

    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    if title.is_empty() {
        errors.push("info.title is required".into());
    }

    // servers → base path + optional upstream
    let mut upstream = upstream_default.to_string();
    let mut base_path = "/".to_string();
    if let Some(servers) = obj.get("servers").and_then(Value::as_array) {
        if let Some(url) = servers
            .first()
            .and_then(|s| s.get("url"))
            .and_then(Value::as_str)
        {
            let (u, p) = split_server_url(url);
            base_path = p;
            if upstream_default.is_empty() && !u.is_empty() {
                upstream = u;
            }
        }
    } else {
        warnings.push("no servers[0].url — base path defaults to / and the upstream is the form value".into());
    }

    // ── security: the spec's requirement → the gateway's assertion set ──────────────────────
    //
    // `components.securitySchemes` of `type: mutualTLS` (OpenAPI 3.1) plus a `security`
    // requirement naming it is the spec's way of saying "this API asks for a client certificate in
    // the TLS handshake" — Layer 7's `sslAssertion`. It becomes the route's `policies.mtls`, which
    // is the `auth.mtls` assertion. The other scheme types are named in a warning, not silently
    // dropped: `auth_required` is the console's own API-key switch and is not their mapping.
    let mut mutual_tls: Vec<(String, MtlsPolicy)> = Vec::new();
    if let Some(schemes) = obj
        .get("components")
        .and_then(|c| c.get("securitySchemes"))
        .and_then(Value::as_object)
    {
        for (name, scheme) in schemes {
            let ty = scheme.get("type").and_then(Value::as_str).unwrap_or("");
            if ty.eq_ignore_ascii_case("mutualTLS") {
                let trust_anchor = scheme
                    .get("x-ironstone-trust-anchor")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(crate::model::DEFAULT_TRUST_ANCHOR)
                    .to_string();
                let require_uri_san = scheme
                    .get("x-ironstone-require-uri-san")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                mutual_tls.push((
                    name.clone(),
                    MtlsPolicy {
                        trust_anchor,
                        require_uri_san,
                    },
                ));
            } else if matches!(ty, "apiKey" | "http" | "oauth2" | "openIdConnect") {
                warnings.push(format!(
                    "securityScheme '{name}' (type '{ty}') has no gateway assertion mapped yet"
                ));
            } else {
                warnings.push(format!("securityScheme '{name}': unknown type '{ty}'"));
            }
        }
    }
    let root_security = obj.get("security").and_then(Value::as_array);
    // The policies a route starts from. The base is the **secure template**
    // (`Policies::secure()` — client certificate, post-quantum envelope, rate limit, quota, spike
    // arrest and request validation all on): a spec that says nothing gets the restrictive
    // default, and turning a security feature off has to be a deliberate edit. A spec that does
    // declare `security` replaces the template's authentication choice with its own: `mutualTLS`
    // keeps `auth.mtls`, any other scheme drops it, `security: []` turns authentication off.
    let policies_for = |op: &serde_json::Map<String, Value>| -> Policies {
        let mut policies = Policies::default();
        let Some(requirement_sets) = op
            .get("security")
            .and_then(Value::as_array)
            .or(root_security)
        else {
            return policies;
        };
        if requirement_sets.is_empty() {
            // `security: []` — the operation requires no authentication at all.
            policies.auth_required = false;
            policies.mtls = None;
            return policies;
        }
        // An array entry is a requirement object (its schemes are ANDed); several entries are
        // alternatives (ORed). `auth.mtls` is recorded when any alternative asks for it.
        let mut asked_for_mtls = false;
        for set in requirement_sets {
            let Some(fields) = set.as_object() else { continue };
            let named = fields
                .keys()
                .find_map(|k| mutual_tls.iter().find(|(n, _)| n == k).map(|(_, p)| p.clone()));
            if let Some(policy) = named {
                asked_for_mtls = true;
                policies.mtls = Some(policy);
                if fields.len() == 1 {
                    // mutualTLS alone is satisfied at the handshake: no API-key step is asked for.
                    policies.auth_required = false;
                }
            }
        }
        if !asked_for_mtls {
            // The spec chose another scheme (apiKey/http/oauth2/…): that replaces the template's
            // client-certificate requirement instead of adding to it.
            policies.mtls = None;
        }
        policies
    };

    let paths = match obj.get("paths").and_then(Value::as_object) {
        Some(p) => p,
        None => {
            errors.push("the document has no `paths` object".into());
            return Err(ImportError::Invalid(errors));
        }
    };

    let mut routes: Vec<Route> = Vec::new();
    let mut seen_operation_ids: Vec<String> = Vec::new();

    for (path, item) in paths {
        if !path.starts_with('/') {
            errors.push(format!("path '{path}' must start with '/'"));
            continue;
        }
        let Some(ops) = item.as_object() else { continue };
        // path-level parameters apply to every operation in the item
        let path_level_params = ops.get("parameters").and_then(Value::as_array);

        for (key, op) in ops {
            let Some(method) = Method::parse(key) else { continue };
            let Some(op) = op.as_object() else { continue };

            let mut params: Vec<Param> = Vec::new();
            let mut add_params = |arr: Option<&Vec<Value>>| {
                if let Some(arr) = arr {
                    for p in arr {
                        let Some(p) = p.as_object() else { continue };
                        let name = p.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                        let loc = p
                            .get("in")
                            .and_then(Value::as_str)
                            .and_then(ParamLocation::parse);
                        match loc {
                            Some(location) if !name.is_empty() => params.push(Param {
                                name,
                                location,
                                required: p.get("required").and_then(Value::as_bool).unwrap_or(false),
                                schema_type: p
                                    .get("schema")
                                    .and_then(|s| s.get("type"))
                                    .and_then(Value::as_str)
                                    .map(str::to_string),
                            }),
                            _ => {}
                        }
                    }
                }
            };
            add_params(path_level_params);
            add_params(op.get("parameters").and_then(Value::as_array));

            // 1. every {param} declared as a required path parameter
            for name in path_param_names(path) {
                match params
                    .iter()
                    .find(|p| p.location == ParamLocation::Path && p.name == name)
                {
                    None => errors.push(format!(
                        "{path}: {{{name}}} is in the path but not declared as a path parameter"
                    )),
                    Some(p) if !p.required => errors.push(format!(
                        "{path}: path parameter '{name}' must be required: true"
                    )),
                    Some(_) => {}
                }
            }

            // 2. operationId: unique, or synthesised with a warning
            let operation_id = match op.get("operationId").and_then(Value::as_str) {
                Some(id) if !id.is_empty() => id.to_string(),
                _ => {
                    let synth = format!("{}_{}", method.as_str().to_lowercase(), slugify(path));
                    warnings.push(format!("{path}: no operationId — using '{synth}'"));
                    synth
                }
            };
            if seen_operation_ids.contains(&operation_id) {
                errors.push(format!("operationId '{operation_id}' is used more than once"));
            }
            seen_operation_ids.push(operation_id.clone());

            if op.get("deprecated").and_then(Value::as_bool).unwrap_or(false) {
                warnings.push(format!("{} {path}: marked deprecated", method.as_str()));
            }

            let responses: Vec<u16> = op
                .get("responses")
                .and_then(Value::as_object)
                .map(|r| {
                    r.keys()
                        .filter_map(|k| k.parse::<u16>().ok())
                        .collect::<Vec<u16>>()
                })
                .unwrap_or_default();

            let id = format!("{}:{}", method.as_str(), path);
            routes.push(Route {
                id,
                method,
                path: path.clone(),
                operation_id,
                summary: op
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                params,
                responses,
                upstream_path: format!("{}{}", if base_path == "/" { "" } else { &base_path }, path),
                policies: policies_for(op),
            });
        }
    }

    // No duplicate (method, path) check is needed: `paths` is a map keyed by the path and each
    // item is a map keyed by the method, so `json!`/`serde_yaml_ng` collapse duplicates before
    // this loop ever sees them.
    if routes.is_empty() && errors.is_empty() {
        errors.push("the document has no operations".into());
    }
    if !errors.is_empty() {
        return Err(ImportError::Invalid(errors));
    }

    routes.sort_by(|a, b| a.path.cmp(&b.path).then(a.method.as_str().cmp(b.method.as_str())));

    let api_id = id
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| slugify(&title));
    let sha = sha256_hex(text);
    let report = ImportReport {
        openapi_version: openapi_version.clone(),
        title: title.clone(),
        version: version.clone(),
        base_path: base_path.clone(),
        upstream: upstream.clone(),
        operations: routes.len(),
        warnings: warnings.clone(),
    };
    let api = Api {
        id: api_id,
        tenant: crate::model::DEFAULT_TENANT.to_string(),
        title,
        version,
        description,
        openapi_version,
        base_path,
        upstream,
        spec_sha256: sha,
        status: Status::Draft,
        routes,
        created_at: now.to_string(),
        updated_at: now.to_string(),
    };
    Ok(ImportOutcome { api, report })
}

/// The provisioning document the gateway consumes. Mirrors the gateway's `Api` shape rather
/// than inventing a second one.
pub fn export_document(api: &Api) -> Value {
    serde_json::json!({
        "api": {
            "id": api.id,
            "tenant": api.tenant,
            "title": api.title,
            "version": api.version,
            "base_path": api.base_path,
            "upstream": api.upstream,
            "status": api.status.as_str(),
            "tls": tls_block(api),
        },
        "spec": {
            "openapi": api.openapi_version,
            "sha256": api.spec_sha256,
        },
        "routes": api.routes.iter().map(|r| serde_json::json!({
            "id": r.id,
            "method": r.method.as_str(),
            "path": r.path,
            "operation_id": r.operation_id,
            "summary": r.summary,
            "upstream_path": r.upstream_path,
            "responses": r.responses,
            "params": r.params,
            "policies": r.policies,
        })).collect::<Vec<_>>(),
        "generated_at": api.updated_at,
    })
}

/// The `api.tls` block: what the handshake asks of a caller for this API, at its own name.
///
/// The routes carry the `auth.mtls` assertion (`policies.mtls`), but the **handshake** is per
/// connection and the only thing TLS carries about a request is the SNI — so an API has to have a
/// name of its own for "ask for a certificate for *this* API" to be a question the handshake can
/// answer: `<id>.apis.ironstonegateway.com`. If any route requires a certificate the name asks
/// for one; an API with no such route asks for none.
fn tls_block(api: &Api) -> Value {
    let host = format!("{}.apis.ironstonegateway.com", api.id);
    match api.routes.iter().find_map(|r| r.policies.mtls.as_ref()) {
        Some(m) => serde_json::json!({
            "host": host,
            "client_auth": "required",
            "trust_anchor": m.trust_anchor,
            "require_uri_san": m.require_uri_san,
        }),
        None => serde_json::json!({
            "host": host,
            "client_auth": "none",
        }),
    }
}

/// The same document as YAML, for people who paste YAML into the gateway.
pub fn export_yaml(api: &Api) -> String {
    serde_yaml_ng::to_string(&export_document(api)).unwrap_or_default()
}

/// Rule 3 of the importer, applied to the API: does this route table know the request?
pub fn route_matches(api: &Api, method: Method, path: &str) -> Option<(Route, Vec<(String, String)>)> {
    api.match_request(method, path)
}

/// A tiny in-memory check that a route table is internally consistent — used after an edit.
pub fn check_api(api: &Api) -> Vec<String> {
    let mut problems = Vec::new();
    if api.upstream.trim().is_empty() {
        problems.push("upstream is empty".to_string());
    }
    let mut ids = Vec::new();
    for r in &api.routes {
        if ids.contains(&r.id) {
            problems.push(format!("duplicate route id {}", r.id));
        }
        ids.push(r.id.clone());
        for name in path_param_names(&r.path) {
            if !r
                .params
                .iter()
                .any(|p| p.location == ParamLocation::Path && p.name == name && p.required)
            {
                problems.push(format!("{}: path parameter '{name}' is missing or not required", r.id));
            }
        }
        // (No self-match check: every `{param}` segment matches any non-empty segment, so the
        // template always matches the concrete path built by substituting a value.)
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIMPLE_YAML: &str = "openapi: 3.0.3\n\
info:\n  title: Pet Store\n  version: '1.2.0'\n\
servers:\n  - url: https://pets.internal/v1\n\
paths:\n  /pets:\n    get:\n      operationId: listPets\n      summary: List pets\n      responses:\n        '200': {description: ok}\n        '400': {description: bad}\n    post:\n      operationId: createPet\n      responses:\n        '201': {description: created}\n  /pets/{id}:\n    get:\n      operationId: getPet\n      parameters:\n        - name: id\n          in: path\n          required: true\n          schema: {type: string}\n      responses:\n        '200': {description: ok}\n        '404': {description: not found}\n";

    #[test]
    fn imports_a_yaml_spec_into_routes() {
        let out = import_document(SIMPLE_YAML, None, "", "2026-12-22T00:00:00Z").expect("import");
        assert_eq!(out.report.title, "Pet Store");
        assert_eq!(out.report.version, "1.2.0");
        assert_eq!(out.report.base_path, "/v1");
        assert_eq!(out.report.upstream, "https://pets.internal");
        assert_eq!(out.report.operations, 3);
        assert_eq!(out.api.id, "pet-store");
        assert_eq!(out.api.status, Status::Draft);
        assert_eq!(out.api.spec_sha256.len(), 64);

        let pets = out.api.routes.iter().find(|r| r.id == "GET:/pets").unwrap();
        assert_eq!(pets.operation_id, "listPets");
        assert_eq!(pets.responses, vec![200, 400]);
        assert_eq!(pets.upstream_path, "/v1/pets");
        assert!(pets.policies.auth_required);

        let pet = out.api.routes.iter().find(|r| r.id == "GET:/pets/{id}").unwrap();
        assert_eq!(pet.params.len(), 1);
        assert!(pet.params[0].required);
        assert_eq!(pet.params[0].location, ParamLocation::Path);
    }

    #[test]
    fn a_mutual_tls_security_scheme_becomes_the_auth_mtls_assertion() {
        let spec = r#"{
            "openapi":"3.1.0",
            "info":{"title":"Vault","version":"1"},
            "components":{"securitySchemes":{
                "MutualTLS":{"type":"mutualTLS","description":"Requires a valid client certificate during the TLS handshake."},
                "ApiKey":{"type":"apiKey","in":"header","name":"x-key"}
            }},
            "security":[{"MutualTLS":[]}],
            "paths":{
                "/secrets":{
                    "get":{"operationId":"listSecrets","responses":{"200":{"description":"ok"}}},
                    "post":{"operationId":"putSecret","security":[{"ApiKey":[]}],"responses":{"201":{"description":"created"}}}
                },
                "/open":{"get":{"operationId":"open","security":[],"responses":{"200":{"description":"ok"}}}}
            }
        }"#;
        let out = import_document(spec, None, "", "2026-12-24T00:00:00Z").expect("import");
        let get = out
            .api
            .routes
            .iter()
            .find(|r| r.id == "GET:/secrets")
            .expect("the GET route");
        let mtls = get
            .policies
            .mtls
            .as_ref()
            .expect("the document's security names mutualTLS");
        assert_eq!(mtls.trust_anchor, "ironstone-internal-ca");
        assert!(!mtls.require_uri_san);
        assert!(
            !get.policies.auth_required,
            "mutualTLS alone is the authentication the spec asks for — no API key"
        );
        assert!(
            get.policies.summary().contains("mtls ironstone-internal-ca"),
            "the route table shows it: {}",
            get.policies.summary()
        );

        // The operation's own `security` wins over the document's: ApiKey here, so no mtls.
        let post = out
            .api
            .routes
            .iter()
            .find(|r| r.id == "POST:/secrets")
            .expect("the POST route");
        assert!(
            post.policies.mtls.is_none(),
            "the operation overrides the document's security"
        );

        // `security: []` — no authentication at all.
        let open = out
            .api
            .routes
            .iter()
            .find(|r| r.id == "GET:/open")
            .expect("the open route");
        assert!(open.policies.mtls.is_none());
        assert!(!open.policies.auth_required);

        // The unmapped scheme types are named in a warning, not dropped in silence.
        assert!(
            out.report
                .warnings
                .iter()
                .any(|w| w.contains("ApiKey") && w.contains("apiKey")),
            "{:?}",
            out.report.warnings
        );
    }

    #[test]
    fn a_mutual_tls_scheme_can_name_its_trust_anchor() {
        let spec = r#"{
            "openapi":"3.1.0","info":{"title":"Pay","version":"1"},
            "components":{"securitySchemes":{"mTLS":{"type":"mutualTLS","x-ironstone-trust-anchor":"partner-ca","x-ironstone-require-uri-san":true}}},
            "security":[{"mTLS":[]}],
            "paths":{"/pay":{"post":{"operationId":"pay","responses":{"200":{"description":"ok"}}}}}
        }"#;
        let out = import_document(spec, None, "", "2026-12-24T00:00:00Z").expect("import");
        let p = out.api.routes[0]
            .policies
            .mtls
            .clone()
            .expect("the mutualTLS scheme maps");
        assert_eq!(p.trust_anchor, "partner-ca");
        assert!(p.require_uri_san);
    }

    #[test]
    fn an_imported_route_starts_from_the_secure_template() {
        // A spec that says nothing about security gets the restrictive default (owner,
        // 2026-12-24): mTLS required, PQ envelope required, validation, spike arrest, quota.
        let out = import_document(SIMPLE_YAML, None, "", "2026-12-24T00:00:00Z").expect("import");
        let pets = out.api.routes.iter().find(|r| r.id == "GET:/pets").expect("route");
        assert!(pets.policies.auth_required);
        assert!(pets.policies.pq_required, "the secure template requires a PQ envelope");
        assert!(pets.policies.validate_request);
        assert!(pets.policies.spike_arrest);
        assert!(pets.policies.quota.is_some(), "the secure template carries a daily quota");
        let mtls = pets
            .policies
            .mtls
            .as_ref()
            .expect("a client certificate is required by default");
        assert_eq!(mtls.trust_anchor, crate::model::DEFAULT_TRUST_ANCHOR);
        assert!(!pets.policies.cors, "CORS is not on until somebody asks for it");
    }

    #[test]
    fn an_openapi_3_2_document_imports_with_its_mutual_tls_requirement() {
        let spec = r#"{
            "openapi":"3.2.0",
            "info":{"title":"Ledger","version":"2.0.0"},
            "components":{"securitySchemes":{"mTLS":{"type":"mutualTLS"}}},
            "security":[{"mTLS":[]}],
            "paths":{"/entries":{"get":{"operationId":"entries","responses":{"200":{"description":"ok"}}}}}
        }"#;
        let out = import_document(spec, None, "", "2026-12-24T00:00:00Z")
            .expect("3.2 is a 3.x document");
        assert_eq!(out.api.openapi_version, "3.2.0");
        assert!(
            out.api.routes[0].policies.mtls.is_some(),
            "a 3.2 mutualTLS scheme maps the same way as 3.1"
        );
        assert!(
            out.report.warnings.iter().all(|w| !w.contains("not 3")),
            "no version warning for 3.2: {:?}",
            out.report.warnings
        );
    }

    #[test]
    fn accepts_json_too() {
        let json = r#"{"openapi":"3.1.0","info":{"title":"Health","version":"1"},"paths":{"/health":{"get":{"operationId":"health","responses":{"200":{"description":"ok"}}}}}}"#;
        let out = import_document(json, Some("svc-health"), "", "2026-12-22T00:00:00Z").expect("import");
        assert_eq!(out.api.id, "svc-health");
        assert_eq!(out.api.openapi_version, "3.1.0");
        assert_eq!(out.api.base_path, "/");
        assert_eq!(out.api.routes[0].upstream_path, "/health");
    }

    #[test]
    fn refuses_an_undeclared_path_parameter() {
        let bad = SIMPLE_YAML.replace(
            "      parameters:\n        - name: id\n          in: path\n          required: true\n          schema: {type: string}\n",
            "",
        );
        let err = import_document(&bad, None, "", "2026-12-22T00:00:00Z").unwrap_err().to_string();
        assert!(err.contains("{id}"), "{err}");
        assert!(err.contains("not declared"), "{err}");
    }

    #[test]
    fn refuses_a_path_parameter_not_required() {
        let bad = SIMPLE_YAML.replace("required: true", "required: false");
        let err = import_document(&bad, None, "", "2026-12-22T00:00:00Z").unwrap_err().to_string();
        assert!(err.contains("must be required"), "{err}");
    }

    #[test]
    fn refuses_duplicate_operation_ids() {
        let bad = SIMPLE_YAML.replacen("operationId: createPet", "operationId: listPets", 1);
        let err = import_document(&bad, None, "", "2026-12-22T00:00:00Z").unwrap_err().to_string();
        assert!(err.contains("used more than once"), "{err}");
    }

    #[test]
    fn refuses_swagger_2() {
        let bad = "swagger: '2.0'\ninfo: {title: Old, version: '1'}\npaths: {}\n";
        let err = import_document(bad, None, "", "x").unwrap_err().to_string();
        assert!(err.contains("swagger 2.0"), "{err}");
    }

    #[test]
    fn synthesises_a_missing_operation_id_with_a_warning() {
        let spec = SIMPLE_YAML.replacen("      operationId: listPets\n", "", 1);
        let out = import_document(&spec, None, "", "now").expect("import");
        assert!(out.report.warnings.iter().any(|w| w.contains("no operationId")));
        let pets = out.api.routes.iter().find(|r| r.id == "GET:/pets").unwrap();
        assert_eq!(pets.operation_id, "get_pets");
    }

    #[test]
    fn splits_server_urls() {
        assert_eq!(
            split_server_url("https://pets.internal/v1"),
            ("https://pets.internal".to_string(), "/v1".to_string())
        );
        assert_eq!(
            split_server_url("https://pets.internal"),
            ("https://pets.internal".to_string(), "/".to_string())
        );
        assert_eq!(split_server_url("/api"), (String::new(), "/api".to_string()));
    }

    #[test]
    fn slugify_makes_a_readable_id() {
        assert_eq!(slugify("Pet Store API"), "pet-store-api");
        assert_eq!(slugify("  "), "api");
    }

    #[test]
    fn export_has_the_gateway_shape() {
        let out = import_document(SIMPLE_YAML, None, "", "2026-12-22T00:00:00Z").expect("import");
        let doc = export_document(&out.api);
        assert_eq!(doc["api"]["title"], "Pet Store");
        assert_eq!(doc["api"]["base_path"], "/v1");
        assert_eq!(doc["spec"]["sha256"], out.api.spec_sha256);
        let routes = doc["routes"].as_array().unwrap();
        assert_eq!(routes.len(), 3);
        assert!(routes.iter().any(|r| r["id"] == "GET:/pets/{id}" && r["method"] == "GET"));
    }

    #[test]
    fn check_api_is_clean_for_a_fresh_import() {
        let out = import_document(SIMPLE_YAML, None, "", "now").expect("import");
        assert!(check_api(&out.api).is_empty());
        let mut broken = out.api.clone();
        broken.upstream = "".into();
        assert!(!check_api(&broken).is_empty());
    }

    #[test]
    fn check_api_reports_a_duplicate_route_id_and_a_missing_path_parameter() {
        let out = import_document(SIMPLE_YAML, None, "", "now").expect("import");
        let mut broken = out.api.clone();
        // the same id twice
        let mut dup = broken.routes[0].clone();
        dup.path = "/pets/again".into();
        broken.routes.push(dup);
        let problems = check_api(&broken);
        assert!(problems.iter().any(|p| p.contains("duplicate route id")), "{problems:?}");

        // a {id} in the path with no required path parameter declared
        let mut broken = out.api.clone();
        let pet = broken.routes.iter_mut().find(|r| r.id == "GET:/pets/{id}").unwrap();
        pet.params.clear();
        let problems = check_api(&broken);
        assert!(
            problems.iter().any(|p| p.contains("path parameter 'id' is missing or not required")),
            "{problems:?}"
        );
    }

    #[test]
    fn route_matches_answers_what_the_route_table_knows() {
        let out = import_document(SIMPLE_YAML, None, "", "now").expect("import");
        let (r, p) = route_matches(&out.api, Method::Get, "/pets/42").expect("match");
        assert_eq!(r.id, "GET:/pets/{id}");
        assert_eq!(p, vec![("id".to_string(), "42".to_string())]);
        assert!(route_matches(&out.api, Method::Delete, "/pets/42").is_none());
    }

    #[test]
    fn a_bare_host_server_url_keeps_the_default_base_path() {
        assert_eq!(
            split_server_url("pets.internal"),
            ("pets.internal".to_string(), "/".to_string())
        );
        assert_eq!(
            split_server_url("https://pets.internal/v1/"),
            ("https://pets.internal".to_string(), "/v1".to_string())
        );
        assert_eq!(split_server_url("https://pets.internal/"), ("https://pets.internal".to_string(), "/".to_string()));
    }

    #[test]
    fn a_document_that_is_not_an_object_or_has_no_paths_is_refused() {
        let err = import_document("- a\n- b\n", None, "", "now").unwrap_err().to_string();
        assert!(err.contains("not an object"), "{err}");

        let no_paths = "openapi: 3.0.3\ninfo: {title: X, version: '1'}\n";
        let err = import_document(no_paths, None, "", "now").unwrap_err().to_string();
        assert!(err.contains("no `paths` object"), "{err}");
    }

    #[test]
    fn every_non_3x_version_has_its_own_message() {
        let two = "openapi: '2.0'\ninfo: {title: X, version: '1'}\npaths: {}\n";
        let err = import_document(two, None, "", "now").unwrap_err().to_string();
        assert!(err.contains("swagger 2.0"), "{err}");

        let none = "info: {title: X, version: '1'}\npaths: {}\n";
        let err = import_document(none, None, "", "now").unwrap_err().to_string();
        assert!(err.contains("no `openapi:` field"), "{err}");

        let four = "openapi: 4.0.0\ninfo: {title: X, version: '1'}\npaths: {}\n";
        let err = import_document(four, None, "", "now").unwrap_err().to_string();
        assert!(err.contains("`openapi: 4.0.0` is not 3.x"), "{err}");
    }

    #[test]
    fn a_missing_title_a_missing_operations_and_a_bad_path_are_errors() {
        let untitled = "openapi: 3.0.3\ninfo: {version: '1'}\npaths: {/x: {get: {operationId: x, responses: {'200': {description: ok}}}}}\n";
        let err = import_document(untitled, None, "", "now").unwrap_err().to_string();
        assert!(err.contains("info.title is required"), "{err}");

        let empty = "openapi: 3.0.3\ninfo: {title: X, version: '1'}\npaths: {}\n";
        let err = import_document(empty, None, "", "now").unwrap_err().to_string();
        assert!(err.contains("no operations"), "{err}");

        let bad_path = "openapi: 3.0.3\ninfo: {title: X, version: '1'}\npaths: {noslash: {get: {operationId: x, responses: {'200': {description: ok}}}}}\n";
        let err = import_document(bad_path, None, "", "now").unwrap_err().to_string();
        assert!(err.contains("must start with '/'"), "{err}");
    }

    #[test]
    fn a_deprecated_operation_and_an_unknown_parameter_location_are_handled() {
        let spec = "openapi: 3.0.3\ninfo: {title: Old, version: '1'}\nservers: [{url: 'https://old.internal/v1'}]\npaths:\n  /old:\n    get:\n      operationId: old\n      deprecated: true\n      parameters:\n        - name: body\n          in: body\n        - name: q\n          in: query\n      responses: {'200': {description: ok}}\n";
        let out = import_document(spec, None, "https://form.internal", "now").expect("import");
        assert!(out.report.warnings.iter().any(|w| w.contains("marked deprecated")), "{:?}", out.report.warnings);
        // the `in: body` parameter is skipped; the query parameter is kept, not required
        let old = out.api.routes.iter().find(|r| r.id == "GET:/old").unwrap();
        assert_eq!(old.params.len(), 1);
        assert_eq!(old.params[0].name, "q");
        assert!(!old.params[0].required);
        // the form value wins over the spec's server when the caller supplied one
        assert_eq!(out.api.upstream, "https://form.internal");
        assert_eq!(out.api.base_path, "/v1");
    }

    #[test]
    fn a_server_url_supplies_the_upstream_when_the_form_value_is_empty() {
        let spec = "openapi: 3.0.3\ninfo: {title: Up, version: '1'}\nservers: [{url: 'https://pets.internal/v1'}]\npaths:\n  /pets:\n    get:\n      operationId: listPets\n      responses: {'200': {description: ok}}\n";
        let out = import_document(spec, None, "", "now").expect("import");
        assert_eq!(out.api.upstream, "https://pets.internal");
        assert_eq!(out.api.base_path, "/v1");
        // the upstream path is the server's base path plus the operation's path
        assert_eq!(out.api.routes[0].upstream_path, "/v1/pets");
    }
}
