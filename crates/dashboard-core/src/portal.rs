//! The developer portal page, generated from the route table: the API reference a consumer
//! reads. Markdown so it can be served as text or rendered, and so it is testable.

use crate::model::Api;

/// A markdown reference for an API: overview, base URL, and one section per route with the
/// method, path, operationId, parameters and status codes.
pub fn reference_markdown(api: &Api) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {}\n\n", api.title));
    if let Some(d) = &api.description {
        out.push_str(&format!("{d}\n\n"));
    }
    out.push_str(&format!("- Version: {}\n", api.version));
    out.push_str(&format!("- OpenAPI: {}\n", api.openapi_version));
    out.push_str(&format!("- Base URL: `{}{}`\n", api.upstream.trim_end_matches('/'), api.base_path));
    out.push_str(&format!("- Status: {}\n", api.status.as_str()));
    out.push_str(&format!("- Spec SHA-256: `{}`\n\n", api.spec_sha256));

    out.push_str("## Routes\n\n");
    out.push_str("| Method | Path | Operation | Summary |\n|---|---|---|---|\n");
    for r in &api.routes {
        out.push_str(&format!(
            "| {} | `{}` | `{}` | {} |\n",
            r.method.as_str(),
            r.path,
            r.operation_id,
            r.summary.as_deref().unwrap_or("")
        ));
    }
    out.push('\n');

    for r in &api.routes {
        out.push_str(&format!("### {} {}\n\n", r.method.as_str(), r.path));
        if let Some(s) = &r.summary {
            out.push_str(&format!("{s}\n\n"));
        }
        out.push_str(&format!("- Operation id: `{}`\n", r.operation_id));
        out.push_str(&format!("- Policies: {}\n", r.policies.summary()));
        if !r.responses.is_empty() {
            let codes: Vec<String> = r.responses.iter().map(|c| c.to_string()).collect();
            out.push_str(&format!("- Responses: {}\n", codes.join(", ")));
        }
        if !r.params.is_empty() {
            out.push_str("\n| Parameter | In | Required | Type |\n|---|---|---|---|\n");
            for p in &r.params {
                out.push_str(&format!(
                    "| `{}` | {} | {} | {} |\n",
                    p.name,
                    p.location.as_str(),
                    if p.required { "yes" } else { "no" },
                    p.schema_type.as_deref().unwrap_or("")
                ));
            }
            out.push('\n');
        }
        out.push_str("\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openapi::import_document;

    #[test]
    fn portal_lists_every_route_and_parameter() {
        let spec = r#"openapi: 3.0.3
info:
  title: Pet Store
  version: '1'
  description: A store for pets.
servers:
  - url: https://pets.internal/v1
paths:
  /pets/{id}:
    get:
      operationId: getPet
      summary: One pet
      parameters:
        - name: id
          in: path
          required: true
          schema: {type: string}
      responses:
        '200': {description: ok}
        '404': {description: not found}
"#;
        let api = import_document(spec, None, "", "now").unwrap().api;
        let md = reference_markdown(&api);
        assert!(md.starts_with("# Pet Store"));
        assert!(md.contains("A store for pets."));
        assert!(md.contains("`getPet`"));
        assert!(md.contains("/pets/{id}"));
        assert!(md.contains("| `id` | path | yes | string |"));
        assert!(md.contains("Responses: 200, 404"));
    }

    #[test]
    fn an_api_without_descriptions_summary_responses_or_params_still_renders() {
        let api = crate::model::Api {
            id: "bare".into(),
            tenant: crate::model::DEFAULT_TENANT.into(),
            title: "Bare".into(),
            version: "1".into(),
            description: None,
            openapi_version: "3.0.3".into(),
            base_path: "/".into(),
            upstream: "https://bare.internal".into(),
            spec_sha256: "abc".into(),
            status: crate::model::Status::Draft,
            routes: vec![crate::model::Route {
                id: "GET:/ping".into(),
                method: crate::model::Method::Get,
                path: "/ping".into(),
                operation_id: "ping".into(),
                summary: None,
                params: vec![],
                responses: vec![],
                upstream_path: "/ping".into(),
                policies: crate::model::Policies::default(),
            }],
            created_at: "now".into(),
            updated_at: "now".into(),
        };
        let md = reference_markdown(&api);
        assert!(md.starts_with("# Bare\n\n- Version: 1\n"), "{md}");
        assert!(md.contains("| GET | `/ping` | `ping` |  |"));
        assert!(!md.contains("Responses:"));
        assert!(!md.contains("| Parameter |"));
    }
}
