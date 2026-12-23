//! Releases: the versioned document that is deployed to the gateway, the diff between two
//! versions, and the places a deployment can go.
//!
//! Three rules carry this module, and they are the answer to "deploy unlimited, with reason,
//! a serious number of APIs":
//!
//! 1. **Every deployment is a new immutable version.** The version number never resets and is
//!    never reused, so "what was live on the 14th" is a row, not a reconstruction.
//! 2. **A deployment must carry a reason.** Not a note, not a comment — a required field, refused
//!    if it is missing or a placeholder. A ledger of who changed what without why is a log, not a
//!    release record.
//! 3. **The deployed bytes are the hashed bytes.** The SHA-256 covers the exact JSON text that is
//!    written or posted, so a deployment can be proved to be a version and not a near-miss.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::model::Api;
use crate::openapi::export_document;

/// The minimum length of a deployment reason. Short enough not to be obstructive, long enough
/// that "wip" and "fix" do not pass.
pub const REASON_MIN_CHARS: usize = 8;

/// Check a deployment reason, returning it trimmed. A deployment without a reason is refused:
/// the ledger is only worth keeping if every row says why.
pub fn check_reason(reason: &str) -> Result<String, String> {
    let r = reason.trim();
    if r.is_empty() {
        return Err("a deployment must state a reason".to_string());
    }
    let n = r.chars().count();
    if n < REASON_MIN_CHARS {
        return Err(format!(
            "the reason is too short ({n} characters) — say what changed and why, at least {REASON_MIN_CHARS} characters"
        ));
    }
    Ok(r.to_string())
}

pub fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// The document deployed for one API at one version: the provisioning document plus the release
/// stamp. The `release` block is what the gateway (and a person reading the file) sees first.
pub fn release_document(api: &Api, version: i64, reason: &str) -> Value {
    let mut doc = export_document(api);
    // `export_document` builds an object; there is no other shape it can return.
    let obj = doc.as_object_mut().expect("export_document returns a JSON object");
    obj.insert(
        "release".to_string(),
        json!({ "version": version, "reason": reason }),
    );
    doc
}

/// Compact, deterministic text of a document. `serde_json` orders object keys (BTreeMap), so the
/// same document always produces the same bytes and therefore the same SHA-256.
pub fn document_text(doc: &Value) -> String {
    serde_json::to_string(doc).unwrap_or_default()
}

pub fn pretty(doc: &Value) -> String {
    serde_json::to_string_pretty(doc).unwrap_or_default()
}

pub fn parse_document(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok()
}

// ------------------------------------------------------------------- diff ----

const API_FIELDS: [&str; 5] = ["title", "version", "base_path", "upstream", "status"];
const ROUTE_FIELDS: [&str; 8] = [
    "method",
    "path",
    "operation_id",
    "summary",
    "upstream_path",
    "params",
    "responses",
    "policies",
];

fn show(v: Option<&Value>) -> String {
    match v {
        None => "(none)".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) => "(null)".to_string(),
        Some(other) => other.to_string(),
    }
}

fn routes_of(doc: &Value) -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    if let Some(arr) = doc.get("routes").and_then(|r| r.as_array()) {
        for r in arr {
            if let Some(id) = r.get("id").and_then(|v| v.as_str()) {
                m.insert(id.to_string(), r.clone());
            }
        }
    }
    m
}

fn policy_changes(old: Option<&Value>, new: Option<&Value>) -> Vec<String> {
    let empty = Map::new();
    let o = old.and_then(|v| v.as_object()).unwrap_or(&empty);
    let n = new.and_then(|v| v.as_object()).unwrap_or(&empty);
    let mut keys: Vec<String> = o.keys().chain(n.keys()).cloned().collect();
    keys.sort();
    keys.dedup();
    let mut lines = Vec::new();
    for k in keys {
        let a = o.get(&k);
        let b = n.get(&k);
        if a != b {
            lines.push(format!("policy {k}: {} -> {}", show(a), show(b)));
        }
    }
    lines
}

/// A line-per-change diff between two provisioning documents.
///
/// `+` a route that appears, `-` one that disappears, `~` one whose fields changed (with the
/// policy changes indented underneath), plus `~ api.field` for the API-level swaps. Ordered so
/// the diff is stable and readable without a colour terminal.
pub fn diff_documents(old: &Value, new: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for field in API_FIELDS {
        let a = old.pointer(&format!("/api/{field}"));
        let b = new.pointer(&format!("/api/{field}"));
        if a != b {
            out.push(format!("~ api.{field}: {} -> {}", show(a), show(b)));
        }
    }
    let (o, n) = (routes_of(old), routes_of(new));
    for (id, r) in &n {
        match o.get(id) {
            None => out.push(format!("+ {id}")),
            Some(prev) => {
                let mut changed: Vec<&str> = Vec::new();
                for f in ROUTE_FIELDS {
                    if prev.get(f) != r.get(f) {
                        changed.push(f);
                    }
                }
                if changed.is_empty() {
                    continue;
                }
                out.push(format!("~ {id}: {}", changed.join(", ")));
                if prev.get("policies") != r.get("policies") {
                    for line in policy_changes(prev.get("policies"), r.get("policies")) {
                        out.push(format!("    {line}"));
                    }
                }
            }
        }
    }
    for id in o.keys() {
        if !n.contains_key(id) {
            out.push(format!("- {id}"));
        }
    }
    out
}

// ----------------------------------------------------------------- targets ----

/// Where a deployment goes.
///
/// `File` writes the document into the gateway's provisioning directory (the gateway's own model
/// is "documents, versioned and diffable, not RPC calls" — a watched directory is the honest
/// first target and needs no new gateway endpoint). `Http` posts it to the gateway admin API when
/// one is configured.
#[derive(Debug, Clone)]
pub enum Target {
    File { dir: PathBuf },
    Http { url: String, token: Option<String> },
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DeployOutcome {
    pub ok: bool,
    pub http_status: Option<u16>,
    pub detail: String,
    pub gateway_ref: Option<String>,
}

impl Target {
    /// Where a delivery goes, from the environment:
    ///
    /// 1. `IRONSTONE_GATEWAY_DEPLOY_URL` if set (an explicit URL wins);
    /// 2. otherwise `IRONSTONE_ADMIN_API_URL` — the SAME base URL the console already uses for its
    ///    reads, which on `.196` is `https://127.0.0.1:9543` (the mTLS admin API) — with the
    ///    gateway's real OpenAPI ingest path appended: `POST /api/admin/openapi/import`;
    /// 3. otherwise the document is written under `IRONSTONE_DEPLOY_DIR` (default `data/deploy`).
    ///
    /// There is **no** plain `127.0.0.1:8080` default: the gateway's admin API is reached over the
    /// mTLS hop, and `8080/api/admin` is the leg the owner ruled out ("even loopback must be
    /// mTLS"). `IRONSTONE_GATEWAY_ADMIN_TOKEN` is still honoured when set.
    pub fn from_env() -> Target {
        Self::from_values(
            std::env::var("IRONSTONE_GATEWAY_DEPLOY_URL").ok(),
            std::env::var("IRONSTONE_ADMIN_API_URL").ok(),
            std::env::var("IRONSTONE_GATEWAY_ADMIN_TOKEN").ok(),
            std::env::var("IRONSTONE_DEPLOY_DIR").ok(),
        )
    }

    /// The testable form of [`Self::from_env`]: every input is a parameter, so a test can cover
    /// each ordering without touching the process environment.
    pub fn from_values(
        deploy_url: Option<String>,
        admin_api_url: Option<String>,
        token: Option<String>,
        deploy_dir: Option<String>,
    ) -> Target {
        let clean = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let token = clean(token);
        if let Some(url) = clean(deploy_url) {
            return Target::Http { url, token };
        }
        if let Some(base) = clean(admin_api_url) {
            let base = base.trim_end_matches('/').to_string();
            return Target::Http {
                url: format!("{base}/api/admin/openapi/import"),
                token,
            };
        }
        let dir = clean(deploy_dir).unwrap_or_else(|| "data/deploy".to_string());
        Target::File {
            dir: PathBuf::from(dir),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Target::File { dir } => format!("file {}", dir.display()),
            Target::Http { url, .. } => format!("http {url}"),
        }
    }

    /// Deliver one versioned document. Never panics and never returns an error: a failed
    /// deployment is a recorded outcome, so the ledger can show what happened.
    ///
    /// Everything is namespaced by `tenant`: the file target writes `<tenant>/<api_id>/…` and
    /// the HTTP target adds `?tenant_id=<tenant>` — the gateway admin API's own parameter — so
    /// one tenant's deployment cannot reach another tenant's configuration.
    pub fn deploy(
        &self,
        tenant: &str,
        api_id: &str,
        version: i64,
        reason: &str,
        doc: &str,
        spec: Option<&str>,
    ) -> DeployOutcome {
        match self {
            Target::File { dir } => match write_release(dir, tenant, api_id, version, reason, doc) {
                Ok(path) => DeployOutcome {
                    ok: true,
                    http_status: None,
                    detail: format!("wrote {} bytes to {}", doc.len(), path.display()),
                    gateway_ref: Some(format!("{tenant}/{api_id}@v{version}")),
                },
                Err(e) => DeployOutcome {
                    ok: false,
                    http_status: None,
                    detail: e,
                    gateway_ref: None,
                },
            },
            Target::Http { url, token } => {
                let mut headers: Vec<(String, String)> = vec![
                    ("X-Ironstone-Tenant".to_string(), tenant.to_string()),
                    (
                        "X-Ironstone-Release-Version".to_string(),
                        version.to_string(),
                    ),
                    (
                        "X-Ironstone-Release-Reason".to_string(),
                        reason.to_string(),
                    ),
                    ("X-Ironstone-Release-Sha256".to_string(), sha256_hex(doc)),
                ];
                if let Some(t) = token {
                    headers.push(("Authorization".to_string(), format!("Bearer {t}")));
                }
                let sep = if url.contains('?') { '&' } else { '?' };
                let target = format!("{url}{sep}tenant_id={}", encode_query(tenant));
                // `POST /api/admin/openapi/import` — the gateway's real ingest endpoint — takes the
                // ORIGINAL OpenAPI document in `spec_json`, not the console's release document
                // (measured: the release document is a 400 "Failed to parse OpenAPI spec", because
                // the importer parses `openapi` + `paths`). Any other target receives the release
                // document unchanged.
                //
                // The importer parses JSON ONLY (`serde_json::from_str`), and the console keeps
                // the spec as it was imported — usually YAML. Measured on .196, 2026-12-23T21:33Z:
                // sending the stored YAML answered 400 `Failed to parse OpenAPI spec: expected
                // value at line 1 column 1`. So a YAML spec is converted to JSON here.
                let payload = if url.ends_with("/api/admin/openapi/import") {
                    let raw = spec.unwrap_or(doc);
                    let as_json = serde_json::from_str::<Value>(raw).ok().or_else(|| {
                        serde_yaml_ng::from_str::<Value>(raw).ok()
                    });
                    let spec_json = match as_json {
                        Some(v) => v.to_string(),
                        // unparseable as either: send it as-is and let the gateway's own 400 be
                        // the recorded detail, rather than inventing an error here
                        None => raw.to_string(),
                    };
                    serde_json::json!({
                        "spec_json": spec_json,
                        "tenant_id": tenant,
                    })
                    .to_string()
                } else {
                    doc.to_string()
                };
                match http_post(&target, &payload, &headers) {
                    Ok((status, body)) => {
                        let ref_id = serde_json::from_str::<Value>(&body)
                            .ok()
                            .and_then(|v| {
                                v.get("id")
                                    .or_else(|| v.get("release_id"))
                                    .or_else(|| v.get("version"))
                                    .and_then(|x| x.as_str().map(|s| s.to_string()))
                            });
                        DeployOutcome {
                            ok: (200..300).contains(&status),
                            http_status: Some(status),
                            detail: body.chars().take(400).collect(),
                            gateway_ref: ref_id,
                        }
                    }
                    Err(e) => DeployOutcome {
                        ok: false,
                        http_status: None,
                        detail: e,
                        gateway_ref: None,
                    },
                }
            }
        }
    }
}

/// Percent-encode a query value. Tenants are slugs in practice, but a value with a space or an
/// ampersand must not be able to inject a second query parameter.
fn encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", tmp.display()))
}

/// Write the version file, move `current.json` onto it, and append one line to `history.jsonl`.
/// `current.json` is moved last, so a reader that sees the new `current.json` sees the version
/// file it points at already in place. The directory is `<tenant>/<api_id>/`.
fn write_release(
    dir: &Path,
    tenant: &str,
    api_id: &str,
    version: i64,
    reason: &str,
    doc: &str,
) -> Result<PathBuf, String> {
    let api_dir = dir.join(tenant).join(api_id);
    std::fs::create_dir_all(&api_dir).map_err(|e| format!("create {}: {e}", api_dir.display()))?;
    let version_path = api_dir.join(format!("v{version}.json"));
    write_atomic(&version_path, doc)?;
    write_atomic(&api_dir.join("current.json"), doc)?;
    let mut hist = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(api_dir.join("history.jsonl"))
        .map_err(|e| format!("open history: {e}"))?;
    let line = json!({
        "version": version,
        "reason": reason,
        "at": crate::now_rfc3339(),
        "sha256": sha256_hex(doc),
    });
    writeln!(hist, "{line}").map_err(|e| format!("append history: {e}"))?;
    Ok(version_path)
}

/// A minimal HTTP/1.1 POST over `std::net::TcpStream`.
///
/// Deliberately not a general client: the dashboard makes one outbound call per deployment, to an
/// address the operator configures. TLS is terminated in front of the gateway admin API (or the
/// target is loopback); `https://` is refused by name rather than silently downgraded.
fn http_post(url: &str, body: &str, headers: &[(String, String)]) -> Result<(u16, String), String> {
    // `https://` goes through the console's own mTLS admin-API client (IRONSTONE_ADMIN_API_CA,
    // _CLIENT_CERT, _CLIENT_KEY) — the same certificate its reads use. This is the live path: on
    // .196 the admin API is https://127.0.0.1:9543 and there is no plain listener to fall back to.
    if url.starts_with("https://") {
        return crate::admin_api::post_raw(url, body, headers);
    }
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        "the deploy target must start with http:// or https://".to_string()
    })?;
    let (hostport, path) = split_host_and_path(rest);
    let addr_str = host_port_or_default(hostport);
    let addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {hostport}: {e}"))?
        .next()
        .expect("a successful `to_socket_addrs` yields at least one address");
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect {hostport}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    write_request(&mut stream, path, hostport, body, headers)?;
    read_reply(&mut stream)
}

/// Split `host[:port]/path` — the part after `http://` — into the authority and the path.
fn split_host_and_path(rest: &str) -> (&str, &str) {
    match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    }
}

/// `host:port` as written, or port 80 when the URL named none. A pure function so the defaulting
/// is testable without dialling port 80.
fn host_port_or_default(hostport: &str) -> String {
    if hostport.contains(':') {
        hostport.to_string()
    } else {
        format!("{hostport}:80")
    }
}

/// Write the request head and the body. Split out so a reset connection can be tested directly.
fn write_request(
    stream: &mut TcpStream,
    path: &str,
    hostport: &str,
    body: &str,
    headers: &[(String, String)],
) -> Result<(), String> {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\n\
         Accept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(body.as_bytes()))
        .map_err(|e| format!("write: {e}"))
}

/// Read the reply to end-of-stream and parse it.
fn read_reply(stream: &mut TcpStream) -> Result<(u16, String), String> {
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|e| format!("read: {e}"))?;
    parse_reply(&String::from_utf8_lossy(&buf))
}

/// The status code and body of a raw HTTP/1.1 reply. A reply with no status line is an error that
/// quotes the first characters back, so "what did the gateway actually say" is in the ledger.
fn parse_reply(text: &str) -> Result<(u16, String), String> {
    let (head, reply_body) = match text.find("\r\n\r\n") {
        Some(i) => (text[..i].to_string(), text[i + 4..].to_string()),
        None => (text.to_string(), String::new()),
    };
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            format!(
                "no HTTP status in the reply: {}",
                head.chars().take(60).collect::<String>()
            )
        })?;
    Ok((status, reply_body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openapi::import_document;

    const SPEC: &str = r#"openapi: 3.0.3
info:
  title: Pet Store
  version: '1.0.0'
servers:
  - url: https://pets.internal/v1
paths:
  /pets:
    get:
      operationId: listPets
      responses:
        '200': {description: ok}
  /pets/{id}:
    get:
      operationId: getPet
      parameters:
        - name: id
          in: path
          required: true
          schema: {type: string}
      responses:
        '200': {description: ok}
"#;

    fn api() -> Api {
        let o = import_document(SPEC, Some("pets"), "", "2026-12-22T00:00:00Z").expect("import");
        o.api
    }

    #[test]
    fn a_reason_is_required_and_not_a_placeholder() {
        assert!(check_reason("").is_err());
        assert!(check_reason("   ").is_err());
        assert!(check_reason("wip").is_err());
        assert_eq!(check_reason("  raise quota to 200 ").unwrap(), "raise quota to 200");
    }

    #[test]
    fn the_document_carries_its_release_and_hashes_deterministically() {
        let a = api();
        let d1 = release_document(&a, 3, "first deploy");
        let d2 = release_document(&a, 3, "first deploy");
        assert_eq!(d1["release"]["version"], 3);
        assert_eq!(d1["release"]["reason"], "first deploy");
        assert_eq!(document_text(&d1), document_text(&d2));
        assert_eq!(sha256_hex(&document_text(&d1)).len(), 64);
    }

    #[test]
    fn diff_reports_added_removed_and_changed_routes() {
        let mut a = api();
        let before = export_document(&a);
        a.routes.retain(|r| r.operation_id != "getPet");
        for r in &mut a.routes {
            r.policies.quota = Some(crate::model::Quota {
                requests: 200,
                period_seconds: 86400,
            });
        }
        let after = export_document(&a);
        let d = diff_documents(&before, &after);
        assert!(d.iter().any(|l| l == "- GET:/pets/{id}"), "{d:?}");
        assert!(d.iter().any(|l| l.starts_with("~ GET:/pets: policies")), "{d:?}");
        assert!(d.iter().any(|l| l.contains("policy quota:")), "{d:?}");
        assert!(diff_documents(&before, &before).is_empty());
    }

    #[test]
    fn diff_reports_api_level_changes() {
        let a = api();
        let mut b = api();
        b.upstream = "https://other.internal".to_string();
        let d = diff_documents(&export_document(&a), &export_document(&b));
        assert!(d.iter().any(|l| l.contains("api.upstream")), "{d:?}");
    }

    #[test]
    fn diff_reports_an_added_route() {
        let a = api();
        let mut b = api();
        let mut r = b.routes[0].clone();
        r.id = "POST:/pets".to_string();
        r.operation_id = "createPet".to_string();
        b.routes.push(r);
        let d = diff_documents(&export_document(&a), &export_document(&b));
        assert!(d.iter().any(|l| l == "+ POST:/pets"), "{d:?}");
    }

    #[test]
    fn the_file_target_writes_a_version_current_and_a_history_line() {
        let dir = std::env::temp_dir().join(format!("dashboard-release-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let t = Target::File { dir: dir.clone() };
        let doc = document_text(&release_document(&api(), 1, "first deploy"));
        let out = t.deploy("acme", "pets", 1, "first deploy", &doc, None);
        assert!(out.ok, "{}", out.detail);
        assert_eq!(out.gateway_ref.as_deref(), Some("acme/pets@v1"));
        // namespaced by tenant first: one tenant cannot write into another's directory
        let tenant_dir = dir.join("acme").join("pets");
        assert!(tenant_dir.join("v1.json").exists());
        assert!(!dir.join("pets").exists());
        assert_eq!(
            std::fs::read_to_string(tenant_dir.join("current.json")).unwrap(),
            doc
        );
        let hist = std::fs::read_to_string(tenant_dir.join("history.jsonl")).unwrap();
        assert_eq!(hist.lines().count(), 1);
        assert!(hist.contains("first deploy"));
        // a second deployment is a new file, not an overwrite of the first
        let doc2 = document_text(&release_document(&api(), 2, "second deploy"));
        let out2 = t.deploy("acme", "pets", 2, "second deploy", &doc2, None);
        assert!(out2.ok, "{}", out2.detail);
        assert!(tenant_dir.join("v1.json").exists());
        assert!(tenant_dir.join("v2.json").exists());
        assert_eq!(
            std::fs::read_to_string(tenant_dir.join("history.jsonl"))
                .unwrap()
                .lines()
                .count(),
            2
        );
        // another tenant's API with the same id is a different directory
        let out3 = t.deploy("globex", "pets", 1, "first deploy for globex", &doc, None);
        assert!(out3.ok, "{}", out3.detail);
        assert!(dir.join("globex").join("pets").join("v1.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A one-shot fake gateway on loopback: accepts one connection, reads the whole request
    /// (headers plus Content-Length body), writes `reply`, and hands the request text back.
    fn fake_gateway(reply: Vec<u8>) -> (u16, std::thread::JoinHandle<String>) {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            // Read the whole request (headers plus Content-Length body) before replying: closing
            // a socket with unread bytes in the receive buffer sends RST, and the client would
            // see "connection reset" instead of the reply.
            let mut buf: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = sock.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == &b"\r\n\r\n"[..]) {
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
            let req = String::from_utf8_lossy(&buf).to_string();
            let _ = sock.write_all(&reply);
            let _ = sock.flush();
            req
        });
        (port, handle)
    }

    fn http_reply(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn the_http_target_posts_the_document_and_reads_the_status() {
        let (port, handle) =
            fake_gateway(http_reply("201 Created", "{\"id\":\"rel-7\",\"status\":\"applied\"}"));
        let t = Target::Http {
            url: format!("http://127.0.0.1:{port}/api/admin/provisioning/documents"),
            token: Some("tok".into()),
        };
        let doc = document_text(&release_document(&api(), 4, "first deploy"));
        let out = t.deploy("acme", "pets", 4, "first deploy", &doc, None);
        let req = handle.join().unwrap();
        assert!(out.ok, "{}", out.detail);
        assert_eq!(out.http_status, Some(201));
        assert_eq!(out.gateway_ref.as_deref(), Some("rel-7"));
        // the tenant rides as the admin API's own query parameter, and as a header
        assert!(
            req.starts_with("POST /api/admin/provisioning/documents?tenant_id=acme HTTP/1.1"),
            "{req}"
        );
        assert!(req.contains("X-Ironstone-Tenant: acme"), "{req}");
        assert!(req.contains("Authorization: Bearer tok"), "{req}");
        assert!(req.contains("X-Ironstone-Release-Version: 4"), "{req}");
        assert!(req.contains("\"release\""), "{req}");
    }

    #[test]
    fn an_https_target_goes_through_the_mtls_client_and_a_failure_is_recorded() {
        // `https://` is no longer refused by the release target: it goes through
        // `admin_api::post_raw`, the same mTLS client the console's reads use. The
        // refusal-by-name for an https target with no TLS material lives in admin_api's own tests
        // (`https_and_missing_scheme_are_refused_by_name`); the point here is that a failed
        // delivery is recorded, never raised.
        let t = Target::Http {
            url: "https://127.0.0.1:9/api".to_string(),
            token: None,
        };
        let out = t.deploy("acme", "pets", 1, "first deploy", "{}", None);
        assert!(!out.ok);
        assert!(out.http_status.is_none());
        assert!(!out.detail.is_empty(), "the reason must be recorded");
    }

    #[test]
    fn the_admin_api_url_becomes_the_openapi_ingest_target_and_never_8080() {
        // 1. only the admin API URL: the same mTLS base the console reads from, with the gateway's
        //    real ingest path appended.
        let t = Target::from_values(None, Some("https://127.0.0.1:9543/".into()), None, None);
        assert_eq!(
            t.describe(),
            "http https://127.0.0.1:9543/api/admin/openapi/import"
        );
        // 2. an explicit deploy URL still wins.
        let t = Target::from_values(
            Some("http://127.0.0.1:9100/docs".into()),
            Some("https://127.0.0.1:9543".into()),
            Some("tok".into()),
            None,
        );
        assert_eq!(t.describe(), "http http://127.0.0.1:9100/docs");
        // 3. neither: the file target, with the given directory or the default.
        let t = Target::from_values(None, None, None, Some("/var/lib/deploy".into()));
        assert_eq!(t.describe(), "file /var/lib/deploy");
        let t = Target::from_values(None, None, None, None);
        assert_eq!(t.describe(), "file data/deploy");
        // 4. and there is no plain 8080 default anywhere in the derivation.
        assert!(!t.describe().contains("8080"));
    }

    #[test]
    fn the_openapi_ingest_target_wraps_the_spec_in_spec_json() {
        let (port, handle) = fake_gateway(http_reply("200 OK", "{\"status\":\"ok\"}"));
        let t = Target::Http {
            url: format!("http://127.0.0.1:{port}/api/admin/openapi/import"),
            token: None,
        };
        let spec = "{\"openapi\":\"3.0.3\",\"info\":{\"title\":\"x\"},\"paths\":{}}";
        let out = t.deploy("acme", "pets", 1, "auto-deploy", "{\"release\":true}", Some(spec));
        let req = handle.join().unwrap();
        assert!(out.ok, "{}", out.detail);
        // the original spec travels in `spec_json` (the gateway parses OpenAPI there), not the
        // console's release document
        assert!(req.contains("\"spec_json\""), "{req}");
        assert!(req.contains("\\\"openapi\\\":\\\"3.0.3\\\""), "{req}");
        assert!(req.contains("\"tenant_id\":\"acme\""), "{req}");
    }

    /// The console keeps a spec as imported — usually YAML — and the gateway's importer parses
    /// JSON only. Measured on .196 at 21:33Z: the stored YAML sent as `spec_json` answered 400
    /// `Failed to parse OpenAPI spec: expected value at line 1 column 1`. So the target converts.
    #[test]
    fn a_yaml_spec_is_converted_to_json_for_the_openapi_ingest() {
        let (port, handle) = fake_gateway(http_reply("200 OK", "{\"status\":\"ok\"}"));
        let t = Target::Http {
            url: format!("http://127.0.0.1:{port}/api/admin/openapi/import"),
            token: None,
        };
        let yaml = "openapi: 3.0.3\ninfo:\n  title: y\n  version: \"1\"\npaths:\n  /get:\n    get:\n      responses:\n        \"200\":\n          description: ok\n";
        let out = t.deploy("acme", "pets", 1, "auto-deploy", "{}", Some(yaml));
        let req = handle.join().unwrap();
        assert!(out.ok, "{}", out.detail);
        // the JSON spec is a string inside spec_json, so its quotes arrive escaped
        assert!(req.contains("\\\"openapi\\\":\\\"3.0.3\\\""), "{req}");
        assert!(
            !req.contains("openapi: 3.0.3"),
            "the YAML must not be sent raw: {req}"
        );
    }

    #[test]
    fn a_tenant_cannot_break_out_of_its_query_parameter() {
        assert_eq!(encode_query("acme"), "acme");
        assert_eq!(encode_query("a b"), "a%20b");
        assert_eq!(encode_query("acme&tenant_id=other"), "acme%26tenant_id%3Dother");
    }

    /// The target is chosen from the environment and describes itself. One test, so the
    /// process-wide variables are set and cleared in one place.
    #[test]
    fn the_deploy_target_is_chosen_from_the_environment() {
        // SAFETY: no other test in this crate reads these variables.
        unsafe {
            std::env::remove_var("IRONSTONE_GATEWAY_DEPLOY_URL");
            std::env::remove_var("IRONSTONE_GATEWAY_ADMIN_TOKEN");
            // The admin API URL is a second source for the target (it becomes the OpenAPI ingest
            // URL), so it must be cleared here or the "nothing set" case below would see it.
            std::env::remove_var("IRONSTONE_ADMIN_API_URL");
            std::env::set_var("IRONSTONE_DEPLOY_DIR", "/tmp/ironstone-deploy-test");
        }
        let file = Target::from_env();
        assert_eq!(file.describe(), "file /tmp/ironstone-deploy-test");

        // With only the admin API URL set (as on .196), the target is the gateway's OpenAPI
        // ingest over that same mTLS base — never a plain 8080.
        unsafe {
            std::env::set_var("IRONSTONE_ADMIN_API_URL", "https://127.0.0.1:9543");
        }
        let derived = Target::from_env();
        assert_eq!(
            derived.describe(),
            "http https://127.0.0.1:9543/api/admin/openapi/import"
        );
        unsafe {
            std::env::remove_var("IRONSTONE_ADMIN_API_URL");
        }

        unsafe {
            std::env::set_var("IRONSTONE_GATEWAY_DEPLOY_URL", "http://127.0.0.1:8080/api/admin/provisioning/documents");
        }
        let http_no_token = Target::from_env();
        assert_eq!(http_no_token.describe(), "http http://127.0.0.1:8080/api/admin/provisioning/documents");

        unsafe {
            std::env::set_var("IRONSTONE_GATEWAY_ADMIN_TOKEN", "tok");
        }
        let http = Target::from_env();
        assert_eq!(http.describe(), "http http://127.0.0.1:8080/api/admin/provisioning/documents");
        assert!(
            matches!(&http, Target::Http { url, token: Some(t) }
                if url == "http://127.0.0.1:8080/api/admin/provisioning/documents" && t == "tok"),
            "expected the HTTP target with a token, got {http:?}"
        );

        // An empty URL or a whitespace-only dir falls back to the file target with the default.
        unsafe {
            std::env::set_var("IRONSTONE_GATEWAY_DEPLOY_URL", "   ");
            std::env::remove_var("IRONSTONE_DEPLOY_DIR");
        }
        let default_file = Target::from_env();
        assert_eq!(default_file.describe(), "file data/deploy");

        unsafe {
            std::env::remove_var("IRONSTONE_GATEWAY_DEPLOY_URL");
            std::env::remove_var("IRONSTONE_GATEWAY_ADMIN_TOKEN");
            std::env::remove_var("IRONSTONE_DEPLOY_DIR");
        }
    }

    #[test]
    fn a_failed_file_deploy_and_an_unopenable_history_are_recorded_not_raised() {
        // a regular file where the tenant directory should be: create_dir_all fails
        let dir = std::env::temp_dir().join(format!("dashboard-release-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("acme"), "not a directory").unwrap();
        let t = Target::File { dir: dir.clone() };
        let out = t.deploy("acme", "pets", 1, "first deploy", "{}", None);
        assert!(!out.ok, "{}", out.detail);
        assert!(out.http_status.is_none());
        assert!(out.gateway_ref.is_none());
        assert!(out.detail.starts_with("create "), "{}", out.detail);

        // a directory where history.jsonl should be: the version and current files write, then
        // the history append cannot open
        let dir2 = std::env::temp_dir().join(format!("dashboard-release-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        std::fs::create_dir_all(dir2.join("acme").join("pets").join("history.jsonl")).unwrap();
        let t2 = Target::File { dir: dir2.clone() };
        let out2 = t2.deploy("acme", "pets", 1, "first deploy", "{}", None);
        assert!(!out2.ok, "{}", out2.detail);
        assert!(out2.detail.starts_with("open history: "), "{}", out2.detail);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn the_diff_shows_null_and_non_string_values_and_skips_unchanged_routes() {
        let before = json!({"api": {"title": "A", "version": "1"}, "routes": [
            {"id": "GET:/a", "method": "GET", "path": "/a", "summary": "one", "policies": {}},
            {"id": "GET:/b", "method": "GET", "path": "/b", "policies": {}},
            {"method": "GET", "path": "/no-id"}
        ]});
        let after = json!({"api": {"title": null, "version": [1, 2]}, "routes": [
            {"id": "GET:/a", "method": "GET", "path": "/a", "summary": null, "policies": {}},
            {"id": "GET:/b", "method": "GET", "path": "/b", "policies": {}},
            {"method": "GET", "path": "/no-id"}
        ]});
        let d = diff_documents(&before, &after);
        assert!(d.iter().any(|l| l.contains("api.title") && l.contains("(null)")), "{d:?}");
        assert!(d.iter().any(|l| l.contains("api.version") && l.contains("[1,2]")), "{d:?}");
        assert!(d.iter().any(|l| l == "~ GET:/a: summary"), "{d:?}");
        // the unchanged route with the same policies contributes nothing
        assert!(!d.iter().any(|l| l.contains("GET:/b")), "{d:?}");
        // a document with no `routes` array at all diffs as no routes
        assert!(diff_documents(&json!({"api": {}}), &json!({"api": {}})).is_empty());
    }

    #[test]
    fn the_http_target_takes_the_release_id_from_whichever_key_the_gateway_answers_with() {
        for (body, want) in [
            ("{\"release_id\":\"rel-8\"}", Some("rel-8")),
            ("{\"version\":\"9\"}", Some("9")),
            ("not json", None),
        ] {
            let (port, handle) = fake_gateway(http_reply("200 OK", body));
            let t = Target::Http { url: format!("http://127.0.0.1:{port}/d"), token: None };
            let out = t.deploy("acme", "pets", 5, "first deploy", "{}", None);
            let req = handle.join().expect("gateway");
            assert!(out.ok, "{}", out.detail);
            assert_eq!(out.gateway_ref.as_deref(), want, "body {body} — req {req}");
        }
    }

    #[test]
    fn the_http_target_reports_resolve_connect_and_read_failures_without_panicking() {
        // a host that cannot resolve
        let t = Target::Http { url: "http://no-such-host.invalid/d".into(), token: None };
        let out = t.deploy("acme", "pets", 1, "first deploy", "{}", None);
        assert!(!out.ok, "{}", out.detail);
        assert!(out.detail.starts_with("cannot resolve "), "{}", out.detail);
        assert!(out.detail.contains("no-such-host.invalid"), "{}", out.detail);

        // a port that was just bound and dropped: connection refused
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            l.local_addr().unwrap().port()
        };
        let t = Target::Http { url: format!("http://127.0.0.1:{port}/d"), token: None };
        let out = t.deploy("acme", "pets", 1, "first deploy", "{}", None);
        assert!(!out.ok, "{}", out.detail);
        assert!(out.detail.starts_with("connect "), "{}", out.detail);

        // a gateway that resets the connection instead of answering: closing a socket with the
        // request unread in its receive buffer makes the kernel send RST
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let rport = listener.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (s, _) = listener.accept().expect("accept");
            std::thread::sleep(Duration::from_millis(150));
            drop(s);
        });
        let t = Target::Http { url: format!("http://127.0.0.1:{rport}/d"), token: None };
        let out = t.deploy("acme", "pets", 1, "first deploy", "{}", None);
        h.join().expect("reset thread");
        assert!(!out.ok, "{}", out.detail);
        assert!(out.detail.starts_with("read: "), "{}", out.detail);
    }

    #[test]
    fn a_reset_socket_fails_the_write_with_the_reason_recorded() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = listener.accept().expect("accept");
            // Closing with unread bytes in the receive buffer sends RST; "probe" puts one there.
            std::thread::sleep(Duration::from_millis(150));
            drop(s);
        });
        let mut stream = std::net::TcpStream::connect(addr).expect("connect");
        stream.write_all(b"probe").unwrap();
        stream.flush().unwrap();
        h.join().expect("reset thread");
        std::thread::sleep(Duration::from_millis(100));
        let err = write_request(&mut stream, "/d", "127.0.0.1", "{}", &[]).unwrap_err();
        assert!(err.starts_with("write: "), "{err}");
    }

    #[test]
    fn the_http_reply_parser_and_url_helpers_are_pure() {
        assert_eq!(
            parse_reply("HTTP/1.1 201 Created\r\n\r\n{\"x\":1}"),
            Ok((201, "{\"x\":1}".to_string()))
        );
        assert_eq!(
            parse_reply("HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n"),
            Ok((500, String::new()))
        );
        let err = parse_reply("no terminator and no status").unwrap_err();
        assert!(err.starts_with("no HTTP status in the reply: no terminator"), "{err}");
        let err = parse_reply("HTTP/1.1 notanumber\r\n\r\n").unwrap_err();
        assert!(err.contains("no HTTP status"), "{err}");
        assert_eq!(split_host_and_path("gw:8080/api/x"), ("gw:8080", "/api/x"));
        assert_eq!(split_host_and_path("gw"), ("gw", "/"));
        assert_eq!(host_port_or_default("gw"), "gw:80");
        assert_eq!(host_port_or_default("gw:8080"), "gw:8080");
    }

    #[test]
    fn the_fake_gateway_stops_on_eof_and_reads_a_split_body() {
        // EOF: a client that connects and says nothing
        let (port, handle) = fake_gateway(http_reply("200 OK", "{}"));
        drop(std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect"));
        assert_eq!(handle.join().expect("gateway"), "");

        // a body in two pieces: the loop must go round again before it replies
        let (port, handle) = fake_gateway(http_reply("200 OK", "{}"));
        let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        sock.write_all(b"POST /d HTTP/1.1\r\nContent-Length: 5\r\n\r\nab").unwrap();
        sock.flush().unwrap();
        std::thread::sleep(Duration::from_millis(80));
        sock.write_all(b"cde").unwrap();
        sock.flush().unwrap();
        let seen = handle.join().expect("gateway");
        assert!(seen.ends_with("abcde"), "{seen:?}");
    }

    #[test]
    fn a_policy_added_to_a_route_that_had_none_reads_as_none_to_the_value() {
        let old = serde_json::json!({
            "api": {"title": "Pets", "version": "1"},
            "routes": [{"id": "r1", "method": "GET", "path": "/pets", "upstream_path": "/pets"}]
        });
        let new = serde_json::json!({
            "api": {"title": "Pets", "version": "1"},
            "routes": [{"id": "r1", "method": "GET", "path": "/pets", "upstream_path": "/pets",
                        "policies": {"rate_limit": {"limit": 10}}}]
        });
        let lines = diff_documents(&old, &new);
        assert!(lines.iter().any(|l| l.contains("r1")), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains("policy rate_limit: (none) ->")),
            "a policy missing from the old document is shown as (none): {lines:?}"
        );
    }
}
