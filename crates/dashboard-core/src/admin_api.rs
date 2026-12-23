//! Loopback HTTP client for the gateway admin API (`/api/admin/*`).
//!
//! The dashboard renders the identity pages on the server and reads the admin API over loopback.
//! The admin JWT is held here, in `AppState`, and never sent to the browser: the browser holds the
//! dashboard's own `iron_dash_session` cookie.
//!
//! No new crate: this is the same raw `std::net::TcpStream` client shape as `release.rs`. TLS is
//! terminated in front of the admin API (the target is loopback), so `https://` is refused by name
//! rather than silently downgraded.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

pub const DEFAULT_ADMIN_API_URL: &str = "http://127.0.0.1:8080";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    Config(String),
    Transport(String),
    Http { status: u16, body: String },
    Parse(String),
}

impl AdminError {
    pub fn is_transport(&self) -> bool {
        matches!(self, AdminError::Transport(_))
    }

    pub fn is_config(&self) -> bool {
        matches!(self, AdminError::Config(_))
    }
}

impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminError::Config(m) => write!(f, "{m}"),
            AdminError::Transport(m) => write!(f, "{m}"),
            AdminError::Http { status, body } => {
                let snippet: String = body.chars().take(240).collect();
                write!(f, "admin API returned HTTP {status}: {snippet}")
            }
            AdminError::Parse(m) => write!(f, "admin API returned unreadable JSON: {m}"),
        }
    }
}

impl std::error::Error for AdminError {}

// ----------------------------------------------------------------- data ----

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OidcClient {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub client_name: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SamlSp {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub entity_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub acs_url: String,
    #[serde(default)]
    pub acs_binding: String,
    #[serde(default)]
    pub name_id_format: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SamlIdp {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub entity_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub sso_url: String,
    #[serde(default)]
    pub sso_binding: String,
    #[serde(default)]
    pub name_id_format: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AttributeMap {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub mappings: Vec<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BridgeRoute {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub source_protocol: String,
    #[serde(default)]
    pub target_protocol: String,
    #[serde(default)]
    pub source_id: String,
    #[serde(default)]
    pub target_id: String,
    #[serde(default)]
    pub attribute_map_id: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub is_draft: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Session {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub correlation_id: String,
    #[serde(default)]
    pub source_protocol: String,
    #[serde(default)]
    pub target_protocol: String,
    #[serde(default)]
    pub source_user: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub is_active: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct IdpHealth {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub entity_id: String,
    #[serde(default)]
    pub sso_url: String,
    #[serde(default)]
    pub binding: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub error_count: u64,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub avg_latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthRatePoint {
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub requests_per_sec: f64,
    #[serde(default)]
    pub success_rate: f64,
    #[serde(default)]
    pub error_rate: f64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BridgeTraffic {
    #[serde(default)]
    pub saml_to_oidc: f64,
    #[serde(default)]
    pub oidc_to_saml: f64,
    #[serde(default)]
    pub wsfed_to_oidc: f64,
    #[serde(default)]
    pub oidc_to_wsfed: f64,
    #[serde(default)]
    pub total: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AdminList<T> {
    pub items: Vec<T>,
    pub total: usize,
}

impl<T> AdminList<T> {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

// ---------------------------------------------------------------- client ----

#[derive(Debug)]
pub struct AdminApi {
    base_url: String,
    static_token: Option<String>,
    email: Option<String>,
    password: Option<String>,
    cached_token: Mutex<Option<String>>,
    timeout: Duration,
}

impl AdminApi {
    pub fn new(
        base_url: impl Into<String>,
        token: Option<String>,
        email: Option<String>,
        password: Option<String>,
    ) -> Self {
        let base_url = base_url.into().trim().trim_end_matches('/').to_string();
        Self {
            base_url,
            static_token: token.filter(|t| !t.trim().is_empty()),
            email: email.filter(|e| !e.trim().is_empty()),
            password: password.filter(|p| !p.is_empty()),
            cached_token: Mutex::new(None),
            timeout: Duration::from_secs(3),
        }
    }

    /// `IRONSTONE_ADMIN_API_URL` (default `http://127.0.0.1:8080`) and either
    /// `IRONSTONE_ADMIN_TOKEN` or `IRONSTONE_ADMIN_EMAIL` / `IRONSTONE_ADMIN_PASSWORD`.
    pub fn from_env() -> Self {
        let base_url = std::env::var("IRONSTONE_ADMIN_API_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_ADMIN_API_URL.to_string());
        let token = std::env::var("IRONSTONE_ADMIN_TOKEN")
            .ok()
            .filter(|t| !t.trim().is_empty());
        let email = std::env::var("IRONSTONE_ADMIN_EMAIL")
            .ok()
            .filter(|e| !e.trim().is_empty());
        let password = std::env::var("IRONSTONE_ADMIN_PASSWORD")
            .ok()
            .filter(|p| !p.is_empty());
        Self::new(base_url, token, email, password)
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// A description for logs and the error hint. Never includes the token or password.
    pub fn describe(&self) -> String {
        let auth = if self.static_token.is_some() {
            "static token"
        } else if self.email.is_some() && self.password.is_some() {
            "login credentials"
        } else {
            "no credentials"
        };
        format!("{} ({auth})", self.base_url)
    }

    /// The admin API URL for a path, joining exactly one slash.
    pub fn url(&self, path: &str) -> String {
        let base = self.base_url.trim_end_matches('/');
        if path.starts_with('/') {
            format!("{base}{path}")
        } else {
            format!("{base}/{path}")
        }
    }

    fn access_token(&self) -> Result<String, AdminError> {
        if let Some(token) = &self.static_token {
            return Ok(token.clone());
        }
        {
            let cached = self
                .cached_token
                .lock()
                .map_err(|_| AdminError::Config("admin API token cache poisoned".to_string()))?;
            if let Some(token) = &*cached {
                return Ok(token.clone());
            }
        }
        let (email, password) = match (&self.email, &self.password) {
            (Some(email), Some(password)) => (email.clone(), password.clone()),
            _ => {
                return Err(AdminError::Config(
                    "no admin API credentials configured: set IRONSTONE_ADMIN_TOKEN or IRONSTONE_ADMIN_EMAIL and IRONSTONE_ADMIN_PASSWORD"
                        .to_string(),
                ))
            }
        };
        let body = serde_json::json!({ "email": email, "password": password }).to_string();
        let (status, reply) = http_request(
            "POST",
            &self.url("/api/admin/login"),
            Some(&body),
            &[],
            self.timeout,
        )
        .map_err(AdminError::Transport)?;
        if !(200..300).contains(&status) {
            return Err(AdminError::Http { status, body: reply });
        }
        let value: Value = serde_json::from_str(&reply)
            .map_err(|e| AdminError::Parse(format!("login response: {e}")))?;
        let token = value
            .get("token")
            .and_then(|v| v.as_str())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| AdminError::Parse("login response has no token".to_string()))?
            .to_string();
        {
            let mut cached = self
                .cached_token
                .lock()
                .map_err(|_| AdminError::Config("admin API token cache poisoned".to_string()))?;
            *cached = Some(token.clone());
        }
        Ok(token)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        retry_auth: bool,
    ) -> Result<(u16, String), AdminError> {
        let token = self.access_token()?;
        let headers = [(
            "Authorization".to_string(),
            format!("Bearer {token}"),
        )];
        let (status, reply) = http_request(method, &self.url(path), body, &headers, self.timeout)
            .map_err(AdminError::Transport)?;
        if status == 401 && retry_auth && self.static_token.is_none() {
            // A login-minted JWT may have expired; mint a fresh one once, then retry.
            if let Ok(mut cached) = self.cached_token.lock() {
                *cached = None;
            }
            let token = self.access_token()?;
            let headers = [(
                "Authorization".to_string(),
                format!("Bearer {token}"),
            )];
            return http_request(method, &self.url(path), body, &headers, self.timeout)
                .map_err(AdminError::Transport);
        }
        Ok((status, reply))
    }

    fn get_json(&self, path: &str) -> Result<Value, AdminError> {
        let (status, body) = self.request("GET", path, None, true)?;
        if !(200..300).contains(&status) {
            return Err(AdminError::Http { status, body });
        }
        serde_json::from_str(&body).map_err(|e| AdminError::Parse(format!("{path}: {e}")))
    }

    fn list<T: DeserializeOwned>(&self, path: &str) -> Result<AdminList<T>, AdminError> {
        let value = self.get_json(path)?;
        list_from_value(value).map_err(|e| AdminError::Parse(format!("{path}: {e}")))
    }

    fn object<T: DeserializeOwned>(&self, path: &str) -> Result<T, AdminError> {
        let value = self.get_json(path)?;
        serde_json::from_value(value).map_err(|e| AdminError::Parse(format!("{path}: {e}")))
    }

    pub fn clients(&self) -> Result<AdminList<OidcClient>, AdminError> {
        self.list("/api/admin/identity/clients")
    }

    pub fn saml_sps(&self) -> Result<AdminList<SamlSp>, AdminError> {
        self.list("/api/admin/identity/saml/sps")
    }

    pub fn saml_idps(&self) -> Result<AdminList<SamlIdp>, AdminError> {
        self.list("/api/admin/identity/saml/idps")
    }

    pub fn attribute_maps(&self) -> Result<AdminList<AttributeMap>, AdminError> {
        self.list("/api/admin/identity/bridge/attribute-maps")
    }

    pub fn bridge_routes(&self) -> Result<AdminList<BridgeRoute>, AdminError> {
        self.list("/api/admin/identity/bridge/routes")
    }

    pub fn sessions(&self) -> Result<AdminList<Session>, AdminError> {
        self.list("/api/admin/identity/sessions")
    }

    pub fn idp_health(&self) -> Result<AdminList<IdpHealth>, AdminError> {
        self.list("/api/admin/monitoring/idp-health")
    }

    pub fn auth_rate(&self) -> Result<AdminList<AuthRatePoint>, AdminError> {
        self.list("/api/admin/monitoring/auth-rate")
    }

    pub fn bridge_traffic(&self) -> Result<BridgeTraffic, AdminError> {
        self.object("/api/admin/monitoring/bridge-traffic")
    }
}

fn list_from_value<T: DeserializeOwned>(value: Value) -> Result<AdminList<T>, String> {
    match value {
        Value::Array(items) => {
            let total = items.len();
            let items: Vec<T> =
                serde_json::from_value(Value::Array(items)).map_err(|e| e.to_string())?;
            Ok(AdminList { items, total })
        }
        Value::Object(mut obj) => {
            let total = obj
                .get("total")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);
            let data = obj.remove("data").unwrap_or(Value::Array(Vec::new()));
            let items: Vec<T> = serde_json::from_value(data).map_err(|e| e.to_string())?;
            Ok(AdminList {
                total: total.unwrap_or(items.len()),
                items,
            })
        }
        _ => Err("expected a JSON array or an object with a `data` array".to_string()),
    }
}

// -------------------------------------------------------------- transport ----

/// A minimal HTTP/1.1 GET or POST over `std::net::TcpStream`.
///
/// Deliberately not a general client: the dashboard talks to one loopback admin API address.
/// `https://` is refused by name rather than silently downgraded.
fn http_request(
    method: &str,
    url: &str,
    body: Option<&str>,
    headers: &[(String, String)],
    timeout: Duration,
) -> Result<(u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        if url.starts_with("https://") {
            "only http:// admin API targets are supported — terminate TLS in front of the admin API"
                .to_string()
        } else {
            "the admin API URL must start with http://".to_string()
        }
    })?;
    let (hostport, path) = split_host_and_path(rest);
    let addr_str = host_port_or_default(hostport);
    let addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {hostport}: {e}"))?
        .next()
        .expect("a successful `to_socket_addrs` yields at least one address");
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect {hostport}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    write_request(&mut stream, method, path, hostport, body, headers)?;
    read_reply(&mut stream)
}

fn split_host_and_path(rest: &str) -> (&str, &str) {
    match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    }
}

fn host_port_or_default(hostport: &str) -> String {
    if hostport.contains(':') {
        hostport.to_string()
    } else {
        format!("{hostport}:80")
    }
}

fn write_request(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    hostport: &str,
    body: Option<&str>,
    headers: &[(String, String)],
) -> Result<(), String> {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {hostport}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(body) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| match body {
            Some(body) => stream.write_all(body.as_bytes()),
            None => Ok(()),
        })
        .map_err(|e| format!("write: {e}"))
}

fn read_reply(stream: &mut TcpStream) -> Result<(u16, String), String> {
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|e| format!("read: {e}"))?;
    parse_reply(&String::from_utf8_lossy(&buf))
}

fn parse_reply(text: &str) -> Result<(u16, String), String> {
    let (head, body) = match text.find("\r\n\r\n") {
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
    Ok((status, body))
}

// ------------------------------------------------------------------ tests ----

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn reply(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// A loopback server that answers a fixed sequence of replies, one per connection, and hands
    /// back the request text of each.
    fn serve_sequence(replies: Vec<Vec<u8>>) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for reply in replies {
                let (mut sock, _) = listener.accept().expect("accept");
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = sock.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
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
                requests.push(String::from_utf8_lossy(&buf).to_string());
                let _ = sock.write_all(&reply);
                let _ = sock.flush();
            }
            requests
        });
        (port, handle)
    }

    fn dead_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().unwrap().port()
    }

    #[test]
    fn url_building_joins_the_base_and_path_with_one_slash() {
        let api = AdminApi::new("http://127.0.0.1:8080/", None, None, None);
        assert_eq!(
            api.url("/api/admin/identity/clients"),
            "http://127.0.0.1:8080/api/admin/identity/clients"
        );
        assert_eq!(
            api.url("api/admin/login"),
            "http://127.0.0.1:8080/api/admin/login"
        );
        assert_eq!(api.base_url(), "http://127.0.0.1:8080");
        assert_eq!(
            api.describe(),
            "http://127.0.0.1:8080 (no credentials)"
        );
        let with_token = AdminApi::new(
            "http://127.0.0.1:8080",
            Some("super-secret".to_string()),
            None,
            None,
        );
        let described = with_token.describe();
        assert!(described.contains("static token"), "{described}");
        assert!(!described.contains("super-secret"), "the token is not described");
    }

    #[test]
    fn url_helpers_split_host_path_and_default_the_port() {
        assert_eq!(split_host_and_path("127.0.0.1:8080/x/y"), ("127.0.0.1:8080", "/x/y"));
        assert_eq!(split_host_and_path("127.0.0.1:8080"), ("127.0.0.1:8080", "/"));
        assert_eq!(host_port_or_default("example.internal"), "example.internal:80");
        assert_eq!(host_port_or_default("127.0.0.1:8080"), "127.0.0.1:8080");
        assert_eq!(
            parse_reply("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}"),
            Ok((200, "{\"ok\":true}".to_string()))
        );
        let err = parse_reply("garbage without a status").unwrap_err();
        assert!(err.starts_with("no HTTP status in the reply:"), "{err}");
    }

    #[test]
    fn https_and_missing_scheme_are_refused_by_name() {
        let token = Some("tok".to_string());
        let api = AdminApi::new("https://gw.example/api", token.clone(), None, None);
        let err = api.clients().unwrap_err();
        assert!(err.is_transport(), "{err:?}");
        assert!(err.to_string().contains("only http://"), "{err}");

        let api = AdminApi::new("gw.example/api", token, None, None);
        let err = api.clients().unwrap_err();
        assert!(err.to_string().contains("http://"), "{err}");
    }

    #[test]
    fn no_credentials_is_a_clear_config_error() {
        let api = AdminApi::new("http://127.0.0.1:1", None, None, None);
        let err = api.clients().unwrap_err();
        assert!(err.is_config(), "{err:?}");
        assert!(err.to_string().contains("IRONSTONE_ADMIN_TOKEN"), "{err}");
        assert!(err.to_string().contains("IRONSTONE_ADMIN_EMAIL"), "{err}");
    }

    #[test]
    fn a_connection_failure_and_a_status_error_are_mapped_distinctly() {
        let port = dead_port();
        let api = AdminApi::new(
            format!("http://127.0.0.1:{port}"),
            Some("tok".to_string()),
            None,
            None,
        );
        let err = api.clients().unwrap_err();
        assert!(err.is_transport(), "{err:?}");
        assert!(err.to_string().starts_with("connect 127.0.0.1"), "{err}");

        let (port, handle) = serve_sequence(vec![reply("500 Internal Server Error", "{\"error\":\"boom\"}")]);
        let api = AdminApi::new(
            format!("http://127.0.0.1:{port}"),
            Some("tok".to_string()),
            None,
            None,
        );
        let err = api.clients().unwrap_err();
        let reqs = handle.join().expect("server");
        assert_eq!(reqs.len(), 1, "one GET reached the server");
        let req = &reqs[0];
        assert_eq!(
            err,
            AdminError::Http {
                status: 500,
                body: "{\"error\":\"boom\"}".to_string()
            }
        );
        assert!(err.to_string().contains("HTTP 500"), "{err}");
        assert!(err.to_string().contains("boom"), "{err}");
        assert!(req.starts_with("GET /api/admin/identity/clients HTTP/1.1"), "{req}");
        assert!(req.contains("Authorization: Bearer tok"), "{req}");
        assert!(req.contains("Accept: application/json"), "{req}");
    }

    #[test]
    fn unreadable_json_is_a_parse_error() {
        let (port, handle) = serve_sequence(vec![reply("200 OK", "not json")]);
        let api = AdminApi::new(
            format!("http://127.0.0.1:{port}"),
            Some("tok".to_string()),
            None,
            None,
        );
        let err = api.clients().unwrap_err();
        let _ = handle.join().expect("server");
        assert!(matches!(err, AdminError::Parse(_)), "{err:?}");
        assert!(err.to_string().contains("unreadable JSON"), "{err}");

        let (port, handle) = serve_sequence(vec![reply("200 OK", "\"a string, not a list\"")]);
        let api = AdminApi::new(
            format!("http://127.0.0.1:{port}"),
            Some("tok".to_string()),
            None,
            None,
        );
        let err = api.clients().unwrap_err();
        let _ = handle.join().expect("server");
        assert!(matches!(err, AdminError::Parse(_)), "{err:?}");
    }

    #[test]
    fn lists_accept_the_envelope_and_plain_arrays_and_default_missing_fields() {
        let envelope = r#"{"data":[{"id":"c-1","client_name":"Pet Portal"}],"total":7,"offset":0,"limit":100}"#;
        let health = r#"[{"name":"Corp IdP","status":"healthy","avg_latency_ms":12.5}]"#;
        let traffic = r#"{"total":3}"#;
        let (port, handle) = serve_sequence(vec![
            reply("200 OK", envelope),
            reply("200 OK", health),
            reply("200 OK", traffic),
        ]);
        let api = AdminApi::new(
            format!("http://127.0.0.1:{port}"),
            Some("tok".to_string()),
            None,
            None,
        );
        let clients = api.clients().expect("clients");
        assert_eq!(clients.total, 7);
        assert_eq!(clients.items.len(), 1);
        assert_eq!(clients.items[0].id, "c-1");
        assert_eq!(clients.items[0].client_name, "Pet Portal");
        assert!(clients.items[0].redirect_uris.is_empty());
        assert!(clients.items[0].grant_types.is_empty());
        assert!(!clients.items[0].enabled, "a missing bool defaults to false");

        let health = api.idp_health().expect("health");
        assert_eq!(health.total, 1, "a plain array uses its own length as total");
        assert_eq!(health.items[0].name, "Corp IdP");
        assert_eq!(health.items[0].avg_latency_ms, Some(12.5));
        assert!(health.items[0].last_seen.is_none());

        let traffic = api.bridge_traffic().expect("traffic");
        assert_eq!(traffic.total, 3.0);
        assert_eq!(traffic.saml_to_oidc, 0.0);
        let reqs = handle.join().expect("server");
        assert_eq!(reqs.len(), 3);
        assert!(reqs[1].starts_with("GET /api/admin/monitoring/idp-health HTTP/1.1"));
        assert!(reqs[2].starts_with("GET /api/admin/monitoring/bridge-traffic HTTP/1.1"));
    }

    #[test]
    fn login_mints_a_token_once_and_sends_it_as_a_bearer() {
        let (port, handle) = serve_sequence(vec![
            reply("200 OK", r#"{"token":"jwt-1","admin_id":"admin-001"}"#),
            reply("200 OK", r#"{"data":[],"total":0}"#),
            reply("200 OK", r#"{"data":[],"total":0}"#),
        ]);
        let api = AdminApi::new(
            format!("http://127.0.0.1:{port}"),
            None,
            Some("admin@localhost".to_string()),
            Some("ironstone".to_string()),
        );
        assert!(api.clients().expect("first read").is_empty());
        assert!(api.clients().expect("second read").is_empty());
        let reqs = handle.join().expect("server");
        assert_eq!(reqs.len(), 3, "two reads and one login: {reqs:?}");
        assert!(reqs[0].starts_with("POST /api/admin/login HTTP/1.1"), "{}", reqs[0]);
        assert!(reqs[0].contains("\"email\":\"admin@localhost\""), "{}", reqs[0]);
        assert!(reqs[0].contains("\"password\":\"ironstone\""), "{}", reqs[0]);
        assert!(reqs[1].starts_with("GET /api/admin/identity/clients HTTP/1.1"), "{}", reqs[1]);
        assert!(reqs[1].contains("Authorization: Bearer jwt-1"), "{}", reqs[1]);
        assert!(reqs[2].contains("Authorization: Bearer jwt-1"), "{}", reqs[2]);
    }

    #[test]
    fn an_expired_login_token_is_reminted_once_on_401() {
        let (port, handle) = serve_sequence(vec![
            reply("200 OK", r#"{"token":"jwt-old"}"#),
            reply("401 Unauthorized", r#"{"error":"expired"}"#),
            reply("200 OK", r#"{"token":"jwt-new"}"#),
            reply("200 OK", r#"{"data":[],"total":0}"#),
        ]);
        let api = AdminApi::new(
            format!("http://127.0.0.1:{port}"),
            None,
            Some("admin@localhost".to_string()),
            Some("ironstone".to_string()),
        );
        assert!(api.clients().expect("read after re-login").is_empty());
        let reqs = handle.join().expect("server");
        assert_eq!(reqs.len(), 4, "{reqs:?}");
        assert!(reqs[0].starts_with("POST /api/admin/login HTTP/1.1"));
        assert!(reqs[1].contains("Authorization: Bearer jwt-old"));
        assert!(reqs[2].starts_with("POST /api/admin/login HTTP/1.1"));
        assert!(reqs[3].contains("Authorization: Bearer jwt-new"));
    }

    #[test]
    fn a_login_without_a_token_is_a_parse_error() {
        let (port, handle) = serve_sequence(vec![reply("200 OK", r#"{"admin_id":"admin-001"}"#)]);
        let api = AdminApi::new(
            format!("http://127.0.0.1:{port}"),
            None,
            Some("admin@localhost".to_string()),
            Some("ironstone".to_string()),
        );
        let err = api.clients().unwrap_err();
        let _ = handle.join().expect("server");
        assert!(matches!(err, AdminError::Parse(_)), "{err:?}");
        assert!(err.to_string().contains("no token"), "{err}");
    }

    #[test]
    fn the_environment_selects_the_url_and_either_auth_shape() {
        // SAFETY: no other test in this crate reads these variables.
        unsafe {
            std::env::set_var("IRONSTONE_ADMIN_API_URL", "http://127.0.0.1:8080/");
            std::env::remove_var("IRONSTONE_ADMIN_TOKEN");
            std::env::remove_var("IRONSTONE_ADMIN_EMAIL");
            std::env::remove_var("IRONSTONE_ADMIN_PASSWORD");
        }
        let none = AdminApi::from_env();
        assert_eq!(none.base_url(), "http://127.0.0.1:8080");
        assert!(none.describe().ends_with("(no credentials)"));

        unsafe {
            std::env::set_var("IRONSTONE_ADMIN_TOKEN", "secret-token");
            std::env::set_var("IRONSTONE_ADMIN_EMAIL", "admin@localhost");
            std::env::set_var("IRONSTONE_ADMIN_PASSWORD", "ironstone");
        }
        let with_token = AdminApi::from_env();
        assert!(with_token.describe().ends_with("(static token)"));
        assert!(!with_token.describe().contains("secret-token"));

        unsafe {
            std::env::remove_var("IRONSTONE_ADMIN_TOKEN");
        }
        let with_login = AdminApi::from_env();
        assert!(with_login.describe().ends_with("(login credentials)"));

        unsafe {
            std::env::set_var("IRONSTONE_ADMIN_API_URL", "http://127.0.0.1:9999");
            std::env::remove_var("IRONSTONE_ADMIN_EMAIL");
            std::env::remove_var("IRONSTONE_ADMIN_PASSWORD");
        }
        let custom = AdminApi::from_env();
        assert_eq!(custom.base_url(), "http://127.0.0.1:9999");
        assert!(custom.describe().ends_with("(no credentials)"));
    }
}
