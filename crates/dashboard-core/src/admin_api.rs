//! Loopback HTTP(S) client for the gateway admin API (`/api/admin/*`).
//!
//! The dashboard renders the identity pages on the server and reads the admin API over loopback.
//! The admin JWT is held here, in `AppState`, and never sent to the browser: the browser holds the
//! dashboard's own `iron_dash_session` cookie.
//!
//! The request is still the hand-written HTTP/1.1 request/response shape of `release.rs`, over a
//! `std::net::TcpStream`. `http://` targets use the stream directly. `https://` is spoken only
//! when the mTLS material is configured — `IRONSTONE_ADMIN_API_CA`,
//! `IRONSTONE_ADMIN_API_CLIENT_CERT`, `IRONSTONE_ADMIN_API_CLIENT_KEY` — in which case the stream
//! is wrapped in a rustls `StreamOwned` whose trust anchor is that CA *only* (a private CA; the
//! webpki public roots are never added) and whose client certificate is the one in the other two
//! variables. Without that material `https://` is refused by name, never silently downgraded to
//! plain HTTP.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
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

// ------------------------------------------------------------------- tls ----

/// The three variables that make an `https://` admin API target reachable. They are set together
/// or not at all; each value is a PEM file path.
pub const ENV_ADMIN_API_CA: &str = "IRONSTONE_ADMIN_API_CA";
pub const ENV_ADMIN_API_CLIENT_CERT: &str = "IRONSTONE_ADMIN_API_CLIENT_CERT";
pub const ENV_ADMIN_API_CLIENT_KEY: &str = "IRONSTONE_ADMIN_API_CLIENT_KEY";

/// The PEM file paths for the dashboard → nginx mTLS hop: the internal CA that issued the
/// nginx terminator's certificate, and the dashboard's own client certificate and key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminTlsPaths {
    pub ca: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
}

impl AdminTlsPaths {
    /// Build from the three optional values. All three absent (or blank) means "no TLS material";
    /// a partial set is an error, because an `https://` target must never silently fall back to
    /// plain HTTP.
    pub fn from_values(
        ca: Option<String>,
        client_cert: Option<String>,
        client_key: Option<String>,
    ) -> Result<Option<Self>, String> {
        let clean = |v: Option<String>| {
            v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
        };
        let (ca, client_cert, client_key) = (clean(ca), clean(client_cert), clean(client_key));
        let mut missing = Vec::new();
        if ca.is_none() {
            missing.push(ENV_ADMIN_API_CA);
        }
        if client_cert.is_none() {
            missing.push(ENV_ADMIN_API_CLIENT_CERT);
        }
        if client_key.is_none() {
            missing.push(ENV_ADMIN_API_CLIENT_KEY);
        }
        if missing.len() == 3 {
            return Ok(None);
        }
        if !missing.is_empty() {
            return Err(format!(
                "IRONSTONE_ADMIN_API_CA, IRONSTONE_ADMIN_API_CLIENT_CERT and IRONSTONE_ADMIN_API_CLIENT_KEY must be set together (missing: {})",
                missing.join(", ")
            ));
        }
        Ok(Some(Self {
            ca: PathBuf::from(ca.expect("checked above")),
            client_cert: PathBuf::from(client_cert.expect("checked above")),
            client_key: PathBuf::from(client_key.expect("checked above")),
        }))
    }

    /// `IRONSTONE_ADMIN_API_CA`, `IRONSTONE_ADMIN_API_CLIENT_CERT`, `IRONSTONE_ADMIN_API_CLIENT_KEY`.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// The testable form of [`Self::from_env`]: the lookup is a closure, so a unit test can
    /// exercise all three shapes without mutating the process environment.
    pub fn from_lookup<F>(lookup: F) -> Result<Option<Self>, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_values(
            lookup(ENV_ADMIN_API_CA),
            lookup(ENV_ADMIN_API_CLIENT_CERT),
            lookup(ENV_ADMIN_API_CLIENT_KEY),
        )
    }
}

/// Whether this client has the material to speak TLS to the admin API.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AdminTls {
    /// No `IRONSTONE_ADMIN_API_*` material: `http://` only, `https://` refused by name.
    Off,
    /// All three paths are set.
    On(AdminTlsPaths),
    /// Some of the three are set: an `https://` request fails with this message and is never
    /// downgraded to plain HTTP.
    Invalid(String),
}

impl AdminTls {
    fn from_env() -> Self {
        match AdminTlsPaths::from_env() {
            Ok(None) => AdminTls::Off,
            Ok(Some(paths)) => AdminTls::On(paths),
            Err(e) => AdminTls::Invalid(e),
        }
    }
}

/// The aws-lc-rs crypto provider shared by both hops of the mTLS topology (this client and the
/// dashboard's own TLS listener). The hybrid post-quantum key exchange `X25519MLKEM768` is put at
/// the front of the group list explicitly, so a change to the crate's defaults cannot quietly drop
/// it from a hop.
pub fn mtls_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let pq = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
    if !provider.kx_groups.iter().any(|g| g.name() == pq.name()) {
        provider.kx_groups.insert(0, pq);
    }
    let provider = Arc::new(provider);
    // Also the process-wide default, for any rustls helper that does not take a provider argument.
    // A second call is harmless: `install_default` returns the existing provider as `Err`.
    let _ = provider.as_ref().clone().install_default();
    provider
}

/// The rustls client configuration for the dashboard → nginx admin-API hop:
/// trust anchor = the CA in `paths.ca` **only** (no webpki roots — this is a private CA), client
/// authentication from the certificate and key in the other two variables, ALPN `http/1.1`, and
/// the aws-lc-rs provider (so `X25519MLKEM768` is offered on both hops).
pub fn build_client_config(paths: &AdminTlsPaths) -> Result<Arc<ClientConfig>, String> {
    let provider = mtls_crypto_provider();
    let ca_certs = load_certs(&paths.ca, ENV_ADMIN_API_CA)?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(|e| {
            format!(
                "{ENV_ADMIN_API_CA} ({}): not a usable CA certificate: {e}",
                paths.ca.display()
            )
        })?;
    }
    let client_certs = load_certs(&paths.client_cert, ENV_ADMIN_API_CLIENT_CERT)?;
    let key_bytes = std::fs::read(&paths.client_key)
        .map_err(|e| format!("{ENV_ADMIN_API_CLIENT_KEY} ({}): {e}", paths.client_key.display()))?;
    let key = rustls_pemfile::private_key(&mut key_bytes.as_slice())
        .map_err(|e| {
            format!(
                "{ENV_ADMIN_API_CLIENT_KEY} ({}): {e}",
                paths.client_key.display()
            )
        })?
        .ok_or_else(|| {
            format!(
                "{ENV_ADMIN_API_CLIENT_KEY} ({}): no PRIVATE KEY block",
                paths.client_key.display()
            )
        })?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("tls client configuration: {e}"))?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, key)
        .map_err(|e| {
            format!(
                "{ENV_ADMIN_API_CLIENT_CERT} / {ENV_ADMIN_API_CLIENT_KEY}: {e}"
            )
        })?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn load_certs(path: &Path, env_name: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("{env_name} ({}): {e}", path.display()))?;
    let certs = rustls_pemfile::certs(&mut bytes.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{env_name} ({}): {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "{env_name} ({}): no CERTIFICATE block",
            path.display()
        ));
    }
    Ok(certs)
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
    /// How to reach an `https://` base URL. `Off` refuses `https://` by name.
    tls: AdminTls,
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
            tls: AdminTls::Off,
        }
    }

    /// Attach (or remove) the client-certificate material for an `https://` base URL.
    pub fn with_tls(mut self, tls: Option<AdminTlsPaths>) -> Self {
        self.tls = match tls {
            Some(paths) => AdminTls::On(paths),
            None => AdminTls::Off,
        };
        self
    }

    /// `IRONSTONE_ADMIN_API_URL` (default `http://127.0.0.1:8080`), either
    /// `IRONSTONE_ADMIN_TOKEN` or `IRONSTONE_ADMIN_EMAIL` / `IRONSTONE_ADMIN_PASSWORD`, and the
    /// mTLS material for an `https://` target (`IRONSTONE_ADMIN_API_CA`,
    /// `IRONSTONE_ADMIN_API_CLIENT_CERT`, `IRONSTONE_ADMIN_API_CLIENT_KEY`).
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
        let mut api = Self::new(base_url, token, email, password);
        api.tls = AdminTls::from_env();
        api
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// A description for logs and the error hint. Never includes the token, the password or any
    /// key path; it does say whether an `https://` target is over mTLS.
    pub fn describe(&self) -> String {
        let auth = if self.static_token.is_some() {
            "static token"
        } else if self.email.is_some() && self.password.is_some() {
            "login credentials"
        } else {
            "no credentials"
        };
        let transport = match (&self.tls, self.base_url.starts_with("https://")) {
            (_, false) => "",
            (AdminTls::On(_), true) => "; https over mTLS (client certificate)",
            (AdminTls::Off, true) => "; https with no TLS material (refused)",
            (AdminTls::Invalid(_), true) => "; https with an incomplete TLS configuration (refused)",
        };
        format!("{} ({auth}{transport})", self.base_url)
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
            &self.tls,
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
        let (status, reply) =
            http_request(method, &self.url(path), body, &headers, self.timeout, &self.tls)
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
            return http_request(method, &self.url(path), body, &headers, self.timeout, &self.tls)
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

/// A minimal HTTP/1.1 GET or POST over `std::net::TcpStream` (or over that stream wrapped in
/// rustls when the target is `https://` and the mTLS material is configured).
///
/// Deliberately not a general client: the dashboard talks to one loopback admin API address.
/// An `https://` target with no TLS material is refused by name rather than silently downgraded.
fn http_request(
    method: &str,
    url: &str,
    body: Option<&str>,
    headers: &[(String, String)],
    timeout: Duration,
    tls: &AdminTls,
) -> Result<(u16, String), String> {
    let (https, rest) = if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else {
        return Err("the admin API URL must start with http://".to_string());
    };
    // Decide how to speak TLS *before* touching the network: a missing or incomplete
    // configuration is an error in its own right, and never a fallback to plain HTTP.
    let tls_paths = if https {
        match tls {
            AdminTls::On(paths) => Some(paths),
            AdminTls::Off => {
                return Err(
                    "only http:// admin API targets are supported — terminate TLS in front of the admin API"
                        .to_string(),
                )
            }
            AdminTls::Invalid(e) => {
                return Err(format!("admin API TLS configuration is incomplete: {e}"))
            }
        }
    } else {
        None
    };
    let tls_config = match tls_paths {
        Some(paths) => Some(build_client_config(paths)?),
        None => None,
    };
    let (hostport, path) = split_host_and_path(rest);
    let addr_str = host_port_or_default_for(hostport, if https { 443 } else { 80 });
    let addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {hostport}: {e}"))?
        .next()
        .expect("a successful `to_socket_addrs` yields at least one address");
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect {hostport}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    match tls_config {
        Some(config) => {
            let host = host_without_port(hostport);
            let server_name = ServerName::try_from(host.to_string())
                .map_err(|e| format!("invalid TLS server name `{host}`: {e}"))?;
            let conn = ClientConnection::new(config, server_name)
                .map_err(|e| format!("tls client for {hostport}: {e}"))?;
            let mut stream = StreamOwned::new(conn, stream);
            // Run the handshake before writing the request, so a server that rejects the client
            // certificate (or a certificate that does not verify) is reported as a handshake
            // failure rather than as an empty or garbled reply.
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(|e| format!("tls handshake with {hostport}: {e}"))?;
            write_request(&mut stream, method, path, hostport, body, headers)?;
            read_reply(&mut stream)
        }
        None => {
            write_request(&mut stream, method, path, hostport, body, headers)?;
            read_reply(&mut stream)
        }
    }
}

/// One POST to an absolute URL, using the same transport as every other admin API call:
/// `https://` goes over the mTLS client certificate from `IRONSTONE_ADMIN_API_CA`,
/// `_CLIENT_CERT` and `_CLIENT_KEY`, and an `https://` target with no material is refused by
/// name rather than downgraded. The console's deploy target uses this so a delivery to the
/// gateway's admin API travels over the same certificate as its reads — never plain HTTP.
pub fn post_raw(
    url: &str,
    body: &str,
    headers: &[(String, String)],
) -> Result<(u16, String), String> {
    let tls = AdminTls::from_env();
    http_request(
        "POST",
        url,
        Some(body),
        headers,
        Duration::from_secs(5),
        &tls,
    )
}

fn split_host_and_path(rest: &str) -> (&str, &str) {
    match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    }
}

/// The plain-HTTP form, kept for the existing unit test; the request path uses
/// [`host_port_or_default_for`] with the scheme's default port.
#[cfg(test)]
fn host_port_or_default(hostport: &str) -> String {
    host_port_or_default_for(hostport, 80)
}

fn host_port_or_default_for(hostport: &str, default_port: u16) -> String {
    if hostport.contains(':') {
        hostport.to_string()
    } else {
        format!("{hostport}:{default_port}")
    }
}

/// `127.0.0.1:9443` → `127.0.0.1`; `example.internal` → `example.internal`;
/// `[::1]:9443` → `::1`. The result is the name a rustls `ServerName` is built from.
fn host_without_port(hostport: &str) -> &str {
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
    }
    match hostport.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => hostport,
    }
}

fn write_request<S: Write>(
    stream: &mut S,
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

fn read_reply<S: Read>(stream: &mut S) -> Result<(u16, String), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            // A TLS peer that closes without sending `close_notify` surfaces as `UnexpectedEof`;
            // whatever it already sent is in `buf`, so that is the end of the reply.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("read: {e}")),
        }
    }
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

    // ---- mTLS to the admin API -------------------------------------------------------------
    //
    // A throwaway CA and one client certificate, generated for these tests only. They guard
    // nothing: the tests write them to the build directory and hand the paths to the builder.

    const TEST_CA_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIBhjCCASygAwIBAgIUdglTVyUmU4hJzEebN0R8FrdWtzwwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWSXJvbnN0b25lIFRlc3QgbVRMUyBDQTAeFw0yNjEyMjMxODAx
MTFaFw0zNjEyMjAxODAxMTFaMCExHzAdBgNVBAMMFklyb25zdG9uZSBUZXN0IG1U
TFMgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATMj2MGLbuVwt4hIxcAeqaZ
upEdOzQoxgLl8E0dJIdkJq1whzGcwiDbER/h7b32TuAswIxdWQgTqRNobAJzb2Em
o0IwQDAdBgNVHQ4EFgQU/lmApWd7NbKosiQrFckGEwPHOjIwDwYDVR0TAQH/BAUw
AwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIhAISiWKwu/mOz
WbYXjmqyEKd1NTLywrjtTVOaDkwN3lF3AiB6ZjBM7k5kgGrdkKol7b37OgzmeTyk
VPLJfOiosAbr5Q==
-----END CERTIFICATE-----
"#;

    const TEST_CLIENT_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIBdTCCARygAwIBAgIUFHw+gA/H+CD73bAGxGEMrNwa2W4wCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWSXJvbnN0b25lIFRlc3QgbVRMUyBDQTAeFw0yNjEyMjMxODAx
MTFaFw0zNjEyMjAxODAxMTFaMCExHzAdBgNVBAMMFmRhc2hib2FyZC10by1hZG1p
bi1hcGkwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASt+A+6jFyVD+MckuE29OTM
Ot2MoP6wGt6B5PHh2jNzuFC4pqlaEufkY1G5XqYDI/tYo7Soa4YsrqsRGoY5Kcy/
ozIwMDAJBgNVHRMEAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEF
BQcDAjAKBggqhkjOPQQDAgNHADBEAiAscGCiH9/1SfDvO9NzFYFVEpRr5YNEAtR+
iAAHakGQKwIgX1zwt2vTTmhBwdtPGXD66HBUR73+90/iIs2zgqreQ9c=
-----END CERTIFICATE-----
"#;

    const TEST_CLIENT_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAvH7m98p687EgIFD
8GHk+pii+AdTGw6U3qoI5GimeLehRANCAASt+A+6jFyVD+MckuE29OTMOt2MoP6w
Gt6B5PHh2jNzuFC4pqlaEufkY1G5XqYDI/tYo7Soa4YsrqsRGoY5Kcy/
-----END PRIVATE KEY-----
"#;

    /// Writes the test CA and client pair under the build directory (never `/tmp`) and returns the
    /// three paths. `name` keeps parallel tests apart.
    fn write_test_material(name: &str) -> AdminTlsPaths {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-mtls")
            .join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the test material directory");
        let ca = dir.join("ca.crt");
        let client_cert = dir.join("client.crt");
        let client_key = dir.join("client.key");
        std::fs::write(&ca, TEST_CA_PEM).expect("write ca");
        std::fs::write(&client_cert, TEST_CLIENT_CERT_PEM).expect("write client cert");
        std::fs::write(&client_key, TEST_CLIENT_KEY_PEM).expect("write client key");
        AdminTlsPaths {
            ca,
            client_cert,
            client_key,
        }
    }

    #[test]
    fn tls_material_is_all_three_variables_or_none() {
        let none = AdminTlsPaths::from_lookup(|_| None).expect("none is not an error");
        assert!(none.is_none(), "no variables means no TLS material");

        let all = AdminTlsPaths::from_lookup(|k| match k {
            ENV_ADMIN_API_CA => Some("/etc/nginx/mtls/ca.crt".to_string()),
            ENV_ADMIN_API_CLIENT_CERT => {
                Some(" /etc/nginx/mtls/dashboard-client.crt ".to_string())
            }
            ENV_ADMIN_API_CLIENT_KEY => Some("/etc/nginx/mtls/dashboard-client.key".to_string()),
            _ => None,
        })
        .expect("all three is not an error")
        .expect("all three means TLS is on");
        assert_eq!(all.ca, PathBuf::from("/etc/nginx/mtls/ca.crt"));
        assert_eq!(
            all.client_cert,
            PathBuf::from("/etc/nginx/mtls/dashboard-client.crt"),
            "values are trimmed"
        );
        assert_eq!(
            all.client_key,
            PathBuf::from("/etc/nginx/mtls/dashboard-client.key")
        );

        // Some but not all: an error naming the variables that are missing.
        let err = AdminTlsPaths::from_lookup(|k| {
            if k == ENV_ADMIN_API_CA {
                Some("/etc/nginx/mtls/ca.crt".to_string())
            } else {
                None
            }
        })
        .unwrap_err();
        assert!(err.contains(ENV_ADMIN_API_CLIENT_CERT), "{err}");
        assert!(err.contains(ENV_ADMIN_API_CLIENT_KEY), "{err}");
        assert!(!err.contains("missing: IRONSTONE_ADMIN_API_CA"), "{err}");

        // A set-but-blank variable counts as unset, so two blank and one set is still partial.
        let err = AdminTlsPaths::from_lookup(|k| match k {
            ENV_ADMIN_API_CA => Some("   ".to_string()),
            ENV_ADMIN_API_CLIENT_CERT => Some(String::new()),
            ENV_ADMIN_API_CLIENT_KEY => Some("/etc/nginx/mtls/dashboard-client.key".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(err.contains(ENV_ADMIN_API_CA), "{err}");
    }

    #[test]
    fn the_client_config_uses_only_the_private_ca_and_presents_a_client_certificate() {
        let paths = write_test_material("client-config");
        let config = build_client_config(&paths).expect("the client config builds");
        assert_eq!(
            config.alpn_protocols,
            vec![b"http/1.1".to_vec()],
            "ALPN is http/1.1 — the request on top is HTTP/1.1"
        );
        let provider = mtls_crypto_provider();
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768),
            "the hybrid post-quantum group is offered: {:?}",
            provider.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>()
        );
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "X25519MLKEM768 is offered first"
        );

        // A dead file is named by its variable, not just by its path.
        let dead = AdminTlsPaths {
            ca: std::path::Path::new("/nonexistent/ironstone/ca.crt").to_path_buf(),
            client_cert: paths.client_cert.clone(),
            client_key: paths.client_key.clone(),
        };
        let err = build_client_config(&dead).unwrap_err();
        assert!(err.contains(ENV_ADMIN_API_CA), "{err}");
        assert!(err.contains("/nonexistent/ironstone/ca.crt"), "{err}");

        // A file that is not a certificate is refused.
        let bad_dir = write_test_material("not-a-ca");
        std::fs::write(&bad_dir.ca, TEST_CLIENT_KEY_PEM).expect("write a non-certificate");
        let err = build_client_config(&bad_dir).unwrap_err();
        assert!(err.contains(ENV_ADMIN_API_CA), "{err}");
        assert!(err.contains("no CERTIFICATE block"), "{err}");
    }

    #[test]
    fn describe_says_whether_it_is_http_or_https_over_mtls() {
        let plain = AdminApi::new("http://127.0.0.1:8080", Some("tok".to_string()), None, None);
        assert_eq!(plain.describe(), "http://127.0.0.1:8080 (static token)");

        let refused = AdminApi::new("https://127.0.0.1:9443", Some("tok".to_string()), None, None);
        let described = refused.describe();
        assert!(described.contains("https with no TLS material"), "{described}");
        assert!(described.contains("(refused)"), "{described}");

        let paths = AdminTlsPaths {
            ca: PathBuf::from("/etc/nginx/mtls/ca.crt"),
            client_cert: PathBuf::from("/etc/nginx/mtls/dashboard-client.crt"),
            client_key: PathBuf::from("/etc/nginx/mtls/dashboard-client.key"),
        };
        let mtls = AdminApi::new(
            "https://127.0.0.1:9443",
            Some("super-secret".to_string()),
            None,
            None,
        )
        .with_tls(Some(paths));
        let described = mtls.describe();
        assert!(
            described.contains("https over mTLS (client certificate)"),
            "{described}"
        );
        assert!(described.contains("static token"), "{described}");
        assert!(!described.contains("super-secret"), "{described}");
        assert!(!described.contains(".key"), "no key path is described: {described}");
        assert!(!described.contains("/etc/nginx"), "{described}");
    }

    #[test]
    fn https_with_unreadable_material_fails_before_connecting_and_never_downgrades() {
        let port = dead_port();
        let api = AdminApi::new(
            format!("https://127.0.0.1:{port}"),
            Some("tok".to_string()),
            None,
            None,
        )
        .with_tls(Some(AdminTlsPaths {
            ca: PathBuf::from("/nonexistent/ironstone/ca.crt"),
            client_cert: PathBuf::from("/nonexistent/ironstone/client.crt"),
            client_key: PathBuf::from("/nonexistent/ironstone/client.key"),
        }));
        let err = api.clients().unwrap_err();
        assert!(err.is_transport(), "{err:?}");
        let message = err.to_string();
        assert!(message.contains(ENV_ADMIN_API_CA), "{message}");
        assert!(message.contains("/nonexistent/ironstone/ca.crt"), "{message}");
        assert!(
            !message.contains("only http://"),
            "a configured https target is not refused as plain http: {message}"
        );
    }

    #[test]
    fn https_with_complete_material_and_a_dead_port_fails_at_connect() {
        let paths = write_test_material("dead-port");
        let port = dead_port();
        let api = AdminApi::new(
            format!("https://127.0.0.1:{port}"),
            Some("tok".to_string()),
            None,
            None,
        )
        .with_tls(Some(paths));
        let err = api.clients().unwrap_err();
        assert!(err.is_transport(), "{err:?}");
        assert!(
            err.to_string().starts_with("connect 127.0.0.1"),
            "the config builds and the failure is the socket: {err}"
        );
    }

    #[test]
    fn host_and_port_helpers_apply_the_scheme_default_port() {
        assert_eq!(host_port_or_default_for("127.0.0.1:9443", 443), "127.0.0.1:9443");
        assert_eq!(host_port_or_default_for("example.internal", 443), "example.internal:443");
        assert_eq!(host_port_or_default_for("example.internal", 80), "example.internal:80");
        assert_eq!(host_without_port("127.0.0.1:9443"), "127.0.0.1");
        assert_eq!(host_without_port("127.0.0.1"), "127.0.0.1");
        assert_eq!(host_without_port("[::1]:9443"), "::1");
        assert_eq!(host_without_port("example.internal"), "example.internal");
    }
}
