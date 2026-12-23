//! TLS for the dashboard's own listener, with a **mandatory** client certificate.
//!
//! The topology (`plans/dashboard-https-mtls-2026-12-23.md`):
//!
//! ```text
//! browser --https--> nginx  dashboard.ironstonegateway.com   (public Let's Encrypt wildcard)
//!                      |
//!                      |  mTLS, internal CA, client cert = nginx-client.crt
//!                      v
//!                    dashboard 127.0.0.1:8443   <-- this module
//! ```
//!
//! Three variables, all together or none of them:
//!
//! - `IRONSTONE_TLS_CERT` — the dashboard's server certificate, PEM (a chain is allowed)
//! - `IRONSTONE_TLS_KEY` — that certificate's private key, PEM
//! - `IRONSTONE_TLS_CLIENT_CA` — the internal CA that the *client* certificate (nginx's) must
//!   chain to. Client authentication is **required**: a connection without a certificate issued
//!   by this CA fails the handshake.
//!
//! With none of them set the dashboard serves plain HTTP exactly as before — that is what the
//! tests and the Mac use. Some-but-not-all is an error: a half-configured TLS setup is never
//! silently downgraded to HTTP.
//!
//! TLS 1.3 is preferred and TLS 1.2 accepted. The crypto provider is aws-lc-rs, shared with the
//! admin-API client (`dashboard_core::admin_api::mtls_crypto_provider`), and offers the hybrid
//! post-quantum key exchange `X25519MLKEM768` first.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::{RootCertStore, ServerConfig};

/// The three variables of the dashboard's own TLS listener.
pub const ENV_TLS_CERT: &str = "IRONSTONE_TLS_CERT";
pub const ENV_TLS_KEY: &str = "IRONSTONE_TLS_KEY";
pub const ENV_TLS_CLIENT_CA: &str = "IRONSTONE_TLS_CLIENT_CA";

/// The three PEM file paths the HTTPS listener is built from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPaths {
    /// Server certificate chain (PEM).
    pub cert: PathBuf,
    /// Server private key (PEM).
    pub key: PathBuf,
    /// CA that issued the client certificates accepted on this listener (PEM).
    pub client_ca: PathBuf,
}

/// Whether this process serves HTTPS or plain HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsMode {
    /// None of the three variables is set: plain HTTP, exactly as before.
    Off,
    /// All three are set: HTTPS with a mandatory client certificate.
    On(TlsPaths),
}

impl TlsMode {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// The testable form of [`Self::from_env`]: the lookup is a closure, so a unit test can
    /// exercise all three shapes without mutating the process environment.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_values(
            lookup(ENV_TLS_CERT),
            lookup(ENV_TLS_KEY),
            lookup(ENV_TLS_CLIENT_CA),
        )
    }

    /// All three → `On`; none → `Off`; some → an error. A blank value counts as unset.
    pub fn from_values(
        cert: Option<String>,
        key: Option<String>,
        client_ca: Option<String>,
    ) -> Result<Self, String> {
        let clean = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let (cert, key, client_ca) = (clean(cert), clean(key), clean(client_ca));
        let mut missing = Vec::new();
        if cert.is_none() {
            missing.push(ENV_TLS_CERT);
        }
        if key.is_none() {
            missing.push(ENV_TLS_KEY);
        }
        if client_ca.is_none() {
            missing.push(ENV_TLS_CLIENT_CA);
        }
        if missing.len() == 3 {
            return Ok(TlsMode::Off);
        }
        if !missing.is_empty() {
            return Err(format!(
                "IRONSTONE_TLS_CERT, IRONSTONE_TLS_KEY and IRONSTONE_TLS_CLIENT_CA must be set together (missing: {}) — refusing to serve plain HTTP from a half-configured TLS setup",
                missing.join(", ")
            ));
        }
        Ok(TlsMode::On(TlsPaths {
            cert: PathBuf::from(cert.expect("checked above")),
            key: PathBuf::from(key.expect("checked above")),
            client_ca: PathBuf::from(client_ca.expect("checked above")),
        }))
    }
}

/// The rustls `ServerConfig` for the dashboard listener:
///
/// - server certificate and key from `paths.cert` / `paths.key`
/// - **mandatory** client authentication against the CA in `paths.client_ca`
///   (`WebPkiClientVerifier` with `no_client_auth` *not* used — an absent certificate fails)
/// - TLS 1.3 preferred, TLS 1.2 accepted, ALPN `http/1.1`
/// - the aws-lc-rs provider, offering `X25519MLKEM768` first
pub fn build_server_config(paths: &TlsPaths) -> Result<Arc<ServerConfig>, String> {
    let provider = dashboard_core::admin_api::mtls_crypto_provider();
    let certs = load_certs(&paths.cert, ENV_TLS_CERT)?;
    let key_bytes =
        std::fs::read(&paths.key).map_err(|e| format!("{ENV_TLS_KEY} ({}): {e}", paths.key.display()))?;
    let key = rustls_pemfile::private_key(&mut key_bytes.as_slice())
        .map_err(|e| format!("{ENV_TLS_KEY} ({}): {e}", paths.key.display()))?
        .ok_or_else(|| {
            format!(
                "{ENV_TLS_KEY} ({}): no PRIVATE KEY block",
                paths.key.display()
            )
        })?;
    let verifier = client_verifier(&paths.client_ca)?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("tls server configuration: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| format!("{ENV_TLS_CERT} / {ENV_TLS_KEY}: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The client-certificate verifier: trust anchor = the CA in `client_ca` only, and the
/// certificate is required (not optional).
pub fn client_verifier(client_ca: &Path) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let provider = dashboard_core::admin_api::mtls_crypto_provider();
    let ca_certs = load_certs(client_ca, ENV_TLS_CLIENT_CA)?;
    let mut roots = RootCertStore::empty();
    for ca in ca_certs {
        roots.add(ca).map_err(|e| {
            format!(
                "{ENV_TLS_CLIENT_CA} ({}): not a usable CA certificate: {e}",
                client_ca.display()
            )
        })?;
    }
    WebPkiClientVerifier::builder_with_provider(roots.into(), provider)
        .build()
        .map_err(|e| {
            format!(
                "{ENV_TLS_CLIENT_CA} ({}): cannot build the client-certificate verifier: {e}",
                client_ca.display()
            )
        })
}

fn load_certs(path: &Path, env_name: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{env_name} ({}): {e}", path.display()))?;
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

// ------------------------------------------------------------------ tests ----

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, StreamOwned};
    use std::io::{Read, Write};

    // A throwaway CA, one server certificate (SAN IP:127.0.0.1, DNS:localhost) and one client
    // certificate, generated for these tests only. They guard nothing: the tests write them into
    // the build directory and hand the paths to the builder.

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

    const TEST_SERVER_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIBhDCCASugAwIBAgIUFHw+gA/H+CD73bAGxGEMrNwa2W0wCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWSXJvbnN0b25lIFRlc3QgbVRMUyBDQTAeFw0yNjEyMjMxODAx
MTFaFw0zNjEyMjAxODAxMTFaMBQxEjAQBgNVBAMMCWRhc2hib2FyZDBZMBMGByqG
SM49AgEGCCqGSM49AwEHA0IABBF50Xz4xlJ9oC2lU128c3BCuSD9N1SWhk+Buv61
PV9kqNE4/YkGeWGSkRj1UcK7mT7oHZr3Ovq+yf3V2O1wYTqjTjBMMAkGA1UdEwQC
MAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQT
MBGHBH8AAAGCCWxvY2FsaG9zdDAKBggqhkjOPQQDAgNHADBEAiB9Z/AvfKug3QYV
rWTs++xUjzQCUrXPc8d+gjfmxB9AaQIgTYDWCos39pjdyRxxnYr/cuRhdxjvzTLC
Xw0WCPDALDg=
-----END CERTIFICATE-----
"#;

    const TEST_SERVER_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgD8Asl2EsEgC+5f1q
gDUeM7Gcacbtcn3mGoDgFbQ9bayhRANCAAQRedF8+MZSfaAtpVNdvHNwQrkg/TdU
loZPgbr+tT1fZKjROP2JBnlhkpEY9VHCu5k+6B2a9zr6vsn91djtcGE6
-----END PRIVATE KEY-----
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

    struct TestMaterial {
        tls: TlsPaths,
        client_cert: PathBuf,
        client_key: PathBuf,
    }

    /// Writes the test PKI under the build directory (never `/tmp`). `name` keeps parallel tests
    /// apart.
    fn write_test_material(name: &str) -> TestMaterial {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-mtls")
            .join(format!("server-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the test material directory");
        let ca = dir.join("ca.crt");
        let cert = dir.join("server.crt");
        let key = dir.join("server.key");
        let client_cert = dir.join("client.crt");
        let client_key = dir.join("client.key");
        std::fs::write(&ca, TEST_CA_PEM).expect("write ca");
        std::fs::write(&cert, TEST_SERVER_CERT_PEM).expect("write server cert");
        std::fs::write(&key, TEST_SERVER_KEY_PEM).expect("write server key");
        std::fs::write(&client_cert, TEST_CLIENT_CERT_PEM).expect("write client cert");
        std::fs::write(&client_key, TEST_CLIENT_KEY_PEM).expect("write client key");
        TestMaterial {
            tls: TlsPaths {
                cert,
                key,
                client_ca: ca,
            },
            client_cert,
            client_key,
        }
    }

    #[test]
    fn tls_env_is_all_three_variables_or_none() {
        assert_eq!(TlsMode::from_lookup(|_| None).expect("none"), TlsMode::Off);

        let mode = TlsMode::from_lookup(|k| match k {
            ENV_TLS_CERT => Some("/etc/nginx/mtls/dashboard-server.crt".to_string()),
            ENV_TLS_KEY => Some(" /etc/nginx/mtls/dashboard-server.key ".to_string()),
            ENV_TLS_CLIENT_CA => Some("/etc/nginx/mtls/ca.crt".to_string()),
            _ => None,
        })
        .expect("all three variables is not an error");
        let TlsMode::On(paths) = mode else {
            panic!("all three variables must mean TLS is on");
        };
        assert_eq!(
            paths.cert,
            PathBuf::from("/etc/nginx/mtls/dashboard-server.crt")
        );
        assert_eq!(
            paths.key,
            PathBuf::from("/etc/nginx/mtls/dashboard-server.key"),
            "values are trimmed"
        );
        assert_eq!(paths.client_ca, PathBuf::from("/etc/nginx/mtls/ca.crt"));

        // Some but not all: an error naming what is missing.
        let err = TlsMode::from_lookup(|k| {
            if k == ENV_TLS_CERT {
                Some("/etc/nginx/mtls/dashboard-server.crt".to_string())
            } else {
                None
            }
        })
        .unwrap_err();
        assert!(err.contains(ENV_TLS_KEY), "{err}");
        assert!(err.contains(ENV_TLS_CLIENT_CA), "{err}");
        assert!(err.contains("refusing to serve plain HTTP"), "{err}");
        assert!(!err.contains("missing: IRONSTONE_TLS_CERT"), "{err}");

        // Blank values count as unset: two blank + one set is still partial.
        let err = TlsMode::from_lookup(|k| match k {
            ENV_TLS_CERT => Some("  ".to_string()),
            ENV_TLS_KEY => Some(String::new()),
            ENV_TLS_CLIENT_CA => Some("/etc/nginx/mtls/ca.crt".to_string()),
            _ => None,
        })
        .unwrap_err();
        assert!(err.contains(ENV_TLS_CERT), "{err}");
        assert!(err.contains(ENV_TLS_KEY), "{err}");
    }

    #[test]
    fn the_client_verifier_is_mandatory_and_trusts_the_named_ca() {
        let m = write_test_material("verifier");
        let verifier = client_verifier(&m.tls.client_ca).expect("the verifier builds");
        assert!(
            verifier.offer_client_auth(),
            "the server asks the client for a certificate"
        );
        assert!(
            verifier.client_auth_mandatory(),
            "and requires one: a client without a certificate fails the handshake"
        );

        let err = client_verifier(Path::new("/nonexistent/ironstone/ca.crt")).unwrap_err();
        assert!(err.contains(ENV_TLS_CLIENT_CA), "{err}");
        assert!(err.contains("/nonexistent/ironstone/ca.crt"), "{err}");
    }

    #[test]
    fn the_server_config_builds_and_offers_the_hybrid_pq_group() {
        let m = write_test_material("server-config");
        let config = build_server_config(&m.tls).expect("the server config builds");
        assert_eq!(
            config.alpn_protocols,
            vec![b"http/1.1".to_vec()],
            "ALPN is http/1.1"
        );
        let provider = dashboard_core::admin_api::mtls_crypto_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "X25519MLKEM768 is offered first: {:?}",
            provider
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect::<Vec<_>>()
        );

        // A dead file is named by its variable, not only by its path.
        let dead_cert = TlsPaths {
            cert: PathBuf::from("/nonexistent/ironstone/server.crt"),
            ..m.tls.clone()
        };
        let err = build_server_config(&dead_cert).unwrap_err();
        assert!(err.contains(ENV_TLS_CERT), "{err}");
        assert!(err.contains("/nonexistent/ironstone/server.crt"), "{err}");

        let dead_key = TlsPaths {
            key: PathBuf::from("/nonexistent/ironstone/server.key"),
            ..m.tls.clone()
        };
        let err = build_server_config(&dead_key).unwrap_err();
        assert!(err.contains(ENV_TLS_KEY), "{err}");

        let dead_ca = TlsPaths {
            client_ca: PathBuf::from("/nonexistent/ironstone/ca.crt"),
            ..m.tls.clone()
        };
        let err = build_server_config(&dead_ca).unwrap_err();
        assert!(err.contains(ENV_TLS_CLIENT_CA), "{err}");
    }

    /// The real handshake, in-process: the dashboard's `ServerConfig` behind `axum-server`, and
    /// the dashboard's own admin-API client (rustls, internal CA, client certificate) in front of
    /// it. A client without a certificate is refused.
    #[test]
    fn a_client_certificate_from_the_ca_is_served_and_a_client_without_one_is_refused() {
        use dashboard_core::admin_api::{AdminApi, AdminTlsPaths, mtls_crypto_provider};

        let m = write_test_material("handshake");
        let server_config = build_server_config(&m.tls).expect("server config");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        listener.set_nonblocking(true).expect("nonblocking");
        let app = axum::Router::new().route(
            "/api/admin/identity/clients",
            axum::routing::get(|| async { axum::Json(serde_json::json!({"data": [], "total": 0})) }),
        );
        let handle = axum_server::Handle::new();
        let server_handle = handle.clone();
        let _server = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let server = axum_server::from_tcp_rustls(
                    listener,
                    axum_server::tls_rustls::RustlsConfig::from_config(server_config),
                )
                .expect("rustls server");
                let _ = server
                    .handle(server_handle)
                    .serve(app.into_make_service())
                    .await;
            });
        });

        // With the client certificate: the request is served.
        let client = AdminApi::new(
            format!("https://127.0.0.1:{}", addr.port()),
            Some("tok".to_string()),
            None,
            None,
        )
        .with_tls(Some(AdminTlsPaths {
            ca: m.tls.client_ca.clone(),
            client_cert: m.client_cert.clone(),
            client_key: m.client_key.clone(),
        }));
        let clients = client.clients().expect("the mTLS client is served");
        assert!(clients.is_empty(), "the route answered JSON");

        // Without a client certificate: the handshake, or the first read after it, fails.
        let without_cert = request_without_a_client_certificate(addr.port(), &m.tls.client_ca);
        assert!(
            without_cert.is_err(),
            "a client with no certificate must not be served: {without_cert:?}"
        );

        handle.graceful_shutdown(Some(std::time::Duration::from_millis(200)));
        let _ = mtls_crypto_provider();
    }

    /// Connects to the TLS listener with the private CA as the trust anchor but **no** client
    /// certificate. Returns `Ok(())` only if the server answered with a body.
    fn request_without_a_client_certificate(port: u16, ca: &Path) -> Result<(), String> {
        let bytes = std::fs::read(ca).map_err(|e| e.to_string())?;
        let mut roots = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut bytes.as_slice()) {
            roots
                .add(cert.map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        }
        let config = ClientConfig::builder_with_provider(
            dashboard_core::admin_api::mtls_crypto_provider(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = ServerName::try_from("127.0.0.1".to_string()).map_err(|e| e.to_string())?;
        let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
        let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .map_err(|e| e.to_string())?;
        tcp.set_write_timeout(Some(std::time::Duration::from_secs(10)))
            .map_err(|e| e.to_string())?;
        let mut stream = StreamOwned::new(conn, tcp);
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| format!("handshake: {e}"))?;
        stream
            .write_all(
                b"GET /api/admin/identity/clients HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .map_err(|e| format!("write: {e}"))?;
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .map_err(|e| format!("read: {e}"))?;
        if buf.is_empty() {
            Err("the server closed the connection without answering".to_string())
        } else {
            Ok(())
        }
    }
}
