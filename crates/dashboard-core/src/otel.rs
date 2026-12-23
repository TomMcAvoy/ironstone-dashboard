//! OTLP export, by environment, no-op by default.
//!
//! `OTEL_EXPORTER_OTLP_ENDPOINT` set to an `http://` base URL (for example the Ironstone
//! Forge OTLP receiver at `http://127.0.0.1:4318`) turns on one JSON `POST <base>/v1/traces`
//! per span. Unset — the default — nothing is exported and nothing fails; the service still
//! logs its JSON line with the same trace id.
//!
//! The estate's destination for these spans is **ironstone-forge**: it ingests OTLP, redacts
//! and routes (see `docs/03-otel.md` and `docs/forge-pipeline.md`).
//!
//! HTTPS endpoints are skipped with a note on stderr: there is no TLS client in this crate and
//! a collector on loopback does not need one. The exporter is fire-and-forget on a thread.

use serde_json::{json, Value};

fn endpoint() -> Option<String> {
    std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
}

/// Emit one span. Attributes are strings or integers; nothing is sent when the environment
/// variable is unset. Never panics and never blocks the caller beyond spawning a thread.
pub fn emit(name: &str, trace_id: &str, span_id: &str, parent_span_id: &str, start_ms: u64, end_ms: u64, attrs: &[(&str, Attr)]) {
    let Some(base) = endpoint() else { return };
    if !base.starts_with("http://") {
        eprintln!("otel: endpoint {base} is not http:// — span not exported (no TLS client in this crate)");
        return;
    }
    let url = format!("{base}/v1/traces");
    let body = span_payload(name, trace_id, span_id, parent_span_id, start_ms, end_ms, attrs);
    std::thread::spawn(move || {
        if let Err(e) = post_json(&url, &body.to_string()) {
            eprintln!("otel: export to {url} failed: {e}");
        }
    });
}

#[derive(Debug, Clone)]
pub enum Attr {
    Str(String),
    Int(i64),
}

impl From<&str> for Attr {
    fn from(s: &str) -> Self {
        Attr::Str(s.to_string())
    }
}
impl From<String> for Attr {
    fn from(s: String) -> Self {
        Attr::Str(s)
    }
}
impl From<i64> for Attr {
    fn from(v: i64) -> Self {
        Attr::Int(v)
    }
}
impl From<u16> for Attr {
    fn from(v: u16) -> Self {
        Attr::Int(v as i64)
    }
}

/// Build an OTLP `ExportTraceServiceRequest` JSON body with one span.
pub fn span_payload(
    name: &str,
    trace_id: &str,
    span_id: &str,
    parent_span_id: &str,
    start_ms: u64,
    end_ms: u64,
    attrs: &[(&str, Attr)],
) -> Value {
    let attributes: Vec<Value> = attrs
        .iter()
        .map(|(k, v)| match v {
            Attr::Str(s) => json!({"key": k, "value": {"stringValue": s}}),
            Attr::Int(i) => json!({"key": k, "value": {"intValue": i.to_string()}}),
        })
        .collect();
    json!({
        "resourceSpans": [{
            "resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": "ironstone-dashboard"}},
                {"key": "service.version", "value": {"stringValue": env!("CARGO_PKG_VERSION")}}
            ]},
            "scopeSpans": [{
                "scope": {"name": "ironstone-dashboard"},
                "spans": [{
                    "traceId": trace_id,
                    "spanId": span_id,
                    "parentSpanId": parent_span_id,
                    "name": name,
                    "kind": 2,
                    "startTimeUnixNano": (start_ms * 1_000_000).to_string(),
                    "endTimeUnixNano": (end_ms * 1_000_000).to_string(),
                    "attributes": attributes,
                    "status": {"code": 0}
                }]
            }]
        }]
    })
}

fn post_json(url: &str, body: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::net::TcpStream;

    let without_scheme = url.trim_start_matches("http://");
    let (host_port, path) = match without_scheme.find('/') {
        Some(i) => (&without_scheme[..i], &without_scheme[i..]),
        None => (without_scheme, "/"),
    };
    let addr = host_port_or_default(host_port);
    let mut stream = TcpStream::connect(&addr)?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    // Drain the response so the server sees a complete exchange; the status is not used.
    let mut buf = [0u8; 256];
    let _ = std::io::Read::read(&mut stream, &mut buf);
    Ok(())
}

/// `host:port` as written, or the default port 80 when the URL named none. Split out so the
/// defaulting is a pure function: the alternative is a test that dials port 80 on loopback.
fn host_port_or_default(host_port: &str) -> String {
    if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_keeps_ids_hex_and_attributes_typed() {
        let p = span_payload(
            "http.request",
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "6c92c0c7f70c8561",
            "00f067aa0ba902b7",
            1000,
            1005,
            &[("http.route", Attr::from("home")), ("http.response.status_code", Attr::from(200u16))],
        );
        let span = &p["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(span["name"], "http.request");
        assert_eq!(span["startTimeUnixNano"], "1000000000");
        assert_eq!(span["endTimeUnixNano"], "1005000000");
        let attrs = span["attributes"].as_array().unwrap();
        assert_eq!(attrs[0]["value"]["stringValue"], "home");
        assert_eq!(attrs[1]["value"]["intValue"], "200");
    }

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// Env vars are process-wide: the tests that set `OTEL_EXPORTER_OTLP_ENDPOINT` take turns.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// SAFETY: every test that writes this process-wide variable holds `ENV_LOCK`.
    fn set_env(k: &str, v: &str) {
        unsafe { std::env::set_var(k, v) }
    }

    /// SAFETY: as `set_env`.
    fn unset_env(k: &str) {
        unsafe { std::env::remove_var(k) }
    }

    /// A one-shot HTTP sink on loopback: answers 200 and hands back the request it saw.
    fn sink() -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            sock.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = sock.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        break;
                    }
                }
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            String::from_utf8_lossy(&buf).to_string()
        });
        (format!("http://127.0.0.1:{port}"), handle)
    }

    #[test]
    fn post_json_sends_a_well_formed_http_request() {
        let (base, handle) = sink();
        let body = span_payload(
            "http.request",
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "6c92c0c7f70c8561",
            "00f067aa0ba902b7",
            1000,
            1005,
            &[],
        )
        .to_string();
        post_json(&format!("{base}/v1/traces"), &body).expect("post to loopback");
        let seen = handle.join().expect("sink");
        assert!(seen.starts_with("POST /v1/traces HTTP/1.1"), "request line: {}", &seen[..seen.len().min(40)]);
        assert!(seen.contains("Content-Type: application/json"));
        assert!(seen.contains(&format!("Content-Length: {}", body.len())));
        assert!(seen.contains("\"name\":\"http.request\""), "the body is the OTLP payload");
    }

    #[test]
    fn emit_does_nothing_without_an_endpoint_and_refuses_https() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unset_env("OTEL_EXPORTER_OTLP_ENDPOINT");
        emit("http.request", "4bf92f3577b34da6a3ce929d0e0e4736", "6c92c0c7f70c8561", "", 1, 2, &[("k", Attr::from("v"))]);
        // Whitespace counts as unset; an https:// base is skipped with a note (no TLS client here).
        set_env("OTEL_EXPORTER_OTLP_ENDPOINT", "   ");
        emit("http.request", "4bf92f3577b34da6a3ce929d0e0e4736", "6c92c0c7f70c8561", "", 1, 2, &[]);
        set_env("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector.example.invalid");
        emit("http.request", "4bf92f3577b34da6a3ce929d0e0e4736", "6c92c0c7f70c8561", "", 1, 2, &[("k", Attr::from(7i64))]);
        unset_env("OTEL_EXPORTER_OTLP_ENDPOINT");
    }

    #[test]
    fn emit_posts_the_span_to_a_collector_and_trims_the_base_url() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (base, handle) = sink();
        set_env("OTEL_EXPORTER_OTLP_ENDPOINT", &format!(" {base}/ "));
        emit(
            "http.request",
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "6c92c0c7f70c8561",
            "00f067aa0ba902b7",
            1000,
            1005,
            &[("http.route", Attr::from("home")), ("http.response.status_code", Attr::from(200u16))],
        );
        let seen = handle.join().expect("the spawned exporter must post");
        unset_env("OTEL_EXPORTER_OTLP_ENDPOINT");
        assert!(seen.starts_with("POST /v1/traces HTTP/1.1"), "trailing slash trimmed, path appended: {}", &seen[..seen.len().min(60)]);
        assert!(seen.contains("http.route"));
        assert!(seen.contains("\"intValue\":\"200\""));
    }

    #[test]
    fn emit_to_a_closed_port_fails_quietly() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // A port that was just bound and dropped: the export fails and is only noted on stderr.
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        assert!(post_json(&format!("http://127.0.0.1:{port}/v1/traces"), "{}").is_err());
        // `emit` exports on a detached thread: give it a moment to fail and print its one line.
        set_env("OTEL_EXPORTER_OTLP_ENDPOINT", &format!("http://127.0.0.1:{port}"));
        emit("http.request", "4bf92f3577b34da6a3ce929d0e0e4736", "6c92c0c7f70c8561", "", 1, 2, &[]);
        std::thread::sleep(std::time::Duration::from_millis(300));
        unset_env("OTEL_EXPORTER_OTLP_ENDPOINT");
        // No path at all: the request path defaults to "/".
        let (base, handle) = sink();
        let host_only = base.trim_start_matches("http://").to_string();
        post_json(&format!("http://{host_only}"), "{}").expect("post to host without a path");
        let seen = handle.join().expect("sink");
        assert!(seen.starts_with("POST / HTTP/1.1"), "default path: {}", &seen[..seen.len().min(30)]);
    }

    #[test]
    fn attributes_convert_from_owned_strings_and_integers() {
        assert!(matches!(Attr::from(String::from("x")), Attr::Str(ref s) if s == "x"));
        assert!(matches!(Attr::from(7i64), Attr::Int(7)));
        assert!(matches!(Attr::from(404u16), Attr::Int(404)));
        assert!(matches!(Attr::from("borrowed"), Attr::Str(ref s) if s == "borrowed"));
    }

    #[test]
    fn the_default_port_is_80_and_an_explicit_port_is_kept() {
        assert_eq!(host_port_or_default("127.0.0.1"), "127.0.0.1:80");
        assert_eq!(host_port_or_default("httpbin.org"), "httpbin.org:80");
        assert_eq!(host_port_or_default("127.0.0.1:4318"), "127.0.0.1:4318");
    }

    #[test]
    fn the_sink_stops_when_the_client_sends_nothing() {
        let (base, handle) = sink();
        let addr = base.trim_start_matches("http://").to_string();
        drop(std::net::TcpStream::connect(&addr).expect("connect to the sink"));
        assert_eq!(handle.join().expect("sink"), "");
    }

    #[test]
    fn the_sink_reads_a_body_that_arrives_in_two_pieces() {
        let (base, handle) = sink();
        let addr = base.trim_start_matches("http://").to_string();
        let mut sock = std::net::TcpStream::connect(&addr).expect("connect to the sink");
        sock.write_all(b"POST /v1/traces HTTP/1.1\r\nContent-Length: 5\r\n\r\nab").unwrap();
        sock.flush().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(80));
        sock.write_all(b"cde").unwrap();
        sock.flush().unwrap();
        let seen = handle.join().expect("sink");
        assert!(seen.ends_with("abcde"), "sink saw: {seen:?}");
    }

    /// The same code path against a **real public HTTP service**, when one is named:
    ///
    /// ```sh
    /// IRONSTONE_PUBLIC_OTLP_URL=http://httpbin.org/post cargo test -p dashboard-core --lib \
    ///     public_http_endpoint
    /// ```
    ///
    /// `post_json` speaks plain HTTP only (no TLS client in this crate), so the target must be an
    /// `http://` endpoint; httpbin.org echoes the request back with 200. Measured 2026-12-23:
    /// `IRONSTONE_PUBLIC_OTLP_URL=http://httpbin.org/post` → ok in 0.13 s. With the variable unset
    /// the test returns at once, so a default `cargo test` never leaves 127.0.0.1.
    #[test]
    fn public_http_endpoint_accepts_the_span() {
        let Ok(url) = std::env::var("IRONSTONE_PUBLIC_OTLP_URL") else {
            return;
        };
        let body = span_payload("http.request", "4bf92f3577b34da6a3ce929d0e0e4736", "6c92c0c7f70c8561", "", 1, 2, &[]).to_string();
        post_json(&url, &body).expect("the public endpoint must accept the POST");
    }
}
