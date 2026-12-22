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
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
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
}
