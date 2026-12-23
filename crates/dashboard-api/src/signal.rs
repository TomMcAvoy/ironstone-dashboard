//! The change signal: one signed Kafka message per successful deploy or rollback.
//!
//! This is the "something changed" half of the control-plane/data-plane design — Tyk's
//! `tyk.cluster.notifications` channel, with Kafka instead of Redis pub/sub. The message carries
//! no document and no PII: the type of change, the tenant, the API, the version, the new
//! revision and the release SHA-256. The data plane verifies the HMAC and then **pulls** the
//! documents from `GET /api/control-plane/apis`, which is the source of truth.
//!
//! Kafka is optional by construction:
//!
//! * [`SignalSink`] is the seam — [`NoopSink`] is the default, tests record into a
//!   `RecordingSink`, and [`KafkaSink`] is the only implementation that opens a socket;
//! * [`KafkaSink::publish`] hands the produce to a spawned task with a 2 s ceiling, so a console
//!   with no broker starts, deploys and serves exactly as one with a broker. A failure is one
//!   logged line (topic and reason — never the secret, never the body).
//!
//! The signature is `hex(HMAC-SHA256(node_secret, exact body bytes))` in the header
//! `x-ironstone-signature`, computed over the bytes actually put on the wire rather than over a
//! re-serialisation, so a consumer verifying the raw bytes and a producer signing them cannot
//! disagree about whitespace or key order.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use rskafka::client::ClientBuilder;
use rskafka::client::partition::{Compression, UnknownTopicHandling};
use rskafka::record::Record;
use serde::Serialize;
use sha2::Sha256;

/// The header that carries the signature over the message body.
pub const SIGNATURE_HEADER: &str = "x-ironstone-signature";

/// The default topic: keyed by tenant, created on first publish.
pub const DEFAULT_TOPIC: &str = "ironstone.gateway.config";

/// The default broker list: the loopback Kafka on the gateway host.
pub const DEFAULT_BROKERS: &str = "127.0.0.1:9092";

/// How long one publish may take before it is abandoned and logged. The deploy has already been
/// recorded and answered by then — this only bounds the background task.
pub const PUBLISH_TIMEOUT: Duration = Duration::from_secs(2);

/// What happened to the control plane's desired state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SignalKind {
    ApiDeployed,
    ApiRolledBack,
}

/// One change signal. Serialised as the Kafka message body.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigSignal {
    #[serde(rename = "type")]
    pub kind: SignalKind,
    pub tenant: String,
    pub api_id: String,
    pub version: i64,
    pub revision: i64,
    pub sha256: String,
}

/// `hex(HMAC-SHA256(secret, body))`, lowercase.
pub fn sign(secret: &str, body: &[u8]) -> String {
    let mut mac = match Hmac::<Sha256>::new_from_slice(secret.as_bytes()) {
        Ok(mac) => mac,
        // HMAC accepts a key of any length, so this branch is unreachable; an empty tag is
        // refused by `verify` and by `signed_payload`, which is the safe direction.
        Err(_) => return String::new(),
    };
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

/// Verify one signature against the exact body bytes, in constant time.
///
/// The data plane's check, mirrored here so the test proves the signature it is sent is one a
/// consumer can verify. `verify_slice` is the constant-time comparison from the MAC crate.
pub fn verify(secret: &str, body: &[u8], signature_hex: &str) -> bool {
    let Ok(expected) = hex::decode(signature_hex.trim()) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

/// The exact bytes that go on the wire, and their signature. One function, so what is signed and
/// what is sent cannot drift apart.
pub fn signed_payload(signal: &ConfigSignal, secret: &str) -> Result<(Vec<u8>, String), String> {
    let body = serde_json::to_vec(signal).map_err(|e| format!("encode config signal: {e}"))?;
    let signature = sign(secret, &body);
    if signature.is_empty() {
        return Err("could not sign the config signal".to_string());
    }
    Ok((body, signature))
}

/// Where a successful deploy or rollback signals the data plane.
pub trait SignalSink: Send + Sync {
    /// Publish one signal. An `Err` is logged by the caller and never fails the deploy: the pull
    /// endpoint is the source of truth, the signal is only the wake-up.
    fn publish(&self, signal: &ConfigSignal) -> Result<(), String>;
}

/// The default: no broker, nothing published.
#[derive(Debug, Default)]
pub struct NoopSink;

impl SignalSink for NoopSink {
    fn publish(&self, _signal: &ConfigSignal) -> Result<(), String> {
        Ok(())
    }
}

/// A real producer over `rskafka`. `publish` returns as soon as the task is spawned.
pub struct KafkaSink {
    brokers: Vec<String>,
    topic: String,
    secret: String,
    handle: tokio::runtime::Handle,
    client: Arc<Mutex<Option<Arc<rskafka::client::Client>>>>,
}

impl std::fmt::Debug for KafkaSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Brokers and topic only: the secret is never formatted, even by accident.
        f.debug_struct("KafkaSink")
            .field("brokers", &self.brokers)
            .field("topic", &self.topic)
            .finish_non_exhaustive()
    }
}

impl KafkaSink {
    pub fn new(
        brokers: Vec<String>,
        topic: impl Into<String>,
        secret: impl Into<String>,
        handle: tokio::runtime::Handle,
    ) -> Self {
        KafkaSink {
            brokers,
            topic: topic.into(),
            secret: secret.into(),
            handle,
            client: Arc::new(Mutex::new(None)),
        }
    }
}

impl SignalSink for KafkaSink {
    fn publish(&self, signal: &ConfigSignal) -> Result<(), String> {
        let (body, signature) = signed_payload(signal, &self.secret)?;
        let topic = self.topic.clone();
        let brokers = self.brokers.clone();
        let key = signal.tenant.clone();
        let client = Arc::clone(&self.client);
        self.handle.spawn(async move {
            let sent = tokio::time::timeout(
                PUBLISH_TIMEOUT,
                produce(&brokers, &client, &topic, &key, body, signature),
            )
            .await;
            match sent {
                Ok(Ok(())) => {}
                // One line, topic and reason only: no secret and no document ever reaches a log.
                Ok(Err(e)) => eprintln!("config signal: topic {topic}: {e}"),
                Err(_) => eprintln!(
                    "config signal: topic {topic}: publish abandoned after {}s",
                    PUBLISH_TIMEOUT.as_secs()
                ),
            }
        });
        Ok(())
    }
}

/// The one network call: connect (reusing a cached client when there is one), pick the partition
/// for the tenant, produce one record carrying the signature header.
async fn produce(
    brokers: &[String],
    slot: &Mutex<Option<Arc<rskafka::client::Client>>>,
    topic: &str,
    key: &str,
    body: Vec<u8>,
    signature: String,
) -> Result<(), String> {
    let cached = match slot.lock() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    let client = match cached {
        Some(client) => client,
        None => {
            let built = ClientBuilder::new(brokers.to_vec())
                .build()
                .await
                .map_err(|e| format!("connect: {e}"))?;
            let built = Arc::new(built);
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(Arc::clone(&built));
            }
            built
        }
    };

    // The partition count comes from the cluster when the topic already exists; a topic that does
    // not exist yet is produced to partition 0 with `UnknownTopicHandling::Retry`, which lets the
    // broker create it on the first publish instead of failing the signal.
    let partitions = client
        .list_topics()
        .await
        .ok()
        .and_then(|topics| topics.into_iter().find(|t| t.name == topic))
        .map(|t| t.partitions.len() as i32)
        .unwrap_or(1)
        .max(1);
    let partition = partition_for_key(key, partitions);

    let partition_client = client
        .partition_client(topic, partition, UnknownTopicHandling::Retry)
        .await
        .map_err(|e| format!("partition {topic}/{partition}: {e}"))?;

    let mut headers: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    headers.insert(SIGNATURE_HEADER.to_string(), signature.into_bytes());

    // `Utc::now()` needs chrono's `clock` feature, which rskafka does not enable; the timestamp
    // comes from the system clock and is converted, as the gateway's own publisher does it.
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0);
    let timestamp = rskafka::chrono::DateTime::from_timestamp_millis(ms)
        .ok_or_else(|| "system clock is outside the representable range".to_string())?;

    let record = Record {
        key: Some(key.as_bytes().to_vec()),
        value: Some(body),
        headers,
        timestamp,
    };
    partition_client
        .produce(vec![record], Compression::NoCompression)
        .await
        .map_err(|e| format!("produce to {topic}/{partition}: {e}"))?;
    Ok(())
}

/// Key to partition, deterministically (FNV-1a over the key, mod the partition count).
///
/// Written out rather than taken from `DefaultHasher`, which is randomly seeded per process and
/// would move a tenant's messages to a different partition on every restart — the opposite of
/// what keying by tenant is for. The same function the gateway's Kafka publisher uses.
pub fn partition_for_key(key: &str, partitions: i32) -> i32 {
    let partitions = partitions.max(1) as u64;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (h % partitions) as i32
}

/// The sink `serve()` uses, read from the environment.
///
/// `IRONSTONE_KAFKA_BROKERS` (default `127.0.0.1:9092`, comma-separated; an empty value disables
/// publishing), `IRONSTONE_CONFIG_TOPIC` (default `ironstone.gateway.config`) and the node secret
/// the message is signed with. Without a node secret there is nothing to sign with, so the sink
/// is the no-op rather than an unsigned message.
pub fn sink_from_env(
    secret: Option<String>,
    handle: tokio::runtime::Handle,
) -> Arc<dyn SignalSink> {
    let topic = match std::env::var("IRONSTONE_CONFIG_TOPIC") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => DEFAULT_TOPIC.to_string(),
    };
    let brokers: Vec<String> = match std::env::var("IRONSTONE_KAFKA_BROKERS") {
        Ok(v) if v.trim().is_empty() => Vec::new(),
        Ok(v) => v
            .split(',')
            .map(|b| b.trim().to_string())
            .filter(|b| !b.is_empty())
            .collect(),
        Err(_) => DEFAULT_BROKERS
            .split(',')
            .map(|b| b.trim().to_string())
            .filter(|b| !b.is_empty())
            .collect(),
    };
    match (secret, brokers.is_empty()) {
        (Some(secret), false) => {
            eprintln!(
                "config signal: kafka {} topic {topic} (signed with IRONSTONE_GATEWAY_NODE_SECRET)",
                brokers.join(",")
            );
            Arc::new(KafkaSink::new(brokers, topic, secret, handle))
        }
        (None, _) => {
            eprintln!(
                "config signal: no-op — IRONSTONE_GATEWAY_NODE_SECRET is unset, so nothing is published"
            );
            Arc::new(NoopSink)
        }
        (Some(_), true) => {
            eprintln!("config signal: no-op — IRONSTONE_KAFKA_BROKERS is empty");
            Arc::new(NoopSink)
        }
    }
}

/// One signal a [`RecordingSink`] captured: the signal, the exact body bytes that would have gone
/// on the wire, and their signature.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct SentSignal {
    pub signal: ConfigSignal,
    pub body: Vec<u8>,
    pub signature: String,
}

/// A sink that records instead of sending, and can be told to fail. Tests only: the real producer
/// is never constructed in a test, so `cargo test` needs no broker.
#[cfg(test)]
pub struct RecordingSink {
    secret: String,
    sent: Mutex<Vec<SentSignal>>,
    fail: bool,
}

#[cfg(test)]
impl RecordingSink {
    pub fn new(secret: &str) -> Self {
        RecordingSink {
            secret: secret.to_string(),
            sent: Mutex::new(Vec::new()),
            fail: false,
        }
    }

    /// A sink whose every publish returns an error, to prove a signal failure cannot fail a
    /// deploy.
    pub fn failing() -> Self {
        RecordingSink {
            secret: String::new(),
            sent: Mutex::new(Vec::new()),
            fail: true,
        }
    }

    pub fn sent(&self) -> Vec<SentSignal> {
        match self.sent.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

#[cfg(test)]
impl SignalSink for RecordingSink {
    fn publish(&self, signal: &ConfigSignal) -> Result<(), String> {
        if self.fail {
            return Err("recording sink configured to fail".to_string());
        }
        // The same serialise-and-sign pair the Kafka sink uses, so a captured signal proves the
        // production signing path, not a test-only one.
        let (body, signature) = signed_payload(signal, &self.secret)?;
        let mut guard = match self.sent.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.push(SentSignal {
            signal: signal.clone(),
            body,
            signature,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(kind: SignalKind) -> ConfigSignal {
        ConfigSignal {
            kind,
            tenant: "default".to_string(),
            api_id: "pets".to_string(),
            version: 2,
            revision: 3,
            sha256: "abc123".to_string(),
        }
    }

    #[test]
    fn a_signature_verifies_over_the_exact_bytes_and_nothing_else() {
        let secret = "node-secret-for-test";
        let (body, signature) =
            signed_payload(&sample(SignalKind::ApiDeployed), secret).expect("signed");
        assert!(
            verify(secret, &body, &signature),
            "the right secret verifies"
        );
        assert_eq!(signature.len(), 64, "HMAC-SHA256 is 32 bytes of hex");
        assert!(
            signature == signature.to_lowercase(),
            "the header value is lowercase hex: {signature}"
        );

        assert!(
            !verify("another-secret", &body, &signature),
            "a different key does not"
        );
        let mut tampered = body.clone();
        tampered.push(b' ');
        assert!(
            !verify(secret, &tampered, &signature),
            "one trailing byte breaks the signature"
        );
        assert!(!verify(secret, &body, "not hex at all"));
        assert!(!verify(secret, &body, "00"));
    }

    #[test]
    fn the_body_is_the_documented_json_shape() {
        let (body, _) = signed_payload(&sample(SignalKind::ApiRolledBack), "k").expect("signed");
        let parsed: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(parsed["type"], "ApiRolledBack");
        assert_eq!(parsed["tenant"], "default");
        assert_eq!(parsed["api_id"], "pets");
        assert_eq!(parsed["version"], 2);
        assert_eq!(parsed["revision"], 3);
        assert_eq!(parsed["sha256"], "abc123");
        assert_eq!(
            parsed.as_object().map(|o| o.len()),
            Some(6),
            "no document and no PII: exactly the six documented keys"
        );
    }

    #[test]
    fn the_partition_for_a_tenant_is_stable_across_calls() {
        for _ in 0..10 {
            assert_eq!(partition_for_key("acme", 3), partition_for_key("acme", 3));
        }
        assert_eq!(partition_for_key("acme", 1), 0, "one partition is always 0");
        assert!((0..3).contains(&partition_for_key("acme", 3)));
    }
}
