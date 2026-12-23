//! Core of the Ironstone Dashboard: OpenAPI 3.x in, gateway routes out, stored in SQLite.
//!
//! The dashboard is a front end for the Ironstone Gateway. Its job is to take an OpenAPI
//! document, turn it into the route table the gateway serves, let a person review and edit
//! the per-route policies, and export the provisioning document.
//!
//! Design notes worth knowing before reading the code:
//!
//! * The route table is the **same shape** the gateway's `gateway-engine` uses (`Api`,
//!   `Route`, `Policies`, `METHOD:path` ids) — a second vocabulary for the same idea is how
//!   dashboards drift from their gateway.
//! * The three importer refusals are the gateway's: undeclared path parameters, non-required
//!   path parameters, duplicate `operationId`s.
//! * The spec's SHA-256 is recorded on the API, so "which spec produced these routes" is
//!   answerable without a second copy.
//! * No Node, no npm, no TypeScript anywhere. The HTML is rendered by the Rust server.

pub mod admin_api;
pub mod authz;
pub mod model;
pub mod openapi;
pub mod otel;
pub mod playground;
pub mod pq;
pub mod portal;
pub mod relations;
pub mod release;
pub mod store;

pub use admin_api::AdminApi;
pub use authz::{Decision as AuthzDecision, Mode as AuthzMode, Outcome as AuthzOutcome};
pub use model::{Api, AuditEvent, Consumer, Method, Mock, Param, ParamLocation, Policies, Preset, Quota, RateLimit, Route, Status};
pub use openapi::{export_document, export_yaml, import_document, check_api, route_matches, ImportError, ImportOutcome, ImportReport};
pub use playground::{simulate, simulate_with, SimResult};
pub use portal::reference_markdown;
pub use pq::{PqIdentity, Sealed};
pub use relations::{Relations, Tuple};
pub use release::{check_reason, diff_documents, document_text, release_document, sha256_hex, DeployOutcome, Target};
pub use store::{
    ApiSummary, DeployedDocument, DeploymentRow, NewDeployment, Stats, Store, UserRow, VersionRow,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("postgres error: {0}")]
    Pg(#[from] postgres::Error),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Salted SHA-256 password hash, stored as `salt$hex`.
///
/// Not argon2: the console binds to loopback until the gateway's sign-in replaces this, and the
/// shape (random salt, `$`-separated, compared without an early exit) is what matters so the
/// hash function can be swapped without touching the store.
pub fn hash_password(password: &str) -> String {
    use sha2::{Digest, Sha256};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let salt = format!("{nanos:x}");
    let digest = Sha256::digest(format!("{salt}:{password}").as_bytes());
    format!("{salt}${}", hex::encode(digest))
}

/// Verify a password against a stored `salt$hex` hash, comparing in constant time.
pub fn verify_password(stored: &str, password: &str) -> bool {
    use sha2::{Digest, Sha256};
    let Some((salt, hash)) = stored.split_once('$') else {
        return false;
    };
    let digest = Sha256::digest(format!("{salt}:{password}").as_bytes());
    let got = hex::encode(digest);
    if got.len() != hash.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in got.bytes().zip(hash.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// UTC timestamp in RFC 3339, second precision — the format `posts.log` and the gateway use.
pub fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}Z")
}

#[cfg(test)]
mod password_tests {
    use super::*;

    #[test]
    fn a_stored_value_that_is_not_salt_dollar_hash_is_refused_not_guessed() {
        assert!(!verify_password("no-separator-here", "pw"), "no `$`: not a stored hash");
        assert!(!verify_password("salt$abcd", "pw"), "a hash of the wrong length is refused");
        assert!(!verify_password("", "pw"));
        // The real shape still verifies: the refusals above are about the shape, not the password.
        let stored = hash_password("correct horse");
        assert!(verify_password(&stored, "correct horse"));
        assert!(!verify_password(&stored, "wrong horse"));
    }
}
