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

pub mod authz;
pub mod model;
pub mod openapi;
pub mod otel;
pub mod playground;
pub mod pq;
pub mod portal;
pub mod release;
pub mod store;

pub use authz::{Decision as AuthzDecision, Mode as AuthzMode, Outcome as AuthzOutcome};
pub use model::{Api, AuditEvent, Consumer, Method, Mock, Param, ParamLocation, Policies, Preset, Quota, RateLimit, Route, Status};
pub use openapi::{export_document, export_yaml, import_document, check_api, route_matches, ImportError, ImportOutcome, ImportReport};
pub use playground::{simulate, simulate_with, SimResult};
pub use portal::reference_markdown;
pub use pq::{PqIdentity, Sealed};
pub use release::{check_reason, diff_documents, document_text, release_document, sha256_hex, DeployOutcome, Target};
pub use store::{ApiSummary, DeploymentRow, NewDeployment, Stats, Store, VersionRow};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// UTC timestamp in RFC 3339, second precision — the format `posts.log` and the gateway use.
pub fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}Z")
}
