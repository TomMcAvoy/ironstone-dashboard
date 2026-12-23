//! SQLite store for the dashboard: APIs, their routes, and the spec text each came from.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};

use crate::model::{Api, AuditEvent, Consumer, Policies, Route, Status};
use crate::openapi::ImportOutcome;
use crate::Error;

pub const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS apis (
    id              TEXT PRIMARY KEY,
    tenant          TEXT NOT NULL DEFAULT 'default',
    title           TEXT NOT NULL,
    version         TEXT NOT NULL,
    description     TEXT,
    openapi_version TEXT NOT NULL,
    base_path       TEXT NOT NULL,
    upstream        TEXT NOT NULL,
    spec_sha256     TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('draft','published')),
    spec_text       TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS consumers (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    email       TEXT,
    key         TEXT NOT NULL UNIQUE,
    revoked     INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subscriptions (
    consumer_id TEXT NOT NULL REFERENCES consumers(id) ON DELETE CASCADE,
    api_id      TEXT NOT NULL REFERENCES apis(id) ON DELETE CASCADE,
    PRIMARY KEY (consumer_id, api_id)
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS calls (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          TEXT NOT NULL,
    api_id      TEXT NOT NULL,
    route_id    TEXT,
    method      TEXT NOT NULL,
    path        TEXT NOT NULL,
    status      INTEGER NOT NULL,
    actor       TEXT NOT NULL DEFAULT 'dashboard'
);

CREATE TABLE IF NOT EXISTS audit (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      TEXT NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT NOT NULL,
    detail  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS routes (
    api_id          TEXT NOT NULL REFERENCES apis(id) ON DELETE CASCADE,
    id              TEXT NOT NULL,
    method          TEXT NOT NULL,
    path            TEXT NOT NULL,
    operation_id    TEXT NOT NULL,
    summary         TEXT,
    params_json     TEXT NOT NULL,
    responses_json  TEXT NOT NULL,
    upstream_path   TEXT NOT NULL,
    policies_json   TEXT NOT NULL,
    PRIMARY KEY (api_id, id)
);

-- Every deployment is a new immutable version. The version number only ever increases and is
-- never reused: there is no cap on rows here, because "deploy unlimited" means the ledger must
-- hold every deployment ever made.
CREATE TABLE IF NOT EXISTS versions (
    tenant      TEXT NOT NULL DEFAULT 'default',
    api_id      TEXT NOT NULL REFERENCES apis(id) ON DELETE CASCADE,
    version     INTEGER NOT NULL,
    sha256      TEXT NOT NULL,
    doc_json    TEXT NOT NULL,
    reason      TEXT NOT NULL,
    actor       TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (api_id, version)
);

-- The result of each delivery attempt. Kept even when the target refused it: a failed deployment
-- is evidence, not noise.
CREATE TABLE IF NOT EXISTS deployments (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant       TEXT NOT NULL DEFAULT 'default',
    api_id       TEXT NOT NULL REFERENCES apis(id) ON DELETE CASCADE,
    version      INTEGER NOT NULL,
    target       TEXT NOT NULL,
    reason       TEXT NOT NULL,
    actor        TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    finished_at  TEXT NOT NULL,
    ok           INTEGER NOT NULL,
    http_status  INTEGER,
    detail       TEXT NOT NULL DEFAULT '',
    gateway_ref  TEXT
);

CREATE INDEX IF NOT EXISTS deployments_by_api ON deployments(api_id, id DESC);

-- Console users. A user is the principal of an authorization decision; roles are the Cedar
-- attribute `roles`, the tenant is the string it compares against the resource's.
CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    tenant        TEXT NOT NULL DEFAULT 'default',
    roles         TEXT NOT NULL DEFAULT 'admin',
    password_hash TEXT NOT NULL,
    mfa_enabled   INTEGER NOT NULL DEFAULT 1,
    active        INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

-- OpenFGA-shaped relationship tuples (see relations.rs): subject, relation, object.
CREATE TABLE IF NOT EXISTS tuples (
    subject  TEXT NOT NULL,
    relation TEXT NOT NULL,
    object   TEXT NOT NULL,
    PRIMARY KEY (subject, relation, object)
);
"#;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ApiSummary {
    pub id: String,
    pub tenant: String,
    pub title: String,
    pub version: String,
    pub status: String,
    pub upstream: String,
    pub base_path: String,
    pub routes: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Stats {
    pub apis: i64,
    pub routes: i64,
    pub published: i64,
}

/// One immutable version of an API's provisioning document.
#[derive(Debug, Clone, serde::Serialize)]
pub struct VersionRow {
    pub tenant: String,
    pub api_id: String,
    pub version: i64,
    pub sha256: String,
    pub reason: String,
    pub actor: String,
    pub created_at: String,
    pub doc_json: String,
}

/// One delivery attempt for one version.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeploymentRow {
    pub id: i64,
    pub tenant: String,
    pub api_id: String,
    pub version: i64,
    pub target: String,
    pub reason: String,
    pub actor: String,
    pub requested_at: String,
    pub finished_at: String,
    pub ok: bool,
    pub http_status: Option<i64>,
    pub detail: String,
    pub gateway_ref: Option<String>,
}

/// A console user: the principal of an authorization decision.
#[derive(Debug, Clone, serde::Serialize)]
pub struct UserRow {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub tenant: String,
    pub roles: Vec<String>,
    pub mfa_enabled: bool,
    pub active: bool,
    pub password_hash: String,
    pub created_at: String,
}

/// What a caller records after a deployment attempt.
pub struct NewDeployment<'a> {
    pub tenant: &'a str,
    pub api_id: &'a str,
    pub version: i64,
    pub target: &'a str,
    pub reason: &'a str,
    pub actor: &'a str,
    pub requested_at: &'a str,
    pub finished_at: &'a str,
    pub ok: bool,
    pub http_status: Option<i64>,
    pub detail: &'a str,
    pub gateway_ref: Option<&'a str>,
}

/// Add columns that a database created by an earlier build does not have.
///
/// `CREATE TABLE IF NOT EXISTS` never alters an existing table, so a pilot database created
/// before tenancy would fail on the first query that selects `tenant`. Checked by name, not by
/// version number, so it is safe to run on every open.
fn migrate(conn: &Connection) -> Result<(), Error> {
    for table in ["apis", "versions", "deployments"] {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let names: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(|r| r.ok())
            .collect();
        if !names.iter().any(|n| n == "tenant") {
            conn.execute(
                &format!("ALTER TABLE {table} ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default'"),
                [],
            )?;
        }
    }
    Ok(())
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store, Error> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Store { conn })
    }

    pub fn open_in_memory() -> Result<Store, Error> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Store { conn })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Save an imported API, its routes, and the spec text. Replacing an existing id
    /// replaces its routes in the same transaction.
    pub fn save(&mut self, outcome: &ImportOutcome, spec_text: &str) -> Result<(), Error> {
        let api = &outcome.api;
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM routes WHERE api_id = ?1", params![api.id])?;
        tx.execute(
            "INSERT INTO apis (id, tenant, title, version, description, openapi_version, base_path,
                               upstream, spec_sha256, status, spec_text, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
             ON CONFLICT(id) DO UPDATE SET
               tenant=excluded.tenant,
               title=excluded.title, version=excluded.version, description=excluded.description,
               openapi_version=excluded.openapi_version, base_path=excluded.base_path,
               upstream=excluded.upstream, spec_sha256=excluded.spec_sha256,
               status=excluded.status, spec_text=excluded.spec_text,
               updated_at=excluded.updated_at",
            params![
                api.id,
                api.tenant,
                api.title,
                api.version,
                api.description,
                api.openapi_version,
                api.base_path,
                api.upstream,
                api.spec_sha256,
                api.status.as_str(),
                spec_text,
                api.created_at,
                api.updated_at
            ],
        )?;
        let mut ins = tx.prepare(
            "INSERT INTO routes (api_id, id, method, path, operation_id, summary, params_json,
                                 responses_json, upstream_path, policies_json)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        )?;
        for r in &api.routes {
            ins.execute(params![
                api.id,
                r.id,
                r.method.as_str(),
                r.path,
                r.operation_id,
                r.summary,
                serde_json::to_string(&r.params).unwrap_or_else(|_| "[]".into()),
                serde_json::to_string(&r.responses).unwrap_or_else(|_| "[]".into()),
                r.upstream_path,
                serde_json::to_string(&r.policies).unwrap_or_else(|_| "{}".into()),
            ])?;
        }
        drop(ins);
        tx.commit()?;
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<ApiSummary>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.tenant, a.title, a.version, a.status, a.upstream, a.base_path,
                    (SELECT COUNT(*) FROM routes r WHERE r.api_id = a.id), a.updated_at
             FROM apis a ORDER BY a.tenant, a.updated_at DESC, a.id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ApiSummary {
                id: row.get(0)?,
                tenant: row.get(1)?,
                title: row.get(2)?,
                version: row.get(3)?,
                status: row.get(4)?,
                upstream: row.get(5)?,
                base_path: row.get(6)?,
                routes: row.get(7)?,
                updated_at: row.get(8)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// One tenant's APIs.
    pub fn list_for_tenant(&self, tenant: &str) -> Result<Vec<ApiSummary>, Error> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|a| a.tenant == tenant)
            .collect())
    }

    /// The tenants that hold at least one API.
    pub fn tenants(&self) -> Result<Vec<String>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT tenant FROM apis ORDER BY tenant")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn set_tenant(&self, id: &str, tenant: &str, now: &str) -> Result<bool, Error> {
        let n = self.conn.execute(
            "UPDATE apis SET tenant = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, tenant, now],
        )?;
        Ok(n > 0)
    }

    pub fn get(&self, id: &str) -> Result<Option<Api>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT id, tenant, title, version, description, openapi_version, base_path,
                        upstream, spec_sha256, status, created_at, updated_at
                 FROM apis WHERE id = ?1",
                params![id],
                |r| {
                    let status: String = r.get(9)?;
                    Ok(Api {
                        id: r.get(0)?,
                        tenant: r.get(1)?,
                        title: r.get(2)?,
                        version: r.get(3)?,
                        description: r.get(4)?,
                        openapi_version: r.get(5)?,
                        base_path: r.get(6)?,
                        upstream: r.get(7)?,
                        spec_sha256: r.get(8)?,
                        status: Status::parse(&status).unwrap_or(Status::Draft),
                        routes: Vec::new(),
                        created_at: r.get(10)?,
                        updated_at: r.get(11)?,
                    })
                },
            )
            .optional()?;
        let Some(mut api) = row else { return Ok(None) };

        let mut stmt = self.conn.prepare(
            "SELECT id, method, path, operation_id, summary, params_json, responses_json,
                    upstream_path, policies_json
             FROM routes WHERE api_id = ?1 ORDER BY path, method",
        )?;
        api.routes = stmt
            .query_map(params![id], |r| {
                let method: String = r.get(1)?;
                let params_json: String = r.get(5)?;
                let responses_json: String = r.get(6)?;
                let policies_json: String = r.get(8)?;
                Ok(Route {
                    id: r.get(0)?,
                    method: crate::model::Method::parse(&method).unwrap_or(crate::model::Method::Get),
                    path: r.get(2)?,
                    operation_id: r.get(3)?,
                    summary: r.get(4)?,
                    params: serde_json::from_str(&params_json).unwrap_or_default(),
                    responses: serde_json::from_str(&responses_json).unwrap_or_default(),
                    upstream_path: r.get(7)?,
                    policies: serde_json::from_str(&policies_json).unwrap_or_default(),
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(Some(api))
    }

    /// The spec text the routes came from.
    pub fn spec_text(&self, id: &str) -> Result<Option<String>, Error> {
        Ok(self
            .conn
            .query_row("SELECT spec_text FROM apis WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?)
    }

    pub fn set_status(&self, id: &str, status: Status, now: &str) -> Result<bool, Error> {
        let n = self.conn.execute(
            "UPDATE apis SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, status.as_str(), now],
        )?;
        Ok(n > 0)
    }

    pub fn set_upstream(&self, id: &str, upstream: &str, now: &str) -> Result<bool, Error> {
        let n = self.conn.execute(
            "UPDATE apis SET upstream = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, upstream, now],
        )?;
        Ok(n > 0)
    }

    pub fn set_route_policies(
        &self,
        api_id: &str,
        route_id: &str,
        policies: &Policies,
        now: &str,
    ) -> Result<bool, Error> {
        let json = serde_json::to_string(policies).unwrap_or_else(|_| "{}".into());
        let n = self.conn.execute(
            "UPDATE routes SET policies_json = ?3 WHERE api_id = ?1 AND id = ?2",
            params![api_id, route_id, json],
        )?;
        if n > 0 {
            self.conn.execute(
                "UPDATE apis SET updated_at = ?2 WHERE id = ?1",
                params![api_id, now],
            )?;
        }
        Ok(n > 0)
    }

    pub fn delete(&self, id: &str) -> Result<bool, Error> {
        let n = self.conn.execute("DELETE FROM apis WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    pub fn stats(&self) -> Result<Stats, Error> {
        let apis = self.conn.query_row("SELECT COUNT(*) FROM apis", [], |r| r.get(0))?;
        let routes = self.conn.query_row("SELECT COUNT(*) FROM routes", [], |r| r.get(0))?;
        let published = self.conn.query_row(
            "SELECT COUNT(*) FROM apis WHERE status = 'published'",
            [],
            |r| r.get(0),
        )?;
        Ok(Stats {
            apis,
            routes,
            published,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openapi::import_document;

    const SPEC: &str = "openapi: 3.0.3\ninfo:\n  title: Pet Store\n  version: '1'\n\
servers:\n  - url: https://pets.internal/v1\n\
paths:\n  /pets:\n    get:\n      operationId: listPets\n      responses:\n        '200': {description: ok}\n";

    #[test]
    fn save_get_and_toggle_round_trip() {
        let mut store = Store::open_in_memory().expect("open");
        let outcome = import_document(SPEC, None, "", "2026-12-22T00:00:00Z").expect("import");
        store.save(&outcome, SPEC).expect("save");

        let stats = store.stats().expect("stats");
        assert_eq!(stats.apis, 1);
        assert_eq!(stats.routes, 1);
        assert_eq!(stats.published, 0);

        let api = store.get("pet-store").expect("get").expect("present");
        assert_eq!(api.title, "Pet Store");
        assert_eq!(api.routes.len(), 1);
        assert_eq!(api.routes[0].id, "GET:/pets");
        assert!(api.routes[0].policies.auth_required);

        assert!(store.set_status("pet-store", Status::Published, "2026-12-22T01:00:00Z").unwrap());
        let api = store.get("pet-store").expect("get").expect("present");
        assert_eq!(api.status, Status::Published);

        let mut policies = api.routes[0].policies.clone();
        policies.cache = true;
        assert!(store.set_route_policies("pet-store", "GET:/pets", &policies, "2026-12-22T02:00:00Z").unwrap());
        let api = store.get("pet-store").expect("get").expect("present");
        assert!(api.routes[0].policies.cache);

        assert!(store.delete("pet-store").unwrap());
        assert!(store.get("pet-store").unwrap().is_none());
        assert_eq!(store.stats().unwrap().routes, 0, "routes cascade with the API");
    }

    #[test]
    fn saving_the_same_id_replaces_the_routes() {
        let mut store = Store::open_in_memory().expect("open");
        let outcome = import_document(SPEC, None, "", "now").expect("import");
        store.save(&outcome, SPEC).expect("save");
        store.save(&outcome, SPEC).expect("save again");
        assert_eq!(store.stats().unwrap().routes, 1);
        assert!(store.spec_text("pet-store").unwrap().is_some());
    }

    #[test]
    fn tenant_helpers_and_a_file_backed_store() {
        let mut store = Store::open_in_memory().expect("open");
        let outcome = import_document(SPEC, None, "", "now").expect("import");
        store.save(&outcome, SPEC).expect("save");
        assert_eq!(store.tenants().unwrap(), vec!["default".to_string()]);
        assert_eq!(store.list_for_tenant("default").unwrap().len(), 1);
        assert!(store.list_for_tenant("acme").unwrap().is_empty());

        assert!(store.set_tenant("pet-store", "acme", "later").unwrap());
        assert!(!store.set_tenant("no-such-api", "acme", "later").unwrap());
        assert_eq!(store.tenants().unwrap(), vec!["acme".to_string()]);
        assert_eq!(store.list_for_tenant("acme").unwrap().len(), 1);

        // open(path) creates missing parent directories, the schema and migrations.
        let dir = std::env::temp_dir().join(format!("ironstone-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("nested").join("dashboard.db");
        let mut on_disk = Store::open(&file).expect("open a file store");
        on_disk.save(&outcome, SPEC).expect("save");
        assert!(file.exists(), "the database file was created");
        let reopened = Store::open(&file).expect("reopen the same file");
        assert!(reopened.get("pet-store").unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn consumers_subscriptions_and_user_roles_round_trip() {
        let mut store = Store::open_in_memory().expect("open");
        let outcome = import_document(SPEC, None, "", "now").expect("import");
        store.save(&outcome, SPEC).expect("save");

        // A consumer needs a name.
        assert!(matches!(store.create_consumer("   ", None, "now"), Err(Error::Invalid(_))));

        let c = store.create_consumer("Acme", Some("ops@acme.test"), "now").expect("consumer");
        assert!(c.key.starts_with("isk_"));
        assert_eq!(store.list_consumers().unwrap().len(), 1);
        assert_eq!(store.consumer_for_key(&c.key).unwrap().unwrap().id, c.id);
        assert!(store.consumer_for_key("isk_not_a_key").unwrap().is_none());

        assert!(store.subscribe(&c.id, "pet-store").unwrap());
        assert!(store.is_subscribed(&c.id, "pet-store").unwrap());
        assert_eq!(store.subscribers_of("pet-store").unwrap(), vec![(c.id.clone(), "Acme".to_string())]);
        assert!(store.unsubscribe(&c.id, "pet-store").unwrap());
        assert!(!store.is_subscribed(&c.id, "pet-store").unwrap());
        assert!(store.subscribers_of("pet-store").unwrap().is_empty());

        assert!(store.revoke_consumer(&c.id).unwrap());
        assert!(!store.revoke_consumer("c-nope").unwrap());

        store.create_user("u-1", "u1@localhost", "U1", "default", "viewer", "hash", "now").unwrap();
        assert!(store.set_user_roles("u-1", "admin,editor").unwrap());
        assert!(store.set_user_mfa("u-1", true).unwrap());
        let u = &store.list_users().unwrap()[0];
        assert!(u.roles.iter().any(|r| r == "admin"));
        assert!(u.mfa_enabled);
        assert!(!store.set_user_roles("u-nope", "admin").unwrap());
        assert!(!store.set_user_mfa("u-nope", true).unwrap());
    }

    #[test]
    fn calls_are_counted_per_api_and_per_status() {
        let mut store = Store::open_in_memory().expect("open");
        let outcome = import_document(SPEC, None, "", "now").expect("import");
        store.save(&outcome, SPEC).expect("save");
        store.record_call("t1", "pet-store", Some("GET:/pets"), "GET", "/pets", 200, "test").unwrap();
        store.record_call("t2", "pet-store", None, "POST", "/pets", 404, "test").unwrap();
        store.record_call("t3", "other-api", None, "GET", "/", 500, "test").unwrap();

        let per_status = store.calls_by_status(Some("pet-store")).unwrap();
        assert_eq!(per_status.len(), 2);
        assert!(per_status.iter().any(|s| s.status == 200 && s.count == 1));
        assert!(per_status.iter().any(|s| s.status == 404));
        let by_api = store.calls_by_api().unwrap();
        assert_eq!(by_api.len(), 2, "two APIs have recorded calls");
        assert_eq!(store.call_totals().unwrap(), 3);
    }

    #[test]
    fn missing_rows_answer_none_rather_than_an_error() {
        let mut store = Store::open_in_memory().expect("open");
        let outcome = import_document(SPEC, None, "", "now").expect("import");
        store.save(&outcome, SPEC).expect("save");
        assert!(store.get("no-such-api").unwrap().is_none());
        assert!(store.spec_text("no-such-api").unwrap().is_none());
        assert!(store.consumer_for_key("isk_nope").unwrap().is_none());
        assert!(store.get_version("no-such-api", 1).unwrap().is_none());
        assert!(store.session_user("sess-nope", "now").unwrap().is_none());
        assert!(store.user_by_id("u-nope").unwrap().is_none());
        assert!(store.latest_deployed("no-such-api").unwrap().is_none());
        store.create_user("u-1", "u1@localhost", "U1", "default", "viewer", "hash", "now").unwrap();
        store.create_session("sess-1", "u-1", "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z").unwrap();
        assert_eq!(store.session_user("sess-1", "2026-01-01T12:00:00Z").unwrap().unwrap().id, "u-1");
        assert!(store.session_user("sess-1", "2026-01-03T00:00:00Z").unwrap().is_none(), "expired");
    }

    #[test]
    fn a_database_from_before_tenancy_gains_the_tenant_column_on_open() {
        let dir = std::env::temp_dir().join(format!("ironstone-store-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE apis (id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL);
                 CREATE TABLE versions (api_id TEXT NOT NULL, version INTEGER NOT NULL,
                                        PRIMARY KEY (api_id, version));
                 CREATE TABLE deployments (id INTEGER PRIMARY KEY AUTOINCREMENT,
                                           api_id TEXT NOT NULL, version INTEGER NOT NULL);",
            )
            .unwrap();
        }
        let migrated = Store::open(&path).expect("open migrates the old schema");
        for table in ["apis", "versions", "deployments"] {
            let cols: Vec<String> = migrated
                .conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .unwrap()
                .query_map([], |r| r.get::<_, String>(1))
                .unwrap()
                .filter_map(|r| r.ok())
                .collect();
            assert!(cols.iter().any(|c| c == "tenant"), "{table} gained tenant: {cols:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deployments_are_counted_per_tenant_and_for_the_whole_estate() {
        let mut store = Store::open_in_memory().expect("open");
        let outcome = import_document(SPEC, None, "", "now").expect("import");
        store.save(&outcome, SPEC).expect("save");
        let mut d = NewDeployment {
            tenant: "acme",
            api_id: "pet-store",
            version: 1,
            target: "file",
            reason: "first deploy",
            actor: "dashboard",
            requested_at: "2026-12-23T00:00:00Z",
            finished_at: "2026-12-23T00:00:01Z",
            ok: true,
            http_status: None,
            detail: "wrote 10 bytes",
            gateway_ref: Some("acme/pets@v1"),
        };
        store.record_deployment(&d).unwrap();
        d.ok = false;
        d.tenant = "globex";
        d.version = 1;
        d.gateway_ref = None;
        store.record_deployment(&d).unwrap();
        assert_eq!(store.deployment_totals(None).unwrap(), (1, 1));
        assert_eq!(store.deployment_totals(Some("acme")).unwrap(), (1, 0));
        assert_eq!(store.deployment_totals(Some("globex")).unwrap(), (0, 1));
        assert_eq!(store.deployment_totals(Some("nobody")).unwrap(), (0, 0));
    }

    #[test]
    fn a_missing_table_is_an_error_on_every_read_and_write() {
        // Every read that goes through `?` must surface a broken schema as `Err`. An `Ok(None)` /
        // `Ok(false)` for a dropped table would render as "no such API" — a deletion the operator
        // never made — which is the one wrong answer a dashboard can give.
        let checks: Vec<(&str, Box<dyn Fn(&Store) -> bool>)> = vec![
            ("apis", Box::new(|s| s.list().is_err())),
            ("apis", Box::new(|s| s.get("pet-store").is_err())),
            ("apis", Box::new(|s| s.spec_text("pet-store").is_err())),
            ("apis", Box::new(|s| s.stats().is_err())),
            ("apis", Box::new(|s| s.list_for_tenant("acme").is_err())),
            ("apis", Box::new(|s| s.tenants().is_err())),
            (
                "routes",
                Box::new(|s| {
                    s.set_route_policies("pet-store", "r1", &Policies::default(), "now")
                        .is_err()
                }),
            ),
            ("consumers", Box::new(|s| s.consumer_for_key("k").is_err())),
            ("subscriptions", Box::new(|s| s.is_subscribed("c", "a").is_err())),
            ("settings", Box::new(|s| s.get_setting("k").is_err())),
            ("versions", Box::new(|s| s.next_version("a").is_err())),
            ("versions", Box::new(|s| s.get_version("a", 1).is_err())),
            ("versions", Box::new(|s| s.version_count("a").is_err())),
            ("sessions", Box::new(|s| s.session_user("sid", "now").is_err())),
            ("deployments", Box::new(|s| s.deployment_totals(None).is_err())),
        ];
        for (table, check) in &checks {
            let store = Store::open_in_memory().expect("memory store");
            store
                .conn()
                .execute(&format!("DROP TABLE {table}"), [])
                .unwrap_or_else(|e| panic!("drop {table}: {e}"));
            assert!(
                check(&store),
                "dropping `{table}` must be an error, not an empty answer"
            );
        }
    }

    #[test]
    fn a_stored_pq_seed_that_is_not_a_key_is_replaced_not_used() {
        let store = Store::open_in_memory().expect("memory store");
        store.set_setting("pq_seed", "not-hex").expect("write");
        let id = store.pq_identity().expect("identity");
        assert_eq!(
            store.get_setting("pq_seed").expect("read").as_deref(),
            Some(id.to_hex().as_str())
        );
        // The good seed is used as-is on the next call (no regeneration).
        assert_eq!(store.pq_identity().expect("identity").to_hex(), id.to_hex());
    }
}

impl Store {
    // ------------------------------------------------------------ consumers ----

    pub fn create_consumer(
        &self,
        name: &str,
        email: Option<&str>,
        now: &str,
    ) -> Result<Consumer, Error> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::Invalid("consumer name is required".into()));
        }
        let id = format!("c-{}", &crate::openapi::slugify(name));
        let key = new_api_key();
        self.conn.execute(
            "INSERT INTO consumers (id, name, email, key, revoked, created_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, email=excluded.email, key=excluded.key, revoked=0",
            params![id, name, email, key, now],
        )?;
        Ok(Consumer {
            id,
            name: name.to_string(),
            email: email.map(str::to_string),
            key,
            revoked: false,
            created_at: now.to_string(),
        })
    }

    pub fn list_consumers(&self) -> Result<Vec<Consumer>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, email, key, revoked, created_at FROM consumers ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Consumer {
                id: r.get(0)?,
                name: r.get(1)?,
                email: r.get(2)?,
                key: r.get(3)?,
                revoked: r.get::<_, i64>(4)? != 0,
                created_at: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// The consumer that owns this key, if the key exists and is not revoked.
    pub fn consumer_for_key(&self, key: &str) -> Result<Option<Consumer>, Error> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, name, email, key, revoked, created_at FROM consumers
                 WHERE key = ?1 AND revoked = 0",
                params![key.trim()],
                |r| {
                    Ok(Consumer {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        email: r.get(2)?,
                        key: r.get(3)?,
                        revoked: false,
                        created_at: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn revoke_consumer(&self, id: &str) -> Result<bool, Error> {
        let n = self
            .conn
            .execute("UPDATE consumers SET revoked = 1 WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    pub fn subscribe(&self, consumer_id: &str, api_id: &str) -> Result<bool, Error> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO subscriptions (consumer_id, api_id) VALUES (?1, ?2)",
            params![consumer_id, api_id],
        )?;
        Ok(n > 0)
    }

    pub fn unsubscribe(&self, consumer_id: &str, api_id: &str) -> Result<bool, Error> {
        let n = self.conn.execute(
            "DELETE FROM subscriptions WHERE consumer_id = ?1 AND api_id = ?2",
            params![consumer_id, api_id],
        )?;
        Ok(n > 0)
    }

    pub fn is_subscribed(&self, consumer_id: &str, api_id: &str) -> Result<bool, Error> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM subscriptions WHERE consumer_id = ?1 AND api_id = ?2",
            params![consumer_id, api_id],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// (consumer_id, name) for everyone subscribed to an API.
    pub fn subscribers_of(&self, api_id: &str) -> Result<Vec<(String, String)>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT c.id, c.name FROM subscriptions s JOIN consumers c ON c.id = s.consumer_id
             WHERE s.api_id = ?1 ORDER BY c.name",
        )?;
        let rows = stmt.query_map(params![api_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // ---------------------------------------------------------------- audit ----

    pub fn audit(&self, at: &str, actor: &str, action: &str, target: &str, detail: &str) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO audit (at, actor, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![at, actor, action, target, detail],
        )?;
        Ok(())
    }

    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditEvent>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT at, actor, action, target, detail FROM audit ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(AuditEvent {
                at: r.get(0)?,
                actor: r.get(1)?,
                action: r.get(2)?,
                target: r.get(3)?,
                detail: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Free-text search over APIs (id, title, version) and route paths / operation ids.
    pub fn search_apis(&self, q: &str) -> Result<Vec<ApiSummary>, Error> {
        let needle = format!("%{}%", q.trim().to_lowercase());
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.tenant, a.title, a.version, a.status, a.upstream, a.base_path,
                    (SELECT COUNT(*) FROM routes r WHERE r.api_id = a.id), a.updated_at
             FROM apis a
             WHERE lower(a.id) LIKE ?1 OR lower(a.title) LIKE ?1 OR lower(a.tenant) LIKE ?1
                OR EXISTS (SELECT 1 FROM routes r WHERE r.api_id = a.id
                           AND (lower(r.path) LIKE ?1 OR lower(r.operation_id) LIKE ?1))
             ORDER BY a.tenant, a.title",
        )?;
        let rows = stmt.query_map(params![needle], |row| {
            Ok(ApiSummary {
                id: row.get(0)?,
                tenant: row.get(1)?,
                title: row.get(2)?,
                version: row.get(3)?,
                status: row.get(4)?,
                upstream: row.get(5)?,
                base_path: row.get(6)?,
                routes: row.get(7)?,
                updated_at: row.get(8)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }
}

/// One row of the analytics summary: status code and count.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StatusCount {
    pub status: i64,
    pub count: i64,
}

impl Store {
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, Error> {
        Ok(self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// The dashboard's post-quantum identity: generated on first use and kept in `settings`.
    pub fn pq_identity(&self) -> Result<crate::pq::PqIdentity, Error> {
        if let Some(hex_seed) = self.get_setting("pq_seed")? {
            if let Ok(id) = crate::pq::PqIdentity::from_hex(&hex_seed) {
                return Ok(id);
            }
        }
        let id = crate::pq::PqIdentity::generate();
        self.set_setting("pq_seed", &id.to_hex())?;
        Ok(id)
    }

    /// Replace the dashboard's PQ identity (rotation).
    pub fn rotate_pq_identity(&self) -> Result<crate::pq::PqIdentity, Error> {
        let id = crate::pq::PqIdentity::generate();
        self.set_setting("pq_seed", &id.to_hex())?;
        Ok(id)
    }

    /// Record a playground call — the dashboard's own pilot-grade analytics. Real traffic
    /// counts come from the gateway's OpenTelemetry pipeline, not from here.
    pub fn record_call(
        &self,
        at: &str,
        api_id: &str,
        route_id: Option<&str>,
        method: &str,
        path: &str,
        status: u16,
        actor: &str,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO calls (at, api_id, route_id, method, path, status, actor)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![at, api_id, route_id, method, path, status as i64, actor],
        )?;
        Ok(())
    }

    pub fn call_totals(&self) -> Result<i64, Error> {
        Ok(self.conn.query_row("SELECT COUNT(*) FROM calls", [], |r| r.get(0))?)
    }

    pub fn calls_by_status(&self, api_id: Option<&str>) -> Result<Vec<StatusCount>, Error> {
        let mut out = Vec::new();
        match api_id {
            Some(id) => {
                let mut stmt = self.conn.prepare(
                    "SELECT status, COUNT(*) FROM calls WHERE api_id = ?1 GROUP BY status ORDER BY status",
                )?;
                let rows = stmt.query_map(params![id], |r| {
                    Ok(StatusCount { status: r.get(0)?, count: r.get(1)? })
                })?;
                for r in rows { out.push(r?); }
            }
            None => {
                let mut stmt = self.conn.prepare(
                    "SELECT status, COUNT(*) FROM calls GROUP BY status ORDER BY status",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok(StatusCount { status: r.get(0)?, count: r.get(1)? })
                })?;
                for r in rows { out.push(r?); }
            }
        }
        Ok(out)
    }

    /// (api_id, calls) for every API that has had playground traffic.
    pub fn calls_by_api(&self) -> Result<Vec<(String, i64)>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT api_id, COUNT(*) FROM calls GROUP BY api_id ORDER BY COUNT(*) DESC, api_id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// (at, api_id, method, path, status) newest first.
    pub fn recent_calls(&self, limit: usize) -> Result<Vec<(String, String, String, String, i64)>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT at, api_id, method, path, status FROM calls ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // ---------------------------------------------------------- releases ----

    /// The next version number for an API: `MAX(version) + 1`, starting at 1.
    ///
    /// Not a sequence table: the number is derived from what is stored, so a delete-then-reimport
    /// still cannot reuse a version that was ever deployed.
    pub fn next_version(&self, api_id: &str) -> Result<i64, Error> {
        let max: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM versions WHERE api_id = ?1",
            params![api_id],
            |r| r.get(0),
        )?;
        Ok(max + 1)
    }

    /// Append one immutable version. Unlimited by design: no cap, no pruning, no overwrite.
    pub fn record_version(
        &self,
        tenant: &str,
        api_id: &str,
        doc_json: &str,
        sha256: &str,
        reason: &str,
        actor: &str,
        now: &str,
    ) -> Result<i64, Error> {
        let version = self.next_version(api_id)?;
        self.conn.execute(
            "INSERT INTO versions (tenant, api_id, version, sha256, doc_json, reason, actor, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![tenant, api_id, version, sha256, doc_json, reason, actor, now],
        )?;
        Ok(version)
    }

    /// Every version of one API, newest first.
    pub fn list_versions(&self, api_id: &str) -> Result<Vec<VersionRow>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT tenant, api_id, version, sha256, reason, actor, created_at, doc_json
             FROM versions WHERE api_id = ?1 ORDER BY version DESC",
        )?;
        let rows = stmt.query_map(params![api_id], |r| {
            Ok(VersionRow {
                tenant: r.get(0)?,
                api_id: r.get(1)?,
                version: r.get(2)?,
                sha256: r.get(3)?,
                reason: r.get(4)?,
                actor: r.get(5)?,
                created_at: r.get(6)?,
                doc_json: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get_version(&self, api_id: &str, version: i64) -> Result<Option<VersionRow>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT tenant, api_id, version, sha256, reason, actor, created_at, doc_json
                 FROM versions WHERE api_id = ?1 AND version = ?2",
                params![api_id, version],
                |r| {
                    Ok(VersionRow {
                        tenant: r.get(0)?,
                        api_id: r.get(1)?,
                        version: r.get(2)?,
                        sha256: r.get(3)?,
                        reason: r.get(4)?,
                        actor: r.get(5)?,
                        created_at: r.get(6)?,
                        doc_json: r.get(7)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn version_count(&self, api_id: &str) -> Result<i64, Error> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM versions WHERE api_id = ?1",
            params![api_id],
            |r| r.get(0),
        )?;
        Ok(n)
    }

    pub fn record_deployment(&self, d: &NewDeployment<'_>) -> Result<i64, Error> {
        self.conn.execute(
            "INSERT INTO deployments (tenant, api_id, version, target, reason, actor, requested_at,
                                      finished_at, ok, http_status, detail, gateway_ref)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                d.tenant,
                d.api_id,
                d.version,
                d.target,
                d.reason,
                d.actor,
                d.requested_at,
                d.finished_at,
                d.ok as i64,
                d.http_status,
                d.detail,
                d.gateway_ref
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// The deployment ledger, newest first.
    ///
    /// `tenant` and `api_id` are the filters; either `None` widens the view. `limit = None`
    /// returns every row — the ledger is never capped, and never pruned.
    pub fn list_deployments(
        &self,
        tenant: Option<&str>,
        api_id: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Vec<DeploymentRow>, Error> {
        let limit: i64 = match limit {
            Some(n) => n as i64,
            None => -1,
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, tenant, api_id, version, target, reason, actor, requested_at, finished_at,
                    ok, http_status, detail, gateway_ref
             FROM deployments
             WHERE (?1 IS NULL OR tenant = ?1) AND (?2 IS NULL OR api_id = ?2)
             ORDER BY id DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![tenant, api_id, limit], |r| {
            Ok(DeploymentRow {
                id: r.get(0)?,
                tenant: r.get(1)?,
                api_id: r.get(2)?,
                version: r.get(3)?,
                target: r.get(4)?,
                reason: r.get(5)?,
                actor: r.get(6)?,
                requested_at: r.get(7)?,
                finished_at: r.get(8)?,
                ok: r.get::<_, i64>(9)? != 0,
                http_status: r.get(10)?,
                detail: r.get(11)?,
                gateway_ref: r.get(12)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// The most recent successful deployment for an API — what the gateway is believed to be
    /// serving. `None` means this API has never been deployed.
    pub fn latest_deployed(&self, api_id: &str) -> Result<Option<DeploymentRow>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, tenant, api_id, version, target, reason, actor, requested_at, finished_at,
                    ok, http_status, detail, gateway_ref
             FROM deployments WHERE api_id = ?1 AND ok = 1 ORDER BY id DESC LIMIT 1",
        )?;
        let mut rows = stmt.query_map(params![api_id], |r| {
            Ok(DeploymentRow {
                id: r.get(0)?,
                tenant: r.get(1)?,
                api_id: r.get(2)?,
                version: r.get(3)?,
                target: r.get(4)?,
                reason: r.get(5)?,
                actor: r.get(6)?,
                requested_at: r.get(7)?,
                finished_at: r.get(8)?,
                ok: r.get::<_, i64>(9)? != 0,
                http_status: r.get(10)?,
                detail: r.get(11)?,
                gateway_ref: r.get(12)?,
            })
        })?;
        Ok(match rows.next() {
            Some(r) => Some(r?),
            None => None,
        })
    }

    // ------------------------------------------------------------ users ----

    pub fn create_user(
        &self,
        id: &str,
        email: &str,
        display_name: &str,
        tenant: &str,
        roles: &str,
        password_hash: &str,
        now: &str,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO users (id, email, display_name, tenant, roles, password_hash, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(email) DO UPDATE SET
               display_name=excluded.display_name, tenant=excluded.tenant, roles=excluded.roles,
               password_hash=excluded.password_hash",
            params![id, email, display_name, tenant, roles, password_hash, now],
        )?;
        Ok(())
    }

    fn user_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRow> {
        let roles: String = r.get(4)?;
        Ok(UserRow {
            id: r.get(0)?,
            email: r.get(1)?,
            display_name: r.get(2)?,
            tenant: r.get(3)?,
            roles: roles
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            mfa_enabled: r.get::<_, i64>(5)? != 0,
            active: r.get::<_, i64>(6)? != 0,
            password_hash: r.get(7)?,
            created_at: r.get(8)?,
        })
    }

    pub fn list_users(&self) -> Result<Vec<UserRow>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, email, display_name, tenant, roles, mfa_enabled, active, password_hash,
                    created_at FROM users ORDER BY email",
        )?;
        let rows = stmt.query_map([], Self::user_row)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn user_by_email(&self, email: &str) -> Result<Option<UserRow>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT id, email, display_name, tenant, roles, mfa_enabled, active, password_hash,
                        created_at FROM users WHERE lower(email) = lower(?1)",
                params![email.trim()],
                Self::user_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn user_by_id(&self, id: &str) -> Result<Option<UserRow>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT id, email, display_name, tenant, roles, mfa_enabled, active, password_hash,
                        created_at FROM users WHERE id = ?1",
                params![id],
                Self::user_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn user_count(&self) -> Result<i64, Error> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        Ok(n)
    }

    pub fn set_user_roles(&self, id: &str, roles: &str) -> Result<bool, Error> {
        let n = self.conn.execute(
            "UPDATE users SET roles = ?2 WHERE id = ?1",
            params![id, roles],
        )?;
        Ok(n > 0)
    }

    pub fn set_user_mfa(&self, id: &str, on: bool) -> Result<bool, Error> {
        let n = self.conn.execute(
            "UPDATE users SET mfa_enabled = ?2 WHERE id = ?1",
            params![id, on as i64],
        )?;
        Ok(n > 0)
    }

    pub fn create_session(
        &self,
        id: &str,
        user_id: &str,
        now: &str,
        expires_at: &str,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO sessions (id, user_id, created_at, expires_at) VALUES (?1,?2,?3,?4)",
            params![id, user_id, now, expires_at],
        )?;
        Ok(())
    }

    /// The user behind a session id, if the session exists, has not expired, and the user is
    /// still active.
    pub fn session_user(&self, session_id: &str, now: &str) -> Result<Option<UserRow>, Error> {
        let user_id: Option<String> = self
            .conn
            .query_row(
                "SELECT user_id FROM sessions WHERE id = ?1 AND expires_at > ?2",
                params![session_id, now],
                |r| r.get(0),
            )
            .optional()?;
        match user_id {
            None => Ok(None),
            Some(id) => Ok(self.user_by_id(&id)?.filter(|u| u.active)),
        }
    }

    pub fn delete_session(&self, session_id: &str) -> Result<bool, Error> {
        let n = self
            .conn
            .execute("DELETE FROM sessions WHERE id = ?1", params![session_id])?;
        Ok(n > 0)
    }

    /// How many deployments have succeeded / failed, for one tenant or for the whole estate.
    pub fn deployment_totals(&self, tenant: Option<&str>) -> Result<(i64, i64), Error> {
        let ok: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM deployments WHERE ok = 1 AND (?1 IS NULL OR tenant = ?1)",
            params![tenant],
            |r| r.get(0),
        )?;
        let failed: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM deployments WHERE ok = 0 AND (?1 IS NULL OR tenant = ?1)",
            params![tenant],
            |r| r.get(0),
        )?;
        Ok((ok, failed))
    }
}

/// A new API key: `isk_` + 24 hex characters from the clock and a counter. No rand dependency,
/// and not a secret-grade source — the key is a correlation handle on an internal console; the
/// gateway's own key store is where keys are minted for production.
pub fn new_api_key() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut x = nanos ^ n.wrapping_mul(0x9E3779B97F4A7C15);
    let mut out = String::from("isk_");
    for _ in 0..24 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let nibble = (x & 0xF) as u8;
        out.push(std::char::from_digit(nibble as u32, 16).unwrap_or('0'));
    }
    out
}
