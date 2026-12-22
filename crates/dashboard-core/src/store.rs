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
"#;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ApiSummary {
    pub id: String,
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
        Ok(Store { conn })
    }

    pub fn open_in_memory() -> Result<Store, Error> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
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
            "INSERT INTO apis (id, title, version, description, openapi_version, base_path,
                               upstream, spec_sha256, status, spec_text, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(id) DO UPDATE SET
               title=excluded.title, version=excluded.version, description=excluded.description,
               openapi_version=excluded.openapi_version, base_path=excluded.base_path,
               upstream=excluded.upstream, spec_sha256=excluded.spec_sha256,
               status=excluded.status, spec_text=excluded.spec_text,
               updated_at=excluded.updated_at",
            params![
                api.id,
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
            "SELECT a.id, a.title, a.version, a.status, a.upstream, a.base_path,
                    (SELECT COUNT(*) FROM routes r WHERE r.api_id = a.id), a.updated_at
             FROM apis a ORDER BY a.updated_at DESC, a.id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ApiSummary {
                id: row.get(0)?,
                title: row.get(1)?,
                version: row.get(2)?,
                status: row.get(3)?,
                upstream: row.get(4)?,
                base_path: row.get(5)?,
                routes: row.get(6)?,
                updated_at: row.get(7)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get(&self, id: &str) -> Result<Option<Api>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT id, title, version, description, openapi_version, base_path, upstream,
                        spec_sha256, status, created_at, updated_at
                 FROM apis WHERE id = ?1",
                params![id],
                |r| {
                    let status: String = r.get(8)?;
                    Ok(Api {
                        id: r.get(0)?,
                        title: r.get(1)?,
                        version: r.get(2)?,
                        description: r.get(3)?,
                        openapi_version: r.get(4)?,
                        base_path: r.get(5)?,
                        upstream: r.get(6)?,
                        spec_sha256: r.get(7)?,
                        status: Status::parse(&status).unwrap_or(Status::Draft),
                        routes: Vec::new(),
                        created_at: r.get(9)?,
                        updated_at: r.get(10)?,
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
            "SELECT a.id, a.title, a.version, a.status, a.upstream, a.base_path,
                    (SELECT COUNT(*) FROM routes r WHERE r.api_id = a.id), a.updated_at
             FROM apis a
             WHERE lower(a.id) LIKE ?1 OR lower(a.title) LIKE ?1
                OR EXISTS (SELECT 1 FROM routes r WHERE r.api_id = a.id
                           AND (lower(r.path) LIKE ?1 OR lower(r.operation_id) LIKE ?1))
             ORDER BY a.title",
        )?;
        let rows = stmt.query_map(params![needle], |row| {
            Ok(ApiSummary {
                id: row.get(0)?,
                title: row.get(1)?,
                version: row.get(2)?,
                status: row.get(3)?,
                upstream: row.get(4)?,
                base_path: row.get(5)?,
                routes: row.get(6)?,
                updated_at: row.get(7)?,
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
