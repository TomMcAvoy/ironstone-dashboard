//! Store for the dashboard: APIs, their routes, and the spec text each came from.
//!
//! Two backends behind one API: **SQLite** (`Store::open` / `Store::open_in_memory` — the tests and
//! the laptop dev loop) and **Postgres** (`Store::connect_pg` — the deployed console on `.196`).
//! The store API is synchronous and called from handlers that never `.await` it, so the Postgres
//! client is the blocking one, behind a `Mutex`. The row and parameter abstractions (`RowV`, `Val`)
//! let every method keep its original closure shape on either backend.

use std::path::Path;
use std::sync::Mutex;

use postgres::GenericClient;
use postgres::types::private::BytesMut;
use postgres::types::{IsNull, ToSql, Type};
use rusqlite::{Connection, OptionalExtension};

use crate::Error;
use crate::model::{Api, AuditEvent, Consumer, Policies, Route, Status};
use crate::openapi::ImportOutcome;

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

-- The control plane's desired-state revision: one monotonic integer per tenant. Bumped in the
-- same transaction as a deployment that succeeded — and only then, because a refused delivery
-- did not change what the data plane should be serving. The data plane sends the revision it
-- holds as `?since=` on the pull endpoint and treats an equal answer as "current".
CREATE TABLE IF NOT EXISTS revisions (
    tenant   TEXT PRIMARY KEY,
    revision INTEGER NOT NULL
);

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

/// The schema for one backend.
///
/// The columns are written once, for SQLite, and the Postgres dialect is derived from it rather
/// than kept in a second copy that can drift. Three things are SQLite-only spellings:
///
/// * `PRAGMA` statements are dropped — Postgres has no such statement and always enforces foreign
///   keys;
/// * `INTEGER PRIMARY KEY AUTOINCREMENT` is SQLite's rowid alias; Postgres spells it
///   `BIGSERIAL PRIMARY KEY`;
/// * every remaining `INTEGER` becomes `BIGINT`. `INTEGER` is valid in Postgres (it is `int4`),
///   but `postgres` maps a Rust `i64` only to `int8` — reading an `int4` column as `i64` is a type
///   error, so the column width has to match the type every call site binds.
pub fn ddl(pg: bool) -> String {
    if !pg {
        return SCHEMA.to_string();
    }
    let mut out = String::with_capacity(SCHEMA.len() + 32);
    for line in SCHEMA.lines() {
        if line.trim_start().starts_with("PRAGMA") {
            continue;
        }
        let line = line
            .replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
            .replace("INTEGER", "BIGINT");
        out.push_str(&line);
        out.push('\n');
    }
    out
}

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

/// One API's latest successfully deployed version, as the control plane publishes it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeployedDocument {
    pub id: String,
    pub tenant: String,
    pub version: i64,
    pub sha256: String,
    /// The stamped release document text (JSON), exactly as stored in `versions.doc_json`.
    pub doc_json: String,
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
fn migrate_lite(conn: &Connection) -> Result<(), Error> {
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

/// The same upgrade on Postgres: the column is checked by name, as the SQLite path does.
///
/// `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` is not the check it looks like: it takes an
/// `ACCESS EXCLUSIVE` lock even when the column is already there, so running it on every connect
/// blocks every in-flight query from a second process starting at the same time — and deadlocks
/// with it (measured: 40P01 while two test processes connected). The `SELECT` takes no lock, and
/// a genuinely missing column is only added under the caller's advisory lock.
fn migrate_pg<C: GenericClient>(client: &mut C) -> Result<(), Error> {
    for table in ["apis", "versions", "deployments"] {
        let params: [&(dyn ToSql + Sync); 1] = [&table];
        let present = client.query_opt(
            "SELECT 1 FROM information_schema.columns
             WHERE table_schema = current_schema() AND table_name = $1 AND column_name = 'tenant'",
            &params,
        )?;
        if present.is_none() {
            client.batch_execute(&format!(
                "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS tenant TEXT NOT NULL DEFAULT 'default'"
            ))?;
        }
    }
    Ok(())
}

/// Postgres advisory-lock key for the schema DDL (`"iron"` in hex). Any constant works as long as
/// every instance of this binary uses the same one.
const SCHEMA_LOCK_ID: i64 = 0x6972_6f6e;

/// Connect and create/upgrade the schema. Called on a plain thread from `Store::connect_pg`
/// (see the comment there for why it cannot run on a tokio worker thread).
fn connect_and_migrate(url: &str) -> Result<postgres::Client, Error> {
    let mut client = postgres::Client::connect(url, postgres::NoTls)?;
    // `CREATE TABLE IF NOT EXISTS` is not concurrency-safe in Postgres: two sessions can both
    // pass the existence check and then collide on `pg_type_typname_nsp_index`. Measured: five
    // test connections starting at once hit exactly that error. An advisory transaction lock
    // serialises the DDL, so a second process starting on a fresh database waits, then sees the
    // tables and does nothing. Commit or rollback releases it.
    let schema = ddl(true);
    let mut tx = client.transaction()?;
    tx.batch_execute(&format!("SELECT pg_advisory_xact_lock({SCHEMA_LOCK_ID})"))?;
    tx.batch_execute(&schema)?;
    migrate_pg(&mut tx)?;
    tx.commit()?;
    Ok(client)
}

/// Which database the store is talking to.
///
/// One enum per process: the size difference between the two variants (a `Connection` against a
/// `Mutex<Client>` holding its own tokio runtime) buys nothing by being boxed.
#[allow(clippy::large_enum_variant)]
pub enum Backend {
    Lite(Connection),
    Pg(Mutex<postgres::Client>),
}

pub struct Store {
    backend: Backend,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Store({})", self.backend_name())
    }
}

/// One bound parameter, in the types the call sites use today.
///
/// `Bool` binds as 0/1 on both backends: every boolean column in the schema is an `INTEGER`
/// (`BIGINT` on Postgres), so a native Postgres `bool` parameter would be refused against it.
#[derive(Debug, Clone)]
pub enum Val {
    Null,
    Int(i64),
    Text(String),
    Bool(bool),
}

impl From<&str> for Val {
    fn from(v: &str) -> Val {
        Val::Text(v.to_string())
    }
}

impl From<String> for Val {
    fn from(v: String) -> Val {
        Val::Text(v)
    }
}

impl From<&String> for Val {
    fn from(v: &String) -> Val {
        Val::Text(v.clone())
    }
}

impl From<i64> for Val {
    fn from(v: i64) -> Val {
        Val::Int(v)
    }
}

impl From<bool> for Val {
    fn from(v: bool) -> Val {
        Val::Bool(v)
    }
}

impl From<Option<&str>> for Val {
    fn from(v: Option<&str>) -> Val {
        match v {
            Some(s) => Val::Text(s.to_string()),
            None => Val::Null,
        }
    }
}

impl From<Option<String>> for Val {
    fn from(v: Option<String>) -> Val {
        match v {
            Some(s) => Val::Text(s),
            None => Val::Null,
        }
    }
}

impl From<Option<i64>> for Val {
    fn from(v: Option<i64>) -> Val {
        match v {
            Some(n) => Val::Int(n),
            None => Val::Null,
        }
    }
}

/// One row from either backend, read in the column types the store uses.
pub enum RowV<'a> {
    Lite(&'a rusqlite::Row<'a>),
    Pg(&'a postgres::Row),
}

impl RowV<'_> {
    pub fn i64(&self, i: usize) -> Result<i64, Error> {
        match self {
            RowV::Lite(r) => Ok(r.get::<_, i64>(i)?),
            RowV::Pg(r) => Ok(r.try_get::<_, i64>(i)?),
        }
    }

    pub fn opt_i64(&self, i: usize) -> Result<Option<i64>, Error> {
        match self {
            RowV::Lite(r) => Ok(r.get::<_, Option<i64>>(i)?),
            RowV::Pg(r) => Ok(r.try_get::<_, Option<i64>>(i)?),
        }
    }

    pub fn text(&self, i: usize) -> Result<String, Error> {
        match self {
            RowV::Lite(r) => Ok(r.get::<_, String>(i)?),
            RowV::Pg(r) => Ok(r.try_get::<_, String>(i)?),
        }
    }

    pub fn opt_text(&self, i: usize) -> Result<Option<String>, Error> {
        match self {
            RowV::Lite(r) => Ok(r.get::<_, Option<String>>(i)?),
            RowV::Pg(r) => Ok(r.try_get::<_, Option<String>>(i)?),
        }
    }

    /// Booleans are stored as integer 0/1 on both backends.
    pub fn bool(&self, i: usize) -> Result<bool, Error> {
        Ok(self.i64(i)? != 0)
    }
}

/// Rewrite SQLite's `?` / `?n` placeholders as Postgres's `$n`.
///
/// The numbered form keeps its number: `list_deployments`, `deployment_totals` and `search_apis`
/// all use the same `?1` more than once in one statement, and a rewrite that gave every `?` a
/// fresh number would send Postgres a `$2` that no parameter is bound to.
pub fn pg_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut next = 0usize;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '?' {
            out.push(c);
            continue;
        }
        let mut digits = String::new();
        while let Some(d) = chars.peek() {
            if d.is_ascii_digit() {
                digits.push(*d);
                chars.next();
            } else {
                break;
            }
        }
        let n = match digits.parse::<usize>() {
            Ok(n) => n,
            Err(_) => {
                next += 1;
                next
            }
        };
        out.push('$');
        out.push_str(&n.to_string());
    }
    out
}

fn lite_value(v: &Val) -> rusqlite::types::Value {
    match v {
        Val::Null => rusqlite::types::Value::Null,
        Val::Int(i) => rusqlite::types::Value::Integer(*i),
        Val::Text(s) => rusqlite::types::Value::Text(s.clone()),
        Val::Bool(b) => rusqlite::types::Value::Integer(i64::from(*b)),
    }
}

fn lite_exec(conn: &Connection, sql: &str, args: &[Val]) -> Result<u64, Error> {
    let mut stmt = conn.prepare(sql)?;
    let n = stmt.execute(rusqlite::params_from_iter(args.iter().map(lite_value)))?;
    Ok(n as u64)
}

fn lite_query<T>(
    conn: &Connection,
    sql: &str,
    args: &[Val],
    mut map: impl FnMut(&RowV<'_>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(args.iter().map(lite_value)))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(map(&RowV::Lite(row))?);
    }
    Ok(out)
}

fn lite_query_opt<T>(
    conn: &Connection,
    sql: &str,
    args: &[Val],
    map: impl FnOnce(&RowV<'_>) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(args.iter().map(lite_value)))?;
    match rows.next()? {
        Some(row) => Ok(Some(map(&RowV::Lite(row))?)),
        None => Ok(None),
    }
}

/// The `NULL` parameter for Postgres.
///
/// `Option<T>` will not do: `Option<T>::accepts` is `T::accepts`, so `None::<i64>` is refused
/// against a `TEXT` column. A `$n`'s type is decided by the server after parsing the statement,
/// so a NULL has to accept every type.
#[derive(Debug)]
struct PgNull;

impl ToSql for PgNull {
    fn to_sql(
        &self,
        _ty: &Type,
        _out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        Ok(IsNull::Yes)
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }

    fn to_sql_checked(
        &self,
        _ty: &Type,
        _out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        Ok(IsNull::Yes)
    }
}

enum PgArg {
    Null(PgNull),
    Int(i64),
    Text(String),
}

impl PgArg {
    fn from_val(v: &Val) -> PgArg {
        match v {
            Val::Null => PgArg::Null(PgNull),
            Val::Int(i) => PgArg::Int(*i),
            Val::Text(s) => PgArg::Text(s.clone()),
            // Booleans are an integer column on both backends (see `Val::Bool`).
            Val::Bool(b) => PgArg::Int(i64::from(*b)),
        }
    }

    fn param(&self) -> &(dyn ToSql + Sync) {
        match self {
            PgArg::Null(v) => v,
            PgArg::Int(v) => v,
            PgArg::Text(v) => v,
        }
    }
}

fn pg_args(args: &[Val]) -> Vec<PgArg> {
    args.iter().map(PgArg::from_val).collect()
}

fn pg_refs(owned: &[PgArg]) -> Vec<&(dyn ToSql + Sync)> {
    owned.iter().map(PgArg::param).collect()
}

fn pg_exec<C: GenericClient>(client: &mut C, sql: &str, args: &[Val]) -> Result<u64, Error> {
    let sql = pg_sql(sql);
    let owned = pg_args(args);
    let params = pg_refs(&owned);
    Ok(client.execute(sql.as_str(), &params)?)
}

fn pg_query<T, C: GenericClient>(
    client: &mut C,
    sql: &str,
    args: &[Val],
    mut map: impl FnMut(&RowV<'_>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let sql = pg_sql(sql);
    let owned = pg_args(args);
    let params = pg_refs(&owned);
    let rows = client.query(sql.as_str(), &params)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(map(&RowV::Pg(row))?);
    }
    Ok(out)
}

fn pg_query_opt<T, C: GenericClient>(
    client: &mut C,
    sql: &str,
    args: &[Val],
    map: impl FnOnce(&RowV<'_>) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    let sql = pg_sql(sql);
    let owned = pg_args(args);
    let params = pg_refs(&owned);
    match client.query_opt(sql.as_str(), &params)? {
        Some(row) => Ok(Some(map(&RowV::Pg(&row))?)),
        None => Ok(None),
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Store, Error> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(&ddl(false))?;
        migrate_lite(&conn)?;
        Ok(Store {
            backend: Backend::Lite(conn),
        })
    }

    pub fn open_in_memory() -> Result<Store, Error> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(&ddl(false))?;
        migrate_lite(&conn)?;
        Ok(Store {
            backend: Backend::Lite(conn),
        })
    }

    /// Connect to the estate Postgres. Creates the schema if it is not there and runs the same
    /// `tenant`-column upgrade the SQLite path does.
    pub fn connect_pg(url: &str) -> Result<Store, Error> {
        // On a plain thread: `postgres::Client::connect` blocks on its own current-thread tokio
        // runtime, and `Runtime::block_on` panics ("Cannot start a runtime from within a
        // runtime") when it is called from a tokio worker thread — which is where `serve()` runs.
        // Measured: the console panicked on this line before the hop to a scoped thread.
        let url = url.to_string();
        let client = std::thread::scope(|scope| {
            scope
                .spawn(move || connect_and_migrate(&url))
                .join()
                .unwrap_or_else(|_| Err(Error::Invalid("postgres connect panicked".into())))
        })?;
        Ok(Store {
            backend: Backend::Pg(Mutex::new(client)),
        })
    }

    /// Which backend this store is: `"sqlite"` or `"postgres"`. Low-cardinality, for logs.
    pub fn backend_name(&self) -> &'static str {
        match &self.backend {
            Backend::Lite(_) => "sqlite",
            Backend::Pg(_) => "postgres",
        }
    }

    /// The raw SQLite connection, or `None` on Postgres.
    ///
    /// Only for tests that deliberately break the SQLite schema (`DROP TABLE ...`) or patch a row
    /// with SQLite's own SQL. Production paths go through the backend-neutral methods.
    pub fn conn_lite(&self) -> Option<&Connection> {
        match &self.backend {
            Backend::Lite(conn) => Some(conn),
            Backend::Pg(_) => None,
        }
    }

    /// Run a closure against the Postgres client on a plain OS thread.
    ///
    /// `postgres::Client` is a blocking wrapper over a current-thread tokio runtime, and
    /// `Runtime::block_on` panics ("Cannot start a runtime from within a runtime") when called
    /// from a tokio worker thread — which is where every Axum handler and `serve()` itself runs.
    /// A scoped thread carries no runtime context, so the blocking client is legal there; the
    /// mutex still serialises callers, as it would have without the hop. Measured: without this
    /// the console panicked on the first Postgres call.
    fn on_pg<T: Send>(
        &self,
        f: impl FnOnce(&mut postgres::Client) -> Result<T, Error> + Send,
    ) -> Result<T, Error> {
        match &self.backend {
            Backend::Pg(client) => std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        let mut guard = client.lock().map_err(|_| {
                            Error::Invalid("postgres connection mutex poisoned".into())
                        })?;
                        f(&mut guard)
                    })
                    .join()
                    .unwrap_or_else(|_| Err(Error::Invalid("postgres call panicked".into())))
            }),
            Backend::Lite(_) => Err(Error::Invalid("store is not postgres".into())),
        }
    }

    /// Run one statement; returns the number of rows affected.
    pub(crate) fn exec(&self, sql: &str, args: &[Val]) -> Result<u64, Error> {
        match &self.backend {
            Backend::Lite(conn) => lite_exec(conn, sql, args),
            Backend::Pg(_) => {
                let args = args.to_vec();
                self.on_pg(move |client| pg_exec(client, sql, &args))
            }
        }
    }

    pub(crate) fn query<T: Send>(
        &self,
        sql: &str,
        args: &[Val],
        map: impl FnMut(&RowV<'_>) -> Result<T, Error> + Send,
    ) -> Result<Vec<T>, Error> {
        match &self.backend {
            Backend::Lite(conn) => lite_query(conn, sql, args, map),
            Backend::Pg(_) => {
                let args = args.to_vec();
                self.on_pg(move |client| pg_query(client, sql, &args, map))
            }
        }
    }

    pub(crate) fn query_opt<T: Send>(
        &self,
        sql: &str,
        args: &[Val],
        map: impl FnOnce(&RowV<'_>) -> Result<T, Error> + Send,
    ) -> Result<Option<T>, Error> {
        match &self.backend {
            Backend::Lite(conn) => lite_query_opt(conn, sql, args, map),
            Backend::Pg(_) => {
                let args = args.to_vec();
                self.on_pg(move |client| pg_query_opt(client, sql, &args, map))
            }
        }
    }

    /// A query that must return exactly one row with one integer column.
    fn scalar_i64(&self, sql: &str, args: &[Val]) -> Result<i64, Error> {
        match self.query_opt(sql, args, |r| r.i64(0))? {
            Some(n) => Ok(n),
            None => Err(Error::Invalid("query returned no row".into())),
        }
    }

    /// Save an imported API, its routes, and the spec text. Replacing an existing id
    /// replaces its routes in the same transaction.
    pub fn save(&mut self, outcome: &ImportOutcome, spec_text: &str) -> Result<(), Error> {
        let api = &outcome.api;
        const DELETE_ROUTES: &str = "DELETE FROM routes WHERE api_id = ?1";
        const UPSERT_API: &str =
            "INSERT INTO apis (id, tenant, title, version, description, openapi_version, base_path,
                                   upstream, spec_sha256, status, spec_text, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
                 ON CONFLICT(id) DO UPDATE SET
                   tenant=excluded.tenant,
                   title=excluded.title, version=excluded.version, description=excluded.description,
                   openapi_version=excluded.openapi_version, base_path=excluded.base_path,
                   upstream=excluded.upstream, spec_sha256=excluded.spec_sha256,
                   status=excluded.status, spec_text=excluded.spec_text,
                   updated_at=excluded.updated_at";
        const INSERT_ROUTE: &str =
            "INSERT INTO routes (api_id, id, method, path, operation_id, summary, params_json,
                                     responses_json, upstream_path, policies_json)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)";
        let upsert_args: Vec<Val> = vec![
            api.id.as_str().into(),
            api.tenant.as_str().into(),
            api.title.as_str().into(),
            api.version.as_str().into(),
            api.description.as_deref().into(),
            api.openapi_version.as_str().into(),
            api.base_path.as_str().into(),
            api.upstream.as_str().into(),
            api.spec_sha256.as_str().into(),
            api.status.as_str().into(),
            spec_text.into(),
            api.created_at.as_str().into(),
            api.updated_at.as_str().into(),
        ];
        let route_args: Vec<Vec<Val>> = api
            .routes
            .iter()
            .map(|r| {
                vec![
                    api.id.as_str().into(),
                    r.id.as_str().into(),
                    r.method.as_str().into(),
                    r.path.as_str().into(),
                    r.operation_id.as_str().into(),
                    r.summary.as_deref().into(),
                    serde_json::to_string(&r.params)
                        .unwrap_or_else(|_| "[]".into())
                        .into(),
                    serde_json::to_string(&r.responses)
                        .unwrap_or_else(|_| "[]".into())
                        .into(),
                    r.upstream_path.as_str().into(),
                    serde_json::to_string(&r.policies)
                        .unwrap_or_else(|_| "{}".into())
                        .into(),
                ]
            })
            .collect();
        let delete_args: Vec<Val> = vec![api.id.as_str().into()];

        if let Backend::Lite(conn) = &mut self.backend {
            let tx = conn.transaction()?;
            lite_exec(&tx, DELETE_ROUTES, &delete_args)?;
            lite_exec(&tx, UPSERT_API, &upsert_args)?;
            for args in &route_args {
                lite_exec(&tx, INSERT_ROUTE, args)?;
            }
            tx.commit()?;
            return Ok(());
        }
        self.on_pg(move |client| {
            let mut tx = client.transaction()?;
            pg_exec(&mut tx, DELETE_ROUTES, &delete_args)?;
            pg_exec(&mut tx, UPSERT_API, &upsert_args)?;
            for args in &route_args {
                pg_exec(&mut tx, INSERT_ROUTE, args)?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn list(&self) -> Result<Vec<ApiSummary>, Error> {
        self.query(
            "SELECT a.id, a.tenant, a.title, a.version, a.status, a.upstream, a.base_path,
                    (SELECT COUNT(*) FROM routes r WHERE r.api_id = a.id), a.updated_at
             FROM apis a ORDER BY a.tenant, a.updated_at DESC, a.id",
            &[],
            |row| {
                Ok(ApiSummary {
                    id: row.text(0)?,
                    tenant: row.text(1)?,
                    title: row.text(2)?,
                    version: row.text(3)?,
                    status: row.text(4)?,
                    upstream: row.text(5)?,
                    base_path: row.text(6)?,
                    routes: row.i64(7)?,
                    updated_at: row.text(8)?,
                })
            },
        )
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
        self.query(
            "SELECT DISTINCT tenant FROM apis ORDER BY tenant",
            &[],
            |r| r.text(0),
        )
    }

    pub fn set_tenant(&self, id: &str, tenant: &str, now: &str) -> Result<bool, Error> {
        let n = self.exec(
            "UPDATE apis SET tenant = ?2, updated_at = ?3 WHERE id = ?1",
            &[id.into(), tenant.into(), now.into()],
        )?;
        Ok(n > 0)
    }

    pub fn get(&self, id: &str) -> Result<Option<Api>, Error> {
        let row = self.query_opt(
            "SELECT id, tenant, title, version, description, openapi_version, base_path,
                    upstream, spec_sha256, status, created_at, updated_at
             FROM apis WHERE id = ?1",
            &[id.into()],
            |r| {
                let status = r.text(9)?;
                Ok(Api {
                    id: r.text(0)?,
                    tenant: r.text(1)?,
                    title: r.text(2)?,
                    version: r.text(3)?,
                    description: r.opt_text(4)?,
                    openapi_version: r.text(5)?,
                    base_path: r.text(6)?,
                    upstream: r.text(7)?,
                    spec_sha256: r.text(8)?,
                    status: Status::parse(&status).unwrap_or(Status::Draft),
                    routes: Vec::new(),
                    created_at: r.text(10)?,
                    updated_at: r.text(11)?,
                })
            },
        )?;
        let Some(mut api) = row else { return Ok(None) };

        api.routes = self.query(
            "SELECT id, method, path, operation_id, summary, params_json, responses_json,
                    upstream_path, policies_json
             FROM routes WHERE api_id = ?1 ORDER BY path, method",
            &[id.into()],
            |r| {
                let method = r.text(1)?;
                let params_json = r.text(5)?;
                let responses_json = r.text(6)?;
                let policies_json = r.text(8)?;
                Ok(Route {
                    id: r.text(0)?,
                    method: crate::model::Method::parse(&method)
                        .unwrap_or(crate::model::Method::Get),
                    path: r.text(2)?,
                    operation_id: r.text(3)?,
                    summary: r.opt_text(4)?,
                    params: serde_json::from_str(&params_json).unwrap_or_default(),
                    responses: serde_json::from_str(&responses_json).unwrap_or_default(),
                    upstream_path: r.text(7)?,
                    policies: serde_json::from_str(&policies_json).unwrap_or_default(),
                })
            },
        )?;
        Ok(Some(api))
    }

    /// The spec text the routes came from.
    pub fn spec_text(&self, id: &str) -> Result<Option<String>, Error> {
        self.query_opt(
            "SELECT spec_text FROM apis WHERE id = ?1",
            &[id.into()],
            |r| r.text(0),
        )
    }

    pub fn set_status(&self, id: &str, status: Status, now: &str) -> Result<bool, Error> {
        let n = self.exec(
            "UPDATE apis SET status = ?2, updated_at = ?3 WHERE id = ?1",
            &[id.into(), status.as_str().into(), now.into()],
        )?;
        Ok(n > 0)
    }

    pub fn set_upstream(&self, id: &str, upstream: &str, now: &str) -> Result<bool, Error> {
        let n = self.exec(
            "UPDATE apis SET upstream = ?2, updated_at = ?3 WHERE id = ?1",
            &[id.into(), upstream.into(), now.into()],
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
        let n = self.exec(
            "UPDATE routes SET policies_json = ?3 WHERE api_id = ?1 AND id = ?2",
            &[api_id.into(), route_id.into(), json.into()],
        )?;
        if n > 0 {
            self.exec(
                "UPDATE apis SET updated_at = ?2 WHERE id = ?1",
                &[api_id.into(), now.into()],
            )?;
        }
        Ok(n > 0)
    }

    pub fn delete(&self, id: &str) -> Result<bool, Error> {
        let n = self.exec("DELETE FROM apis WHERE id = ?1", &[id.into()])?;
        Ok(n > 0)
    }

    pub fn stats(&self) -> Result<Stats, Error> {
        let apis = self.scalar_i64("SELECT COUNT(*) FROM apis", &[])?;
        let routes = self.scalar_i64("SELECT COUNT(*) FROM routes", &[])?;
        let published =
            self.scalar_i64("SELECT COUNT(*) FROM apis WHERE status = 'published'", &[])?;
        Ok(Stats {
            apis,
            routes,
            published,
        })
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
        self.exec(
            "INSERT INTO consumers (id, name, email, key, revoked, created_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, email=excluded.email, key=excluded.key, revoked=0",
            &[
                id.as_str().into(),
                name.into(),
                email.into(),
                key.as_str().into(),
                now.into(),
            ],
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
        self.query(
            "SELECT id, name, email, key, revoked, created_at FROM consumers ORDER BY created_at, id",
            &[],
            |r| {
                Ok(Consumer {
                    id: r.text(0)?,
                    name: r.text(1)?,
                    email: r.opt_text(2)?,
                    key: r.text(3)?,
                    revoked: r.bool(4)?,
                    created_at: r.text(5)?,
                })
            },
        )
    }

    /// The consumer that owns this key, if the key exists and is not revoked.
    pub fn consumer_for_key(&self, key: &str) -> Result<Option<Consumer>, Error> {
        self.query_opt(
            "SELECT id, name, email, key, revoked, created_at FROM consumers
             WHERE key = ?1 AND revoked = 0",
            &[key.trim().into()],
            |r| {
                Ok(Consumer {
                    id: r.text(0)?,
                    name: r.text(1)?,
                    email: r.opt_text(2)?,
                    key: r.text(3)?,
                    revoked: false,
                    created_at: r.text(5)?,
                })
            },
        )
    }

    pub fn revoke_consumer(&self, id: &str) -> Result<bool, Error> {
        let n = self.exec(
            "UPDATE consumers SET revoked = 1 WHERE id = ?1",
            &[id.into()],
        )?;
        Ok(n > 0)
    }

    pub fn subscribe(&self, consumer_id: &str, api_id: &str) -> Result<bool, Error> {
        // `INSERT OR IGNORE` is SQLite; `ON CONFLICT DO NOTHING` (no target needed) is the
        // spelling both accept.
        let n = self.exec(
            "INSERT INTO subscriptions (consumer_id, api_id) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
            &[consumer_id.into(), api_id.into()],
        )?;
        Ok(n > 0)
    }

    pub fn unsubscribe(&self, consumer_id: &str, api_id: &str) -> Result<bool, Error> {
        let n = self.exec(
            "DELETE FROM subscriptions WHERE consumer_id = ?1 AND api_id = ?2",
            &[consumer_id.into(), api_id.into()],
        )?;
        Ok(n > 0)
    }

    pub fn is_subscribed(&self, consumer_id: &str, api_id: &str) -> Result<bool, Error> {
        let n = self.scalar_i64(
            "SELECT COUNT(*) FROM subscriptions WHERE consumer_id = ?1 AND api_id = ?2",
            &[consumer_id.into(), api_id.into()],
        )?;
        Ok(n > 0)
    }

    /// (consumer_id, name) for everyone subscribed to an API.
    pub fn subscribers_of(&self, api_id: &str) -> Result<Vec<(String, String)>, Error> {
        self.query(
            "SELECT c.id, c.name FROM subscriptions s JOIN consumers c ON c.id = s.consumer_id
             WHERE s.api_id = ?1 ORDER BY c.name",
            &[api_id.into()],
            |r| Ok((r.text(0)?, r.text(1)?)),
        )
    }

    // ---------------------------------------------------------------- audit ----

    pub fn audit(
        &self,
        at: &str,
        actor: &str,
        action: &str,
        target: &str,
        detail: &str,
    ) -> Result<(), Error> {
        self.exec(
            "INSERT INTO audit (at, actor, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            &[
                at.into(),
                actor.into(),
                action.into(),
                target.into(),
                detail.into(),
            ],
        )?;
        Ok(())
    }

    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditEvent>, Error> {
        self.query(
            "SELECT at, actor, action, target, detail FROM audit ORDER BY id DESC LIMIT ?1",
            &[(limit as i64).into()],
            |r| {
                Ok(AuditEvent {
                    at: r.text(0)?,
                    actor: r.text(1)?,
                    action: r.text(2)?,
                    target: r.text(3)?,
                    detail: r.text(4)?,
                })
            },
        )
    }

    /// Free-text search over APIs (id, title, version) and route paths / operation ids.
    pub fn search_apis(&self, q: &str) -> Result<Vec<ApiSummary>, Error> {
        let needle = format!("%{}%", q.trim().to_lowercase());
        self.query(
            "SELECT a.id, a.tenant, a.title, a.version, a.status, a.upstream, a.base_path,
                    (SELECT COUNT(*) FROM routes r WHERE r.api_id = a.id), a.updated_at
             FROM apis a
             WHERE lower(a.id) LIKE ?1 OR lower(a.title) LIKE ?1 OR lower(a.tenant) LIKE ?1
                OR EXISTS (SELECT 1 FROM routes r WHERE r.api_id = a.id
                           AND (lower(r.path) LIKE ?1 OR lower(r.operation_id) LIKE ?1))
             ORDER BY a.tenant, a.title",
            &[needle.into()],
            |row| {
                Ok(ApiSummary {
                    id: row.text(0)?,
                    tenant: row.text(1)?,
                    title: row.text(2)?,
                    version: row.text(3)?,
                    status: row.text(4)?,
                    upstream: row.text(5)?,
                    base_path: row.text(6)?,
                    routes: row.i64(7)?,
                    updated_at: row.text(8)?,
                })
            },
        )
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
        self.query_opt(
            "SELECT value FROM settings WHERE key = ?1",
            &[key.into()],
            |r| r.text(0),
        )
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), Error> {
        self.exec(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            &[key.into(), value.into()],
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
        self.exec(
            "INSERT INTO calls (at, api_id, route_id, method, path, status, actor)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            &[
                at.into(),
                api_id.into(),
                route_id.into(),
                method.into(),
                path.into(),
                (status as i64).into(),
                actor.into(),
            ],
        )?;
        Ok(())
    }

    pub fn call_totals(&self) -> Result<i64, Error> {
        self.scalar_i64("SELECT COUNT(*) FROM calls", &[])
    }

    pub fn calls_by_status(&self, api_id: Option<&str>) -> Result<Vec<StatusCount>, Error> {
        match api_id {
            Some(id) => self.query(
                "SELECT status, COUNT(*) FROM calls WHERE api_id = ?1 GROUP BY status ORDER BY status",
                &[id.into()],
                |r| {
                    Ok(StatusCount {
                        status: r.i64(0)?,
                        count: r.i64(1)?,
                    })
                },
            ),
            None => self.query(
                "SELECT status, COUNT(*) FROM calls GROUP BY status ORDER BY status",
                &[],
                |r| {
                    Ok(StatusCount {
                        status: r.i64(0)?,
                        count: r.i64(1)?,
                    })
                },
            ),
        }
    }

    /// (api_id, calls) for every API that has had playground traffic.
    pub fn calls_by_api(&self) -> Result<Vec<(String, i64)>, Error> {
        self.query(
            "SELECT api_id, COUNT(*) FROM calls GROUP BY api_id ORDER BY COUNT(*) DESC, api_id",
            &[],
            |r| Ok((r.text(0)?, r.i64(1)?)),
        )
    }

    /// (at, api_id, method, path, status) newest first.
    pub fn recent_calls(
        &self,
        limit: usize,
    ) -> Result<Vec<(String, String, String, String, i64)>, Error> {
        self.query(
            "SELECT at, api_id, method, path, status FROM calls ORDER BY id DESC LIMIT ?1",
            &[(limit as i64).into()],
            |r| Ok((r.text(0)?, r.text(1)?, r.text(2)?, r.text(3)?, r.i64(4)?)),
        )
    }

    // ---------------------------------------------------------- releases ----

    /// The next version number for an API: `MAX(version) + 1`, starting at 1.
    ///
    /// Not a sequence table: the number is derived from what is stored, so a delete-then-reimport
    /// still cannot reuse a version that was ever deployed.
    pub fn next_version(&self, api_id: &str) -> Result<i64, Error> {
        let max = self.scalar_i64(
            "SELECT COALESCE(MAX(version), 0) FROM versions WHERE api_id = ?1",
            &[api_id.into()],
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
        self.exec(
            "INSERT INTO versions (tenant, api_id, version, sha256, doc_json, reason, actor, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            &[
                tenant.into(),
                api_id.into(),
                version.into(),
                sha256.into(),
                doc_json.into(),
                reason.into(),
                actor.into(),
                now.into(),
            ],
        )?;
        Ok(version)
    }

    /// Every version of one API, newest first.
    pub fn list_versions(&self, api_id: &str) -> Result<Vec<VersionRow>, Error> {
        self.query(
            "SELECT tenant, api_id, version, sha256, reason, actor, created_at, doc_json
             FROM versions WHERE api_id = ?1 ORDER BY version DESC",
            &[api_id.into()],
            |r| {
                Ok(VersionRow {
                    tenant: r.text(0)?,
                    api_id: r.text(1)?,
                    version: r.i64(2)?,
                    sha256: r.text(3)?,
                    reason: r.text(4)?,
                    actor: r.text(5)?,
                    created_at: r.text(6)?,
                    doc_json: r.text(7)?,
                })
            },
        )
    }

    pub fn get_version(&self, api_id: &str, version: i64) -> Result<Option<VersionRow>, Error> {
        self.query_opt(
            "SELECT tenant, api_id, version, sha256, reason, actor, created_at, doc_json
             FROM versions WHERE api_id = ?1 AND version = ?2",
            &[api_id.into(), version.into()],
            |r| {
                Ok(VersionRow {
                    tenant: r.text(0)?,
                    api_id: r.text(1)?,
                    version: r.i64(2)?,
                    sha256: r.text(3)?,
                    reason: r.text(4)?,
                    actor: r.text(5)?,
                    created_at: r.text(6)?,
                    doc_json: r.text(7)?,
                })
            },
        )
    }

    pub fn version_count(&self, api_id: &str) -> Result<i64, Error> {
        self.scalar_i64(
            "SELECT COUNT(*) FROM versions WHERE api_id = ?1",
            &[api_id.into()],
        )
    }

    pub fn record_deployment(&self, d: &NewDeployment<'_>) -> Result<i64, Error> {
        const INSERT: &str =
            "INSERT INTO deployments (tenant, api_id, version, target, reason, actor, requested_at,
                                          finished_at, ok, http_status, detail, gateway_ref)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)";
        let args: Vec<Val> = vec![
            d.tenant.into(),
            d.api_id.into(),
            d.version.into(),
            d.target.into(),
            d.reason.into(),
            d.actor.into(),
            d.requested_at.into(),
            d.finished_at.into(),
            (d.ok as i64).into(),
            d.http_status.into(),
            d.detail.into(),
            d.gateway_ref.into(),
        ];
        match &self.backend {
            Backend::Lite(conn) => {
                if d.ok {
                    // The deployment row and the revision bump commit together. A deployment
                    // recorded as successful with an unbumped revision would leave the data plane
                    // waiting for a change nobody will tell it about; a bump with no row would
                    // announce a deployment that was never recorded.
                    let tx = conn.unchecked_transaction()?;
                    lite_exec(&tx, INSERT, &args)?;
                    let id = tx.last_insert_rowid();
                    let bumped =
                        lite_query_opt(&tx, Self::REVISION_BUMP, &[d.tenant.into()], |r| r.i64(0))?;
                    if bumped.is_none() {
                        return Err(Error::Invalid("revision bump returned no row".into()));
                    }
                    tx.commit()?;
                    Ok(id)
                } else {
                    // A failed delivery did not change the desired state: the ledger records it,
                    // the revision does not move.
                    lite_exec(conn, INSERT, &args)?;
                    Ok(conn.last_insert_rowid())
                }
            }
            Backend::Pg(_) => {
                // SQLite's `last_insert_rowid()` has no Postgres equivalent that is safe behind a
                // shared client; the new id comes back from `RETURNING`.
                let sql = format!("{} RETURNING id", pg_sql(INSERT));
                let bump = d.ok;
                let tenant: Val = d.tenant.into();
                self.on_pg(move |client| {
                    let mut tx = client.transaction()?;
                    let id = {
                        let owned = pg_args(&args);
                        let params = pg_refs(&owned);
                        let row = tx.query_one(sql.as_str(), &params)?;
                        row.try_get::<_, i64>(0)?
                    };
                    if bump {
                        let bumped =
                            pg_query_opt(&mut tx, Self::REVISION_BUMP, &[tenant], |r| r.i64(0))?;
                        if bumped.is_none() {
                            return Err(Error::Invalid("revision bump returned no row".into()));
                        }
                    }
                    tx.commit()?;
                    Ok(id)
                })
            }
        }
    }

    /// The statement that advances one tenant's revision by exactly one and returns the new value.
    ///
    /// One statement, so two writers cannot both read 5 and both write 6: the increment happens
    /// inside the database, on the row itself. The same text runs on SQLite and Postgres — both
    /// accept the table-qualified column on the right of `DO UPDATE` and `RETURNING`.
    const REVISION_BUMP: &str = "INSERT INTO revisions (tenant, revision) VALUES (?1, 1)
         ON CONFLICT(tenant) DO UPDATE SET revision = revisions.revision + 1
         RETURNING revision";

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
        // SQLite reads `LIMIT -1` as "no limit" and rejects `LIMIT NULL` ("datatype mismatch");
        // Postgres is the exact reverse (`LIMIT -1` is an error, `LIMIT NULL` means no limit). So
        // "no limit" omits the clause rather than binding a sentinel either engine can refuse.
        //
        // The nullable filter writes `tenant = ?1` before `?1 IS NULL` on purpose: Postgres types
        // a `$n` at its first occurrence, and `?1 IS NULL` there leaves it untyped — "could not
        // determine data type of parameter $1" (measured on PG 14). The comparison pins it to TEXT.
        const BASE: &str =
            "SELECT id, tenant, api_id, version, target, reason, actor, requested_at, finished_at,
                    ok, http_status, detail, gateway_ref
             FROM deployments
             WHERE (tenant = ?1 OR ?1 IS NULL) AND (api_id = ?2 OR ?2 IS NULL)
             ORDER BY id DESC";
        let args = match limit {
            Some(n) => vec![tenant.into(), api_id.into(), (n as i64).into()],
            None => vec![tenant.into(), api_id.into()],
        };
        let sql = match limit {
            Some(_) => format!("{BASE} LIMIT ?3"),
            None => BASE.to_string(),
        };
        self.query(&sql, &args, |r| {
            Ok(DeploymentRow {
                id: r.i64(0)?,
                tenant: r.text(1)?,
                api_id: r.text(2)?,
                version: r.i64(3)?,
                target: r.text(4)?,
                reason: r.text(5)?,
                actor: r.text(6)?,
                requested_at: r.text(7)?,
                finished_at: r.text(8)?,
                ok: r.bool(9)?,
                http_status: r.opt_i64(10)?,
                detail: r.text(11)?,
                gateway_ref: r.opt_text(12)?,
            })
        })
    }

    // ------------------------------------------------------- control plane ----

    /// A tenant's control-plane revision, or 0 when nothing has ever been deployed for it.
    ///
    /// The revision is the sync marker of the control-plane/data-plane design: a monotonic
    /// integer bumped by every successful deployment (a rollback is a deployment), read by the
    /// data plane as `?since=<revision>`.
    pub fn revision(&self, tenant: &str) -> Result<i64, Error> {
        let row = self.query_opt(
            "SELECT revision FROM revisions WHERE tenant = ?1",
            &[tenant.into()],
            |r| r.i64(0),
        )?;
        Ok(row.unwrap_or(0))
    }

    /// Advance one tenant's revision by one and return the new value.
    ///
    /// Atomic on both backends: [`Self::REVISION_BUMP`] is a single `INSERT ... ON CONFLICT DO
    /// UPDATE ... RETURNING`, so there is no read-modify-write window between two writers.
    pub fn bump_revision(&self, tenant: &str) -> Result<i64, Error> {
        let row = self.query_opt(Self::REVISION_BUMP, &[tenant.into()], |r| r.i64(0))?;
        row.ok_or_else(|| Error::Invalid("revision bump returned no row".into()))
    }

    /// For every API in `tenant` that has been deployed successfully at least once: the version
    /// document of its most recent successful deployment — what the data plane should be serving.
    ///
    /// An API that was never deployed successfully is not returned (the subquery finds no
    /// deployment). A latest deployment whose version row is missing from `versions` is omitted
    /// rather than answered with an older document: the ledger says something is live that the
    /// store cannot produce, and serving the previous version would be a lie about it. That case
    /// is logged, without the document and without the node secret.
    pub fn deployed_documents(&self, tenant: &str) -> Result<Vec<DeployedDocument>, Error> {
        const SQL: &str = "SELECT a.id, a.tenant, d.version, v.sha256, v.doc_json
             FROM apis a
             JOIN deployments d ON d.id = (
                 SELECT MAX(id) FROM deployments
                 WHERE api_id = a.id AND ok = 1 AND tenant = a.tenant
             )
             LEFT JOIN versions v ON v.api_id = d.api_id AND v.version = d.version
             WHERE a.tenant = ?1
             ORDER BY a.id";
        let rows = self.query(SQL, &[tenant.into()], |r| {
            Ok((
                r.text(0)?,
                r.text(1)?,
                r.i64(2)?,
                r.opt_text(3)?,
                r.opt_text(4)?,
            ))
        })?;
        let mut out = Vec::with_capacity(rows.len());
        for (id, tenant, version, sha256, doc_json) in rows {
            match (sha256, doc_json) {
                (Some(sha256), Some(doc_json)) => out.push(DeployedDocument {
                    id,
                    tenant,
                    version,
                    sha256,
                    doc_json,
                }),
                _ => eprintln!(
                    "control-plane: {tenant}/{id} v{version} is the latest successful deployment but has no stored version document; omitted"
                ),
            }
        }
        Ok(out)
    }

    /// The most recent successful deployment for an API — what the gateway is believed to be
    /// serving. `None` means this API has never been deployed.
    pub fn latest_deployed(&self, api_id: &str) -> Result<Option<DeploymentRow>, Error> {
        self.query_opt(
            "SELECT id, tenant, api_id, version, target, reason, actor, requested_at, finished_at,
                    ok, http_status, detail, gateway_ref
             FROM deployments WHERE api_id = ?1 AND ok = 1 ORDER BY id DESC LIMIT 1",
            &[api_id.into()],
            |r| {
                Ok(DeploymentRow {
                    id: r.i64(0)?,
                    tenant: r.text(1)?,
                    api_id: r.text(2)?,
                    version: r.i64(3)?,
                    target: r.text(4)?,
                    reason: r.text(5)?,
                    actor: r.text(6)?,
                    requested_at: r.text(7)?,
                    finished_at: r.text(8)?,
                    ok: r.bool(9)?,
                    http_status: r.opt_i64(10)?,
                    detail: r.text(11)?,
                    gateway_ref: r.opt_text(12)?,
                })
            },
        )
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
        self.exec(
            "INSERT INTO users (id, email, display_name, tenant, roles, password_hash, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(email) DO UPDATE SET
               display_name=excluded.display_name, tenant=excluded.tenant, roles=excluded.roles,
               password_hash=excluded.password_hash",
            &[
                id.into(),
                email.into(),
                display_name.into(),
                tenant.into(),
                roles.into(),
                password_hash.into(),
                now.into(),
            ],
        )?;
        Ok(())
    }

    fn user_row(r: &RowV<'_>) -> Result<UserRow, Error> {
        let roles = r.text(4)?;
        Ok(UserRow {
            id: r.text(0)?,
            email: r.text(1)?,
            display_name: r.text(2)?,
            tenant: r.text(3)?,
            roles: roles
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            mfa_enabled: r.bool(5)?,
            active: r.bool(6)?,
            password_hash: r.text(7)?,
            created_at: r.text(8)?,
        })
    }

    pub fn list_users(&self) -> Result<Vec<UserRow>, Error> {
        self.query(
            "SELECT id, email, display_name, tenant, roles, mfa_enabled, active, password_hash,
                    created_at FROM users ORDER BY email",
            &[],
            Self::user_row,
        )
    }

    pub fn user_by_email(&self, email: &str) -> Result<Option<UserRow>, Error> {
        self.query_opt(
            "SELECT id, email, display_name, tenant, roles, mfa_enabled, active, password_hash,
                    created_at FROM users WHERE lower(email) = lower(?1)",
            &[email.trim().into()],
            Self::user_row,
        )
    }

    pub fn user_by_id(&self, id: &str) -> Result<Option<UserRow>, Error> {
        self.query_opt(
            "SELECT id, email, display_name, tenant, roles, mfa_enabled, active, password_hash,
                    created_at FROM users WHERE id = ?1",
            &[id.into()],
            Self::user_row,
        )
    }

    pub fn user_count(&self) -> Result<i64, Error> {
        self.scalar_i64("SELECT COUNT(*) FROM users", &[])
    }

    pub fn set_user_roles(&self, id: &str, roles: &str) -> Result<bool, Error> {
        let n = self.exec(
            "UPDATE users SET roles = ?2 WHERE id = ?1",
            &[id.into(), roles.into()],
        )?;
        Ok(n > 0)
    }

    pub fn set_user_mfa(&self, id: &str, on: bool) -> Result<bool, Error> {
        let n = self.exec(
            "UPDATE users SET mfa_enabled = ?2 WHERE id = ?1",
            &[id.into(), (on as i64).into()],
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
        self.exec(
            "INSERT INTO sessions (id, user_id, created_at, expires_at) VALUES (?1,?2,?3,?4)",
            &[id.into(), user_id.into(), now.into(), expires_at.into()],
        )?;
        Ok(())
    }

    /// The user behind a session id, if the session exists, has not expired, and the user is
    /// still active.
    pub fn session_user(&self, session_id: &str, now: &str) -> Result<Option<UserRow>, Error> {
        let user_id = self.query_opt(
            "SELECT user_id FROM sessions WHERE id = ?1 AND expires_at > ?2",
            &[session_id.into(), now.into()],
            |r| r.text(0),
        )?;
        match user_id {
            None => Ok(None),
            Some(id) => Ok(self.user_by_id(&id)?.filter(|u| u.active)),
        }
    }

    pub fn delete_session(&self, session_id: &str) -> Result<bool, Error> {
        let n = self.exec("DELETE FROM sessions WHERE id = ?1", &[session_id.into()])?;
        Ok(n > 0)
    }

    /// How many deployments have succeeded / failed, for one tenant or for the whole estate.
    pub fn deployment_totals(&self, tenant: Option<&str>) -> Result<(i64, i64), Error> {
        // `tenant = ?1` before `?1 IS NULL` for the same reason as `list_deployments`.
        let ok = self.scalar_i64(
            "SELECT COUNT(*) FROM deployments WHERE ok = 1 AND (tenant = ?1 OR ?1 IS NULL)",
            &[tenant.into()],
        )?;
        let failed = self.scalar_i64(
            "SELECT COUNT(*) FROM deployments WHERE ok = 0 AND (tenant = ?1 OR ?1 IS NULL)",
            &[tenant.into()],
        )?;
        Ok((ok, failed))
    }
}

// ------------------------------------------------------------ migration ----

/// What one table's copy did.
#[derive(Debug, Clone)]
pub struct TableCopy {
    pub table: &'static str,
    pub read: u64,
    pub inserted: u64,
}

#[derive(Clone, Copy)]
enum ColKind {
    Text,
    Int,
    OptText,
    OptInt,
}

struct TableSpec {
    name: &'static str,
    columns: &'static [(&'static str, ColKind)],
}

/// Every table of the schema, in dependency order: a referenced row is copied before the row that
/// references it (`apis` before `routes`/`versions`/`deployments`/`subscriptions`, `consumers`
/// before `subscriptions`, `users` before `sessions`).
const TABLES: &[TableSpec] = &[
    TableSpec {
        name: "apis",
        columns: &[
            ("id", ColKind::Text),
            ("tenant", ColKind::Text),
            ("title", ColKind::Text),
            ("version", ColKind::Text),
            ("description", ColKind::OptText),
            ("openapi_version", ColKind::Text),
            ("base_path", ColKind::Text),
            ("upstream", ColKind::Text),
            ("spec_sha256", ColKind::Text),
            ("status", ColKind::Text),
            ("spec_text", ColKind::Text),
            ("created_at", ColKind::Text),
            ("updated_at", ColKind::Text),
        ],
    },
    TableSpec {
        name: "routes",
        columns: &[
            ("api_id", ColKind::Text),
            ("id", ColKind::Text),
            ("method", ColKind::Text),
            ("path", ColKind::Text),
            ("operation_id", ColKind::Text),
            ("summary", ColKind::OptText),
            ("params_json", ColKind::Text),
            ("responses_json", ColKind::Text),
            ("upstream_path", ColKind::Text),
            ("policies_json", ColKind::Text),
        ],
    },
    TableSpec {
        name: "consumers",
        columns: &[
            ("id", ColKind::Text),
            ("name", ColKind::Text),
            ("email", ColKind::OptText),
            ("key", ColKind::Text),
            ("revoked", ColKind::Int),
            ("created_at", ColKind::Text),
        ],
    },
    TableSpec {
        name: "subscriptions",
        columns: &[("consumer_id", ColKind::Text), ("api_id", ColKind::Text)],
    },
    TableSpec {
        name: "versions",
        columns: &[
            ("tenant", ColKind::Text),
            ("api_id", ColKind::Text),
            ("version", ColKind::Int),
            ("sha256", ColKind::Text),
            ("doc_json", ColKind::Text),
            ("reason", ColKind::Text),
            ("actor", ColKind::Text),
            ("created_at", ColKind::Text),
        ],
    },
    TableSpec {
        name: "deployments",
        columns: &[
            ("id", ColKind::Int),
            ("tenant", ColKind::Text),
            ("api_id", ColKind::Text),
            ("version", ColKind::Int),
            ("target", ColKind::Text),
            ("reason", ColKind::Text),
            ("actor", ColKind::Text),
            ("requested_at", ColKind::Text),
            ("finished_at", ColKind::Text),
            ("ok", ColKind::Int),
            ("http_status", ColKind::OptInt),
            ("detail", ColKind::Text),
            ("gateway_ref", ColKind::OptText),
        ],
    },
    TableSpec {
        name: "revisions",
        columns: &[("tenant", ColKind::Text), ("revision", ColKind::Int)],
    },
    TableSpec {
        name: "users",
        columns: &[
            ("id", ColKind::Text),
            ("email", ColKind::Text),
            ("display_name", ColKind::Text),
            ("tenant", ColKind::Text),
            ("roles", ColKind::Text),
            ("password_hash", ColKind::Text),
            ("mfa_enabled", ColKind::Int),
            ("active", ColKind::Int),
            ("created_at", ColKind::Text),
        ],
    },
    TableSpec {
        name: "sessions",
        columns: &[
            ("id", ColKind::Text),
            ("user_id", ColKind::Text),
            ("created_at", ColKind::Text),
            ("expires_at", ColKind::Text),
        ],
    },
    TableSpec {
        name: "settings",
        columns: &[("key", ColKind::Text), ("value", ColKind::Text)],
    },
    TableSpec {
        name: "calls",
        columns: &[
            ("id", ColKind::Int),
            ("at", ColKind::Text),
            ("api_id", ColKind::Text),
            ("route_id", ColKind::OptText),
            ("method", ColKind::Text),
            ("path", ColKind::Text),
            ("status", ColKind::Int),
            ("actor", ColKind::Text),
        ],
    },
    TableSpec {
        name: "audit",
        columns: &[
            ("id", ColKind::Int),
            ("at", ColKind::Text),
            ("actor", ColKind::Text),
            ("action", ColKind::Text),
            ("target", ColKind::Text),
            ("detail", ColKind::Text),
        ],
    },
    TableSpec {
        name: "tuples",
        columns: &[
            ("subject", ColKind::Text),
            ("relation", ColKind::Text),
            ("object", ColKind::Text),
        ],
    },
];

/// Copy every table from a SQLite dashboard store into Postgres, in dependency order, with
/// `ON CONFLICT DO NOTHING`. Safe to re-run: a row already present is counted as read and not
/// inserted. The SQLite file is opened read-only — the source is never modified.
pub fn copy_sqlite_to_pg(sqlite_path: &Path, pg_url: &str) -> Result<Vec<TableCopy>, Error> {
    let source = Connection::open_with_flags(
        sqlite_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let target = Store::connect_pg(pg_url)?;
    let mut out = Vec::with_capacity(TABLES.len());
    for spec in TABLES {
        out.push(copy_table(&source, &target, spec)?);
    }
    // Rows copied with their explicit SQLite ids do not advance a `BIGSERIAL` sequence, so the
    // first `record_deployment` after a migration would collide on id 1. Reset each sequence to
    // MAX(id) + 1 (or 1 for an empty table).
    for table in ["deployments", "calls", "audit"] {
        let sql = format!(
            "SELECT setval(pg_get_serial_sequence('{table}', 'id'), \
             (SELECT COALESCE(MAX(id), 0) + 1 FROM {table}), false)"
        );
        target.exec(&sql, &[])?;
    }
    Ok(out)
}

fn copy_table(source: &Connection, target: &Store, spec: &TableSpec) -> Result<TableCopy, Error> {
    let present: Option<String> = source
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
            rusqlite::params![spec.name],
            |r| r.get(0),
        )
        .optional()?;
    if present.is_none() {
        return Ok(TableCopy {
            table: spec.name,
            read: 0,
            inserted: 0,
        });
    }

    let cols: Vec<&str> = spec.columns.iter().map(|(c, _)| *c).collect();
    let select = format!("SELECT {} FROM {}", cols.join(", "), spec.name);
    let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
    let insert = format!(
        "INSERT INTO {} ({}) VALUES ({}) ON CONFLICT DO NOTHING",
        spec.name,
        cols.join(", "),
        placeholders.join(", ")
    );

    let mut stmt = source.prepare(&select)?;
    let mut rows = stmt.query([])?;
    let mut read = 0u64;
    let mut inserted = 0u64;
    while let Some(row) = rows.next()? {
        let mut args: Vec<Val> = Vec::with_capacity(spec.columns.len());
        for (i, (_, kind)) in spec.columns.iter().enumerate() {
            let value = match kind {
                ColKind::Text | ColKind::OptText => row
                    .get::<_, Option<String>>(i)?
                    .map(Val::Text)
                    .unwrap_or(Val::Null),
                ColKind::Int | ColKind::OptInt => row
                    .get::<_, Option<i64>>(i)?
                    .map(Val::Int)
                    .unwrap_or(Val::Null),
            };
            args.push(value);
        }
        read += 1;
        inserted += target.exec(&insert, &args)?;
    }
    Ok(TableCopy {
        table: spec.name,
        read,
        inserted,
    })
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

        assert!(
            store
                .set_status("pet-store", Status::Published, "2026-12-22T01:00:00Z")
                .unwrap()
        );
        let api = store.get("pet-store").expect("get").expect("present");
        assert_eq!(api.status, Status::Published);

        let mut policies = api.routes[0].policies.clone();
        policies.cache = true;
        assert!(
            store
                .set_route_policies("pet-store", "GET:/pets", &policies, "2026-12-22T02:00:00Z")
                .unwrap()
        );
        let api = store.get("pet-store").expect("get").expect("present");
        assert!(api.routes[0].policies.cache);

        assert!(store.delete("pet-store").unwrap());
        assert!(store.get("pet-store").unwrap().is_none());
        assert_eq!(
            store.stats().unwrap().routes,
            0,
            "routes cascade with the API"
        );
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
        assert!(matches!(
            store.create_consumer("   ", None, "now"),
            Err(Error::Invalid(_))
        ));

        let c = store
            .create_consumer("Acme", Some("ops@acme.test"), "now")
            .expect("consumer");
        assert!(c.key.starts_with("isk_"));
        assert_eq!(store.list_consumers().unwrap().len(), 1);
        assert_eq!(store.consumer_for_key(&c.key).unwrap().unwrap().id, c.id);
        assert!(store.consumer_for_key("isk_not_a_key").unwrap().is_none());

        assert!(store.subscribe(&c.id, "pet-store").unwrap());
        assert!(store.is_subscribed(&c.id, "pet-store").unwrap());
        assert_eq!(
            store.subscribers_of("pet-store").unwrap(),
            vec![(c.id.clone(), "Acme".to_string())]
        );
        assert!(store.unsubscribe(&c.id, "pet-store").unwrap());
        assert!(!store.is_subscribed(&c.id, "pet-store").unwrap());
        assert!(store.subscribers_of("pet-store").unwrap().is_empty());

        assert!(store.revoke_consumer(&c.id).unwrap());
        assert!(!store.revoke_consumer("c-nope").unwrap());

        store
            .create_user(
                "u-1",
                "u1@localhost",
                "U1",
                "default",
                "viewer",
                "hash",
                "now",
            )
            .unwrap();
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
        store
            .record_call(
                "t1",
                "pet-store",
                Some("GET:/pets"),
                "GET",
                "/pets",
                200,
                "test",
            )
            .unwrap();
        store
            .record_call("t2", "pet-store", None, "POST", "/pets", 404, "test")
            .unwrap();
        store
            .record_call("t3", "other-api", None, "GET", "/", 500, "test")
            .unwrap();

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
        store
            .create_user(
                "u-1",
                "u1@localhost",
                "U1",
                "default",
                "viewer",
                "hash",
                "now",
            )
            .unwrap();
        store
            .create_session(
                "sess-1",
                "u-1",
                "2026-01-01T00:00:00Z",
                "2026-01-02T00:00:00Z",
            )
            .unwrap();
        assert_eq!(
            store
                .session_user("sess-1", "2026-01-01T12:00:00Z")
                .unwrap()
                .unwrap()
                .id,
            "u-1"
        );
        assert!(
            store
                .session_user("sess-1", "2026-01-03T00:00:00Z")
                .unwrap()
                .is_none(),
            "expired"
        );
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
        let conn = migrated.conn_lite().expect("sqlite store");
        for table in ["apis", "versions", "deployments"] {
            let cols: Vec<String> = conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .unwrap()
                .query_map([], |r| r.get::<_, String>(1))
                .unwrap()
                .filter_map(|r| r.ok())
                .collect();
            assert!(
                cols.iter().any(|c| c == "tenant"),
                "{table} gained tenant: {cols:?}"
            );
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
            (
                "subscriptions",
                Box::new(|s| s.is_subscribed("c", "a").is_err()),
            ),
            ("settings", Box::new(|s| s.get_setting("k").is_err())),
            ("versions", Box::new(|s| s.next_version("a").is_err())),
            ("versions", Box::new(|s| s.get_version("a", 1).is_err())),
            ("versions", Box::new(|s| s.version_count("a").is_err())),
            (
                "sessions",
                Box::new(|s| s.session_user("sid", "now").is_err()),
            ),
            (
                "deployments",
                Box::new(|s| s.deployment_totals(None).is_err()),
            ),
        ];
        for (table, check) in &checks {
            let store = Store::open_in_memory().expect("memory store");
            store
                .conn_lite()
                .expect("sqlite store")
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

    #[test]
    fn the_sqlite_store_names_its_backend_and_hands_over_its_connection() {
        let store = Store::open_in_memory().expect("memory store");
        assert_eq!(store.backend_name(), "sqlite");
        assert!(store.conn_lite().is_some());
    }

    #[test]
    fn pg_sql_rewrites_placeholders_and_keeps_a_reused_number() {
        assert_eq!(pg_sql("SELECT ?1, ?2"), "SELECT $1, $2");
        assert_eq!(pg_sql("VALUES (?, ?)"), "VALUES ($1, $2)");
        // `?1` twice is the same parameter: list_deployments, deployment_totals and search_apis
        // all rely on this.
        assert_eq!(
            pg_sql("WHERE (?1 IS NULL OR tenant = ?1) AND id = ?2"),
            "WHERE ($1 IS NULL OR tenant = $1) AND id = $2"
        );
    }

    #[test]
    fn the_postgres_ddl_drops_pragmas_and_rewrites_autoincrement() {
        let pg = ddl(true);
        assert!(!pg.contains("PRAGMA"), "{pg}");
        assert!(!pg.contains("AUTOINCREMENT"), "{pg}");
        assert!(pg.contains("BIGSERIAL PRIMARY KEY"), "{pg}");
        assert!(
            !pg.contains("INTEGER"),
            "every integer column is int8: {pg}"
        );
        assert!(pg.contains("BIGINT NOT NULL"), "{pg}");
        assert_eq!(ddl(false), SCHEMA, "the SQLite schema is unchanged");
    }

    #[test]
    fn the_revision_starts_at_zero_and_bumps_monotonically_per_tenant() {
        let store = Store::open_in_memory().expect("memory store");
        assert_eq!(store.revision("default").expect("revision"), 0);
        assert_eq!(store.bump_revision("default").expect("bump"), 1);
        assert_eq!(store.bump_revision("default").expect("bump"), 2);
        assert_eq!(store.revision("default").expect("revision"), 2);
        assert_eq!(
            store.revision("acme").expect("revision"),
            0,
            "a tenant's revision is its own"
        );
        assert_eq!(store.bump_revision("acme").expect("bump"), 1);
        assert_eq!(
            store.revision("default").expect("revision"),
            2,
            "bumping acme does not move default"
        );
        assert_eq!(store.bump_revision("acme").expect("bump"), 2);
        assert_eq!(store.revision("acme").expect("revision"), 2);
    }

    #[test]
    fn only_a_successful_deployment_bumps_the_revision() {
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
            ok: false,
            http_status: None,
            detail: "target refused",
            gateway_ref: None,
        };
        store
            .record_deployment(&d)
            .expect("failed deployment recorded");
        assert_eq!(
            store.revision("acme").unwrap(),
            0,
            "a failed delivery does not change the desired state"
        );
        d.ok = true;
        d.detail = "wrote 10 bytes";
        store.record_deployment(&d).expect("deployment recorded");
        assert_eq!(store.revision("acme").unwrap(), 1);
        d.ok = false;
        d.detail = "target refused again";
        d.version = 2;
        store
            .record_deployment(&d)
            .expect("failed deployment recorded");
        assert_eq!(
            store.revision("acme").unwrap(),
            1,
            "and a later failure leaves the revision where the last success put it"
        );
        assert_eq!(
            store.revision("globex").unwrap(),
            0,
            "another tenant's revision is untouched"
        );
    }

    #[test]
    fn deployed_documents_returns_the_latest_successful_version_and_skips_the_rest() {
        let mut store = Store::open_in_memory().expect("open");
        let mut outcome = import_document(SPEC, None, "", "now").expect("import");
        outcome.api.tenant = "acme".to_string();
        store.save(&outcome, SPEC).expect("save");

        // A second API in the same tenant that is never deployed, and a deployed one in another
        // tenant that must not appear in acme's answer.
        let mut second = import_document(SPEC, Some("pet-store-2"), "", "now").expect("import 2");
        second.api.tenant = "acme".to_string();
        store.save(&second, SPEC).expect("save 2");
        let mut other =
            import_document(SPEC, Some("pet-store-globex"), "", "now").expect("import 3");
        other.api.tenant = "globex".to_string();
        store.save(&other, SPEC).expect("save 3");

        assert_eq!(
            store
                .record_version(
                    "acme",
                    "pet-store",
                    r#"{"version":1}"#,
                    "sha-v1",
                    "reason one long enough",
                    "dashboard",
                    "now"
                )
                .expect("v1"),
            1
        );
        assert_eq!(
            store
                .record_version(
                    "acme",
                    "pet-store",
                    r#"{"version":2}"#,
                    "sha-v2",
                    "reason two long enough",
                    "dashboard",
                    "now"
                )
                .expect("v2"),
            2
        );
        for (version, ok) in [(1, true), (2, true), (2, false)] {
            store
                .record_deployment(&NewDeployment {
                    tenant: "acme",
                    api_id: "pet-store",
                    version,
                    target: "file",
                    reason: "a deployment",
                    actor: "dashboard",
                    requested_at: "now",
                    finished_at: "now",
                    ok,
                    http_status: None,
                    detail: "",
                    gateway_ref: None,
                })
                .expect("record deployment");
        }
        store
            .record_version(
                "globex",
                "pet-store-globex",
                r#"{"version":"globex"}"#,
                "sha-globex",
                "reason long enough",
                "dashboard",
                "now",
            )
            .expect("globex v1");
        store
            .record_deployment(&NewDeployment {
                tenant: "globex",
                api_id: "pet-store-globex",
                version: 1,
                target: "file",
                reason: "a deployment",
                actor: "dashboard",
                requested_at: "now",
                finished_at: "now",
                ok: true,
                http_status: None,
                detail: "",
                gateway_ref: None,
            })
            .expect("globex deployment");

        let docs = store.deployed_documents("acme").expect("documents");
        assert_eq!(docs.len(), 1, "only the deployed API of acme: {docs:?}");
        assert_eq!(docs[0].id, "pet-store");
        assert_eq!(docs[0].tenant, "acme");
        assert_eq!(
            docs[0].version, 2,
            "the latest successful deployment, not the first"
        );
        assert_eq!(docs[0].sha256, "sha-v2");
        assert_eq!(docs[0].doc_json, r#"{"version":2}"#);

        // A deployment whose version row is missing is omitted rather than answered with v2.
        store
            .record_deployment(&NewDeployment {
                tenant: "acme",
                api_id: "pet-store-2",
                version: 7,
                target: "file",
                reason: "a deployment with no stored document",
                actor: "dashboard",
                requested_at: "now",
                finished_at: "now",
                ok: true,
                http_status: None,
                detail: "",
                gateway_ref: None,
            })
            .expect("deployment without a version row");
        let docs = store.deployed_documents("acme").expect("documents");
        assert_eq!(
            docs.len(),
            1,
            "an API whose latest deployment has no document is omitted, not served stale: {docs:?}"
        );
        assert_eq!(docs[0].id, "pet-store");
    }

    // ------------------------------------------------------------ postgres ----
    //
    // These run only when `IRONSTONE_TEST_PG_URL` points at a database the test may write to.
    // Unset — an offline `cargo test` on a laptop, the normal case — each returns early, the same
    // rule that makes the OTLP exporter a no-op without an endpoint. The database is shared between
    // runs, so every row written here carries an id unique to this process.

    fn pg_store() -> Option<Store> {
        let url = std::env::var("IRONSTONE_TEST_PG_URL").ok()?;
        if url.trim().is_empty() {
            return None;
        }
        Some(Store::connect_pg(url.trim()).expect("connect to IRONSTONE_TEST_PG_URL"))
    }

    fn unique(what: &str) -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(1);
        let n = N.fetch_add(1, Ordering::Relaxed);
        format!("{what}-{}-{n}", std::process::id())
    }

    fn pg_spec(id: &str) -> String {
        format!(
            "openapi: 3.0.3\ninfo:\n  title: PG {id}\n  version: '1'\n\
servers:\n  - url: https://pg.internal/v1\n\
paths:\n  /ping:\n    get:\n      operationId: ping\n      responses:\n        '200': {{description: ok}}\n"
        )
    }

    #[test]
    fn pg_schema_is_created_and_connect_is_repeatable() {
        let Some(store) = pg_store() else { return };
        assert_eq!(store.backend_name(), "postgres");
        assert!(
            store.conn_lite().is_none(),
            "the raw SQLite connection is not available"
        );
        assert!(
            store.stats().is_ok(),
            "the schema exists and every table is queryable"
        );
        // migrate runs on every connect: a second connection must be a no-op, not an error.
        let url = std::env::var("IRONSTONE_TEST_PG_URL").expect("url");
        assert!(Store::connect_pg(url.trim()).is_ok());
    }

    #[test]
    fn pg_save_list_get_of_an_api() {
        let Some(mut store) = pg_store() else { return };
        let id = unique("pg-api");
        let spec = pg_spec(&id);
        let mut outcome =
            import_document(&spec, Some(&id), "", "2026-12-23T00:00:00Z").expect("import");
        outcome.api.tenant = "pgtest".to_string();
        store.save(&outcome, &spec).expect("save");

        let listed = store.list().expect("list");
        assert!(listed.iter().any(|a| a.id == id), "the saved API is listed");
        let got = store.get(&id).expect("get").expect("present");
        assert_eq!(got.title, format!("PG {id}"));
        assert_eq!(got.routes.len(), 1);
        assert_eq!(got.tenant, "pgtest");

        assert!(
            store
                .set_status(&id, Status::Published, "2026-12-23T00:01:00Z")
                .unwrap()
        );
        assert_eq!(store.get(&id).unwrap().unwrap().status, Status::Published);

        assert!(store.delete(&id).unwrap());
        assert!(store.get(&id).unwrap().is_none());
    }

    #[test]
    fn pg_consumer_key_and_subscription() {
        let Some(mut store) = pg_store() else { return };
        let id = unique("pg-api");
        let spec = pg_spec(&id);
        let outcome =
            import_document(&spec, Some(&id), "", "2026-12-23T00:00:00Z").expect("import");
        store.save(&outcome, &spec).expect("save");

        let name = unique("PG Consumer");
        let c = store
            .create_consumer(&name, Some("ops@pg.test"), "2026-12-23T00:00:00Z")
            .expect("consumer");
        assert_eq!(
            store
                .consumer_for_key(&c.key)
                .expect("lookup")
                .expect("present")
                .id,
            c.id
        );
        assert!(store.consumer_for_key("isk_not_a_key").unwrap().is_none());

        assert!(store.subscribe(&c.id, &id).unwrap());
        assert!(store.is_subscribed(&c.id, &id).unwrap());
        assert!(
            !store.subscribe(&c.id, &id).unwrap(),
            "a second subscribe inserts nothing"
        );
        assert!(store.unsubscribe(&c.id, &id).unwrap());
        assert!(!store.is_subscribed(&c.id, &id).unwrap());

        assert!(store.delete(&id).unwrap());
    }

    #[test]
    fn pg_calls_are_recorded_and_counted() {
        let Some(store) = pg_store() else { return };
        let api = unique("pg-api");
        let before = store.call_totals().expect("totals");
        store
            .record_call(
                "2026-12-23T00:00:00Z",
                &api,
                Some("GET:/x"),
                "GET",
                "/x",
                200,
                "pg-test",
            )
            .unwrap();
        store
            .record_call(
                "2026-12-23T00:00:01Z",
                &api,
                None,
                "POST",
                "/x",
                404,
                "pg-test",
            )
            .unwrap();
        let after = store.call_totals().expect("totals");
        assert!(
            after >= before + 2,
            "two calls were recorded: {before} -> {after}"
        );

        let per_status = store.calls_by_status(Some(&api)).expect("by status");
        assert_eq!(per_status.len(), 2);
        assert!(per_status.iter().any(|s| s.status == 200 && s.count == 1));
        assert!(per_status.iter().any(|s| s.status == 404 && s.count == 1));
    }

    #[test]
    fn pg_version_and_deployment_rows() {
        let Some(mut store) = pg_store() else { return };
        let id = unique("pg-api");
        let spec = pg_spec(&id);
        let outcome =
            import_document(&spec, Some(&id), "", "2026-12-23T00:00:00Z").expect("import");
        store.save(&outcome, &spec).expect("save");

        let v = store
            .record_version(
                "pgtest",
                &id,
                "{}",
                "sha",
                "a reason long enough",
                "pg-test",
                "2026-12-23T00:00:00Z",
            )
            .expect("record version");
        assert_eq!(v, 1);
        assert_eq!(store.next_version(&id).unwrap(), 2);
        let got = store
            .get_version(&id, 1)
            .expect("get version")
            .expect("present");
        assert_eq!(got.api_id, id);
        assert_eq!(store.list_versions(&id).expect("versions").len(), 1);

        let d = NewDeployment {
            tenant: "pgtest",
            api_id: &id,
            version: 1,
            target: "file",
            reason: "pg test deploy",
            actor: "pg-test",
            requested_at: "2026-12-23T00:00:00Z",
            finished_at: "2026-12-23T00:00:01Z",
            ok: true,
            http_status: None,
            detail: "wrote 0 bytes",
            gateway_ref: None,
        };
        let did = store.record_deployment(&d).expect("deployment");
        assert!(did > 0, "RETURNING id gives the new deployment id");
        let latest = store
            .latest_deployed(&id)
            .expect("latest")
            .expect("present");
        assert_eq!(latest.id, did);
        assert_eq!(
            store
                .list_deployments(Some("pgtest"), Some(&id), None)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store.list_deployments(None, None, Some(1)).unwrap().len(),
            1
        );

        assert!(store.delete(&id).unwrap());
    }

    #[test]
    fn pg_user_and_session() {
        let Some(store) = pg_store() else { return };
        let uid = unique("u-pg");
        let email = format!("{uid}@pg.test");
        store
            .create_user(
                &uid,
                &email,
                "PG User",
                "pgtest",
                "admin",
                "hash",
                "2026-12-23T00:00:00Z",
            )
            .unwrap();
        let u = store.user_by_id(&uid).expect("by id").expect("present");
        assert_eq!(u.email, email);
        assert_eq!(
            store
                .user_by_email(&email)
                .expect("by email")
                .expect("present")
                .id,
            uid
        );

        let sid = unique("s-pg");
        store
            .create_session(&sid, &uid, "2026-12-23T00:00:00Z", "2026-12-24T00:00:00Z")
            .unwrap();
        let who = store
            .session_user(&sid, "2026-12-23T12:00:00Z")
            .expect("session")
            .expect("present");
        assert_eq!(who.id, uid);
        assert!(
            store
                .session_user(&sid, "2026-12-25T00:00:00Z")
                .unwrap()
                .is_none(),
            "expired"
        );
        assert!(store.delete_session(&sid).unwrap());
        assert!(
            store
                .session_user(&sid, "2026-12-23T12:00:00Z")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pg_revision_and_deployed_documents() {
        let Some(mut store) = pg_store() else { return };
        let id = unique("pg-api");
        let tenant = unique("pg-rev");
        let spec = pg_spec(&id);
        let mut outcome =
            import_document(&spec, Some(&id), "", "2026-12-23T00:00:00Z").expect("import");
        outcome.api.tenant = tenant.clone();
        store.save(&outcome, &spec).expect("save");

        assert_eq!(store.revision(&tenant).expect("revision"), 0);
        assert_eq!(store.bump_revision(&tenant).expect("bump"), 1);
        assert_eq!(store.revision(&tenant).expect("revision"), 1);

        let v = store
            .record_version(
                &tenant,
                &id,
                r#"{"doc":"pg"}"#,
                "sha-pg",
                "pg revision test",
                "pg-test",
                "2026-12-23T00:00:00Z",
            )
            .expect("record version");
        let d = NewDeployment {
            tenant: &tenant,
            api_id: &id,
            version: v,
            target: "file",
            reason: "pg test deploy",
            actor: "pg-test",
            requested_at: "2026-12-23T00:00:00Z",
            finished_at: "2026-12-23T00:00:01Z",
            ok: false,
            http_status: None,
            detail: "refused",
            gateway_ref: None,
        };
        store.record_deployment(&d).expect("failed deployment");
        assert_eq!(
            store.revision(&tenant).expect("revision"),
            1,
            "a failed deployment does not bump the revision on postgres either"
        );
        assert!(
            store
                .deployed_documents(&tenant)
                .expect("documents")
                .is_empty(),
            "a failed deployment is not published"
        );

        let ok = NewDeployment {
            ok: true,
            detail: "wrote 10 bytes",
            ..d
        };
        store.record_deployment(&ok).expect("successful deployment");
        assert_eq!(
            store.revision(&tenant).expect("revision"),
            2,
            "a successful deployment bumps the revision in the deployment's transaction"
        );
        let docs = store.deployed_documents(&tenant).expect("documents");
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].id, id);
        assert_eq!(docs[0].tenant, tenant);
        assert_eq!(docs[0].version, v);
        assert_eq!(docs[0].sha256, "sha-pg");
        assert_eq!(docs[0].doc_json, r#"{"doc":"pg"}"#);

        assert!(store.delete(&id).unwrap());
    }
}
