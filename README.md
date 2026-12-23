# ironstone-dashboard

The front end for the **Ironstone Gateway**: import an OpenAPI 3.x specification, review the
gateway routes it produces, set the per-route policies, manage consumers and keys, test a
request in the playground, read the generated developer reference, export the provisioning
document — all in one **Rust** binary with server-rendered HTML. No Node, no npm, no
TypeScript, no bundler.

## Quick start

```sh
cargo run -p dashboard-api -- --db data/dashboard.db --addr 127.0.0.1:8096
# http://127.0.0.1:8096
```

Port **8096** sits in the project dev-server range (8081–8099); 8080 belongs to the identity
gateway on the shared host and 8095 to the `scottish-mathematics` site.

```sh
cargo test --workspace     # 74 tests

scripts/e2e-authz.sh       # 64 end-to-end checks against a live server (worth running before a release)
```

```sh
# deployments: where the provisioning document goes (default: a directory)
IRONSTONE_DEPLOY_DIR=data/deploy cargo run -p dashboard-api -- --db data/dashboard.db
# or POST it to the gateway admin API (tenant rides as ?tenant_id= and a header)
IRONSTONE_GATEWAY_DEPLOY_URL=http://127.0.0.1:8080/api/admin/provisioning/documents \
IRONSTONE_GATEWAY_ADMIN_TOKEN=... cargo run -p dashboard-api -- --db data/dashboard.db
```

## What is in here

| Path | What it is |
|------|-----------|
| [`crates/dashboard-core`](crates/dashboard-core/src/lib.rs) | OpenAPI 3.x importer (YAML or JSON), the route model, policy model, playground simulation, portal reference, SQLite store |
| [`crates/dashboard-api`](crates/dashboard-api/src/lib.rs) | Axum server: HTML pages, mutation handlers, JSON/YAML export, trace context |
| [`examples/petstore.yaml`](examples/petstore.yaml), [`examples/rag-api.yaml`](examples/rag-api.yaml) | Demo OpenAPI 3.x specs: the pet store, and the health-system RAG API |
| [`docs/05-rag-health-system.md`](docs/05-rag-health-system.md) | LLM RAG for a health system **without GCP**: pgvector, self-hosted DeepSeek, gateway, Forge, Vault |
| [`docs/06-sprint-plan.md`](docs/06-sprint-plan.md) | Six two-week sprints with exit tests — Sprint 1 under way |
| [`docs/07-model-hosting.md`](docs/07-model-hosting.md) | Where the model runs: estate hardware measured, and the budget answer (used 2× RTX 3090 48 GB vs OVHcloud CA `l40s-90`) |

## What it does today

- **Import** an OpenAPI 3.x document (YAML or JSON) by paste, with an optional API id and
  default upstream. The spec is validated first; a spec that disagrees with itself is refused
  with the reason, never guessed at.
- **Routes** — one row per operation: method, path template, operationId, upstream path,
  status codes, and the policy summary.
- **Endpoint designer** — per-route policy switches (auth, rate limit requests/window, cache,
  CORS, OpenTelemetry span), saved per route, with an audit line each time.
- **Consumers and keys** — create a consumer (optionally subscribing it to an API), get a key,
  revoke it.
- **Playground** — type a method and a concrete path, optionally a key: the dashboard tells
  you what the gateway would answer (404, 401, 403, 200/201), why, and where it would
  forward to. The base path is stripped the way the gateway strips it.
- **Developer reference** — generated from the route table (`/portal/{id}`, raw markdown at
  `/portal/{id}/reference.md`).
- **Export** — the provisioning document in JSON or YAML, plus the original spec.
- **Lifecycle** — draft → published; clone; delete.
- **Audit** — every change recorded, newest first.
- **Search** across API ids, titles, route paths and operationIds.
- **Post-quantum** — ML-DSA-65 identity (`irst1…` address), signed export (`/apis/{id}/export.sig`),
  ML-KEM-768 sealed export (`/apis/{id}/export.pq`), `pq_required` route policy answering
  **426** without an envelope; `/pq` shows and rotates the identity.
- **OpenTelemetry** — `traceparent` in and out, low-cardinality span names, no PII, OTLP/HTTP
  JSON export to `OTEL_EXPORTER_OTLP_ENDPOINT` (unset = no-op) — destination **ironstone-forge**.
- **Versions and deployment** — deploy an API to the gateway **with a required reason**. Every
  deployment records a new immutable version (v1, v2, … — never reused, no cap), its SHA-256,
  who and why; the ledger (`/deployments`) keeps successes *and* failures, `versions` shows the
  diff against the previous version, and rolling back records a new version with the older
  document (the history stays linear). `Deploy all published` deploys a batch, one result per
  API. Each deploy is namespaced by **tenant**: `<tenant>/<api_id>/v<n>.json` on the file target,
  `?tenant_id=<tenant>` plus an `X-Ironstone-Tenant` header on HTTP.
- **Health** — `/health` JSON.

## Where the ideas come from

Tyk Dashboard's shape (APIs → endpoint designer → policies → keys → portal → analytics →
audit → users) is the closest thing to what an operator expects, so the navigation follows
it. Kong Manager, Apigee X, AWS API Gateway, Azure API Management and Gravitee were compared
capability by capability in [`docs/00-competitive-matrix.md`](docs/00-competitive-matrix.md).
The short version:

- **Borrowed**: spec import as the primary authoring path, per-route endpoint designer,
  consumers + keys + subscriptions, generated developer portal, playground/test console,
  audit log, search, draft/published lifecycle.
- **Deliberately different**: the route table is the gateway's own model (`METHOD:path`
  ids, the same `Api` / `Route` / `Policies` shapes as `gateway-engine`), so the dashboard
  cannot drift from what the gateway serves; the export *is* the gateway's provisioning
  document; the spec's SHA-256 is recorded on the API; and the whole thing is one Rust
  binary whose HTML is rendered on the server.
- **Not yet built** (see the roadmap): analytics charts and time windows (the `calls` table is
  recorded, only the readout is thin), RBAC/SSO login on the dashboard itself, environments and
  promote, GraphQL/asyncAPI, subscription-level plans and tiers, cache TTL and
  circuit-breaker/timeout configuration, alerting, and the designer canvas.
- **Sign-in, roles and relationships** — console users live in the `users` table (seeded on first
  run from `IRONSTONE_ADMIN_EMAIL` / `IRONSTONE_ADMIN_PASSWORD`), sessions in `sessions`
  (HttpOnly cookie, 12 h), and the OpenFGA-shaped relationship tuples in `tuples`
  (`user:admin@localhost` is `admin` of `tenant:default`; `tenant:default` owns `api:pets`). The
  relationship graph is evaluated in-process by
  [`relations.rs`](../ironstone-dashboard/crates/dashboard-core/src/relations.rs:1) with
  OpenFGA's semantics (direct, userset, implications, `tenant->member` derivation).
- **Authorization (Cedar)** — the shared policy set
  ([`ironstone-gateway-core/plans/authz/cedar/gateway.cedar`](../../ironstone-gateway-core/plans/authz/cedar/gateway.cedar),
  copied to `policies/cedar/`) is compiled into the binary and evaluated on every **deploy**,
  **rollback**, **signed export** and **PQ rotation** *before* anything is recorded or written.
  `ALLOW` is the only allow; a `DENY` or an error is a refusal. `/authz` shows the mode, the
  actor, the 27 policies actually loaded and five sample decisions; the audit line carries
  `authz.decision=deny policy=forbid-deploy-without-reason`. The mode starts at
  **`would_deny`** (decide and record, the dual-run) and `enforce` refuses with 403.

## Control-plane environment

The data plane pulls what it serves from `GET /api/control-plane/apis` and wakes up on a Kafka
signal; three variables configure that side. None of them is given a value here.

- `IRONSTONE_GATEWAY_NODE_SECRET` — shared secret the data plane sends as `Authorization: Bearer …` on the pull endpoint, and the HMAC-SHA256 key the Kafka signal is signed with; unset = the endpoint answers 401 and nothing is published.
- `IRONSTONE_CONFIG_TOPIC` — Kafka topic for the config-change signal (default `ironstone.gateway.config`).
- `IRONSTONE_KAFKA_BROKERS` — comma-separated Kafka brokers for that signal (default the loopback broker `127.0.0.1:9092`); an empty value disables publishing.

## Honest limits

- **The Kafka signal is a wake-up, not the payload.** The console publishes one signed message per
  successful deploy or rollback (key = tenant, body `{"type","tenant","api_id","version","revision","sha256"}`,
  header `x-ironstone-signature` = `hex(HMAC-SHA256(node_secret, body))`). A publish failure is one
  logged line and never fails the deploy; with no broker reachable the console deploys exactly as
  before and the next successful pull (on the data plane's own schedule or SIGHUP) still sees the
  new revision. Only a **successful** deployment bumps the tenant's revision — a refused delivery
  is recorded in the ledger and changes nothing the data plane would serve.
- **The pull endpoint is authenticated by a shared bearer secret, not by a client identity.** It
  rides the console's listener (mTLS when `IRONSTONE_TLS_*` is configured); the node secret is
  compared in constant time and never logged.

- **The sign-in is local, not the estate IdP.** A username and a salted SHA-256 password in the
  `users` table, not OIDC against the gateway — replacing it is the next step, and the actor
  already flows from the session so the decision does not change. Without a session the actor
  falls back to the settings actor and the relationship check cannot pass (`would_deny` records
  it; `enforce` refuses).
- **The relationship graph is in-process, not a running OpenFGA.** The tuples and the model are
  OpenFGA's (`policies/openfga/model.fga`) and the evaluator implements its semantics for the
  types the dashboard uses; pointing `check` at a real OpenFGA store is a swap of that one
  function. Every mutation is gated (import, publish, policy edits, preset, upstream, delete,
  clone, consumers, subscribe, deploy, rollback, deploy-all, signed export, PQ rotation), and
  reads are filtered by tenant on the API list, the API page and every export/spec route
  (Cedar `read` + OpenFGA `viewer`). The other pages — portal, consumers, deployments,
  analytics, search — are not filtered yet.
- **Consumers are not tenant-scoped.** Consumer creation and revocation are authorized against
  the `default` tenant, because the `consumers` table has no tenant column yet.
- **Keys are pilot-grade.** `new_api_key()` mixes the clock and a counter; the gateway's own
  key store is where production keys are minted.
- **The playground simulates; it does not proxy.** It evaluates the route table and policies
  and prints the trace of the decision; it makes no upstream call.
- **No `$ref` resolution across documents and no Swagger 2.0 conversion** — the importer
  refuses them by name rather than guessing.
- **A deployment writes the document; it does not prove the gateway loaded it.** The file target
  writes `<tenant>/<api_id>/v<n>.json`, moves `current.json` onto it and appends a line to
  `history.jsonl`; the HTTP target POSTs to the configured URL and records the status and body.
  What the gateway then does with the document — its provisioning loader for the dashboard's
  shape — is still to be wired on the gateway side.
- **API ids are globally unique, not per-tenant.** A tenant is recorded on every API, version
  and deployment and the deploy path is namespaced by it, but `apis.id` is still the primary
  key; two tenants needing the same name must qualify the id (`acme-pets`, `globex-pets`).
- **The deploy target is plain `http://` only.** TLS terminates in front of the gateway admin
  API; an `https://` target is refused by name rather than silently downgraded.
- `analytics` records request counts and status; latency is not captured.

## Licence

No licence chosen yet — do not assume one.
