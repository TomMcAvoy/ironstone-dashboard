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
cargo test --workspace     # 27 tests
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
- **Not yet built** (see the roadmap): analytics storage and charts, RBAC/SSO login on the
  dashboard itself, environments and promote, GraphQL/asyncAPI, policy templates and
  quotas, cache/circuit-breaker configuration, alerting, and the designer canvas.

## Honest limits

- **No authentication on the dashboard yet.** It binds to loopback and records the actor as
  `dashboard`. The estate's identity gateway (OIDC/OIDC + IAP) is where the sign-in belongs;
  until that is wired, do not expose it beyond `127.0.0.1`.
- **Keys are pilot-grade.** `new_api_key()` mixes the clock and a counter; the gateway's own
  key store is where production keys are minted.
- **The playground simulates; it does not proxy.** It evaluates the route table and policies
  and prints the trace of the decision; it makes no upstream call.
- **No `$ref` resolution across documents and no Swagger 2.0 conversion** — the importer
  refuses them by name rather than guessing.
- `analytics` (request counts, latency) is not stored yet.
- The dashboard writes a SQLite file; the gateway's own persistence is not wired to it yet.

## Licence

No licence chosen yet — do not assume one.
