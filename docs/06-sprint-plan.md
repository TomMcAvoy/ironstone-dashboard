# 06 — Work sprints and plan: health-system RAG on the estate (no GCP)

Owner: *"ok build the work sprints and plan lets get going"*.

Basis: the non-GCP design in [`05-rag-health-system.md`](05-rag-health-system.md). Six
two-week sprints, each with an exit test that can be demonstrated. No sprint touches PHI
before Sprint 5.

## Definition of done (every sprint)

- Code compiles and tests pass (`cargo test --workspace`), no warnings in new code.
- Every change is in a commit with a worklog entry; every API change updates its OpenAPI
  spec; every route change is visible in the dashboard.
- OTel by default: trace context in/out, low-cardinality span names, no PII in attributes.
- No secrets in a repository; keys in Vault (or `CREDENTIALS.local.txt` for the pilot).
- No Node, no npm, no TypeScript in anything new.

## Sprint 1 — Foundations: the RAG API in the dashboard (2 weeks)

**Goal.** The RAG service's contract exists as an OpenAPI spec and is governed by the
dashboard; the gateway is the front door in front of the stub service.

- [x] `examples/rag-api.yaml` — OpenAPI 3.0.3 for `/query`, `/search`, `/documents`,
      `/documents/{id}`, `/healthz` (written this session).
- [ ] Import it in the dashboard → 5 routes; apply the `internal` preset (auth, rate,
      quota, spike arrest, validate, **PQ required**); publish.
- [ ] `ironstone-rag` service skeleton (Rust, Axum): the five endpoints, `/query` and
      `/search` returning `501` with a trace id; `/healthz` 200; OTLP export to Forge.
- [ ] Gateway provisioning: load the dashboard's export for the RAG API, prove 401 without
      a key, 403 without a subscription, 426 without a PQ envelope, 200 with all three.

**Exit test.** `curl` the five routes through the gateway: 401 → 403 → 426 → 200
(or 501 from the stub). The dashboard's playground agrees with the gateway.

## Sprint 2 — Retrieval: Postgres + pgvector, hybrid (2 weeks)

- [ ] Postgres 16 + `pgvector` on the estate (`.197` or a new DB); schema: `documents`,
      `chunks(embedding vector(1024), tsv, access_groups)`, HNSW cosine index, GIN on `tsv`.
- [ ] Ingestion job: chunk by heading/token budget, embed with bge-m3 (local), upsert;
      `content_hash` idempotence.
- [ ] Hybrid retrieval (vector + full-text, RRF), access-group filter in the same query.
- [ ] `POST /v1/search` returns real chunks; `POST /v1/documents` accepts and queues an
      ingest.

**Exit test.** 50 synthetic documents ingested; a search for a paraphrased question
returns the right chunk in the top 8, and a chunk the caller's groups cannot read never
appears.

## Sprint 3 — Generation with citations or a refusal (2 weeks)

- [ ] Local LLM serving: vLLM or SGLang with **self-hosted DeepSeek** — R1-Distill
      8B/14B on one card for the pilot, R1/V3 or Distill-70B at scale; `MODEL_ID` in
      configuration; OpenAI-compatible endpoint; no hosted DeepSeek API for PHI.
- [ ] Context-only prompt; citation ids validated server-side; refusal when no chunk is
      above threshold; input screening for prompt injection.
- [ ] `POST /v1/query` returns `{answer, citations, refusal, usage, trace_id}`.
- [ ] Spans: `rag.query`, `rag.retrieve`, `rag.generate` — with `model`, `top_k`,
      `retrieved_chunks`, `cited_chunks`, `input_tokens`, `output_tokens`; no question text.

**Exit test.** A synthetic question returns an answer whose every citation opens a real
chunk; an unanswerable question returns a refusal, not a guess.

## Sprint 4 — Evaluation gate and the Forge pipeline (2 weeks)

- [ ] Golden set v1: 50 questions (EN), labelled source chunk, 10 unanswerable; owned by
      the health system's clinical lead.
- [ ] Harness: recall@k, MRR, groundedness, citation precision, refusal accuracy, latency,
      cost per question; CI gate (fail the build on a regression).
- [ ] Ironstone Forge pipeline: OTLP source → PHI-redaction transform (identifier
      patterns, hashed subjects) → route to ClickHouse/Kafka; `docs/forge-pipeline.md`.
- [ ] `/analytics` in the dashboard reads real counts from OTel, not just the playground.

**Exit test.** A prompt or model change that lowers groundedness below 95% fails CI; a
trace from gateway → RAG → model is one trace id end to end.

## Sprint 5 — Health-system controls (2 weeks)

- [ ] Dashboard sign-in via the **gateway's OIDC provider**; actor in every audit line;
      roles viewer/editor/admin. Dashboard no longer loopback-only.
- [ ] Vault: dashboard PQ seed and all service secrets in Vault transit; no secrets in
      SQLite or env files.
- [ ] `pq_required` end to end: the gateway accepts an ML-KEM-768 envelope from the app
      SDK and passes a proof to the RAG service; ML-DSA-65 signed export verified by a
      test.
- [ ] Privacy: no PHI in any span or log (a test scans traces for identifier patterns);
      retention agreed; deletion cascades `documents` → `chunks`.
- [ ] French golden set (25 questions) for PHSA's francophone clients.

**Exit test.** Security and privacy evidence pack; the red-team set produces no uncited
answer and no PHI leak.

## Sprint 6 — Pilot (2 weeks)

- [ ] Pilot with one program's non-PHI documents; 10–20 staff users; weekly evaluation.
- [ ] Tuning of chunk size, `top_k`, threshold against the golden set.
- [ ] Runbook, on-call, upgrade playbook (model upgrade gated by evaluation).
- [ ] Pilot report: usage, groundedness, refusal rate, cost per question, incidents.

**Exit test.** Go/no-go record signed by the health system's product owner.

## Roles

| Role | Sprint responsibilities |
|------|-------------------------|
| Owner (Tom) | Architecture, RAG service, gateway/dashboard wiring, Forge pipeline |
| Health-system clinical lead | Golden set, acceptance of groundedness, privacy sign-off |
| Health-system platform | DB host, GPU/LLM host, network, Vault |
| Security/privacy | PHI rules, red-team set, PIA |

## Risks (top five)

| Risk | Mitigation |
|------|------------|
| No GPU for a 70B-class model in Sprint 3 | DeepSeek-R1-Distill 8B/14B on one 24GB card for the pilot; measure; scale to 70B/V3 later |
| Golden set not ready in Sprint 4 | Owner writes a synthetic set first; clinical lead replaces it |
| PHI accidentally ingested before Sprint 5 | Sprint 1–4 corpus is synthetic or explicitly non-PHI, signed off in writing |
| Gateway↔dashboard wiring slips | Sprint 1 exit test covers it; it is a small loader, not a redesign |
| Prompt injection from documents | Untrusted-content framing + screening in Sprint 3; red team in Sprint 5 |

## Backlog after the pilot

Spec version history and environments/promote in the dashboard; transforms; GraphQL /
async imports; Qdrant if pgvector becomes the bottleneck; more languages; a RAG API
template in the dashboard.
