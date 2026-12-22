# 05 — LLM RAG for a health system, **without GCP**, with **self-hosted DeepSeek**

Owner: *"the real winner use case would be an LLM RAG system used for PHSA or similar a
health system using the API gateway, dashboard and whatever other components that were
needed — is this possible?"* → *"we cannot use GCP so we need alternatives"* → *"instead
of gemini can we use you deepseek?"*

**Yes.** Every managed service the PHSA spec named has an estate-owned replacement, and
the model is **self-hosted DeepSeek** (open weights) rather than Gemini.

## The GCP design → the sovereign alternative

| GCP piece (PHSA spec) | Alternative here | Why |
|---|---|---|
| Identity-Aware Proxy | **Ironstone Gateway** OIDC / SAML / WS-Fed + passkeys + TOTP MFA | Already built; the estate's own IdP |
| GCP API Gateway | **Ironstone Gateway** + **ironstone-dashboard** | Keys, subscriptions, quotas, rate limits, audit; routes built from OpenAPI |
| AlloyDB Vector Search | **PostgreSQL 16 + `pgvector`** (HNSW), or **Qdrant** at scale | Postgres is already on `.196`; vectors, metadata and access rules in one transactional store; Qdrant is the Rust-native scale option |
| Gemini Pro | **Self-hosted DeepSeek** — V3 (chat) or R1 (reasoning), or the R1-Distill variants (8B / 14B / 32B / 70B) via vLLM or SGLang | Open weights (MIT), runs on the estate, no third-party processor |
| Vertex embeddings | **Self-hosted embeddings** — `bge-m3` (multilingual EN/FR) or `Qwen3-Embedding` | French matters for PHSA |
| Cloud Trace / Logging | **Ironstone Forge** (OTLP in → redact → route → ClickHouse/Kafka) | Already in the estate |
| Cloud KMS / CMEK | **HashiCorp Vault** transit + PKI | On-prem key custody |
| Cloud Armor | Gateway rate limits, spike arrest, CORS, request validation + estate firewall | Same controls, local |
| Model Armor | Prompt-injection screening in the RAG service; untrusted-content framing | A library, not a cloud product |
| BigQuery | ClickHouse via Forge; dashboard `/analytics` | Local |

## Why not the hosted DeepSeek API

`api.deepseek.com` is OpenAI-compatible, cheap and good — and it is a third-party
processor outside Canada. Sending PHSA content there is a privacy breach, not a shortcut
(BC FIPPA). **Self-hosted DeepSeek weights only.** Because the contract is
OpenAI-compatible (`/v1/chat/completions`, `MODEL_ID` in config), the RAG service is
model-agnostic and can point at vLLM/SGLang in the estate or at a hosted endpoint for
non-PHI development.

## The reference stack (all on the estate)

```
  staff browser ── OIDC / SAML / passkeys / MFA ──┐
  clinical app  ── API key + subscription ─────────┤
                                                    ▼
                     IRONSTONE GATEWAY  (one Rust binary)
                     ├─ OIDC · SAML IdP/SP · WS-Fed · passkeys · TOTP MFA
                     ├─ API keys, subscriptions, plans
                     ├─ per-route: auth, rate limit, quota, spike arrest, cache, CORS,
                     │  mock, validation, PQ envelope required (ML-KEM-768)
                     └─ W3C trace context · ML-DSA-65 signed · ML-KEM-768 sealed
                                                    │
                                                    ▼  one OpenAPI route per RAG endpoint
                        RAG SERVICE  (Rust, on k3s)
                        ├─ embed query             → bge-m3 via a local embedding server
                        ├─ hybrid retrieve         → Postgres + pgvector (HNSW) + tsvector
                        ├─ generate, context-only  → vLLM + self-hosted DeepSeek
                        ├─ verify every citation   → strip anything not retrieved
                        └─ refuse when no evidence → never improvise
                                                    │
  IRONSTONE DASHBOARD ── imports the RAG OpenAPI spec, sets policies, mints keys,
                         publishes the reference, playground, audit, PQ-signed exports
  IRONSTONE FORGE ──────── OTLP in → redact PHI → route → ClickHouse / Kafka
  VAULT ────────────────── transit keys, PKI, the dashboard's PQ seed
```

## Model sizing

- DeepSeek-V3 and R1 are 671B-parameter MoE models: a multi-GPU node (8×H100/H200 or a
  quantised serving rig).
- A single-GPU pilot: **DeepSeek-R1-Distill-Llama-8B** or **Distill-Qwen-14B** on one
  24–48GB card; **Distill-Llama-70B** on 2×80GB.
- Start small, measure groundedness on the golden set, then scale the model — the model id
  is configuration and the evaluation gate decides whether an upgrade ships.

## What is missing, honestly

1. **The RAG service itself** — chunking, embedding, hybrid retrieval, citation
   validation, refusal (the API contract exists: `examples/rag-api.yaml`).
2. **The model-serving layer** — vLLM/SGLang deployment, model registry, upgrades.
3. **Evaluation harness** — golden set (EN + FR), groundedness, citation precision,
   refusal accuracy.
4. **Dashboard sign-in and gateway wiring** — dashboard still loopback-only; the gateway
   does not yet load the dashboard's provisioning document.
5. **PHI redaction rules** in the Forge pipeline; **Vault** for the PQ seed.
6. **Prompt-injection screening**.

## Phased route without PHI

| Phase | Scope | Exit test |
|-------|-------|-----------|
| 0 | Synthetic corpus; bge-m3 + DeepSeek-R1-Distill-8B; RAG API import in the dashboard; gateway in front | Cited answer over synthetic docs; 401/403/426/200 as the playground predicts |
| 1 | Real non-PHI documents; pgvector hybrid search; DeepSeek 70B; Forge pipeline | 50-question golden set passes the gate; no PHI in a span |
| 2 | Controls: PQ envelopes on routes, Vault, redaction, injection screening, audit, privacy assessment | Privacy sign-off; evidence pack |
| 3 | Pilot on one program's documents | Usage, groundedness, refusal rate, cost per question |

See [`06-sprint-plan.md`](06-sprint-plan.md) for the six two-week sprints.
