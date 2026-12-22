# 07 — Where the model is hosted, and the budget answer

Owner: *"ok we will have to host the model on this estate — is it possible?"* →
*"ok find me a budget solution for this with high performance"*.

Companion to [`05-rag-health-system.md`](05-rag-health-system.md) (the design) and
[`06-sprint-plan.md`](06-sprint-plan.md) (the six sprints).

**Short answer: no, the estate cannot host a useful DeepSeek model — and the budget
high-performance answer is a used 2× RTX 3090 24 GB box (48 GB VRAM, CA$1,600–2,200 in
cards), rented by the hour in Canada (OVHcloud `l40s-90`, CA$2.2/h) until the evaluation
gate passes.** Every number below was fetched on **2026-12-22**; where a figure is an
estimate rather than a measurement it says so.

## 1. The estate as it is — measured 2026-12-22

| host | CPU | AVX? | RAM (free) | Disk free | GPU | Can serve a model? |
|---|---|---|---|---|---|---|
| `ubuntu-vm1` 192.168.1.196 | Xeon X5670 ×8 (2010) | **no** | 15 GB (7) | 107 GB | none | **No** |
| `ironstone01` 192.168.1.203 | Xeon X5690 ×24 | **no** | 94 GB (23) | 90 GB | AMD RX 5500M 4 GB (RDNA1) | **No** |
| `ironstone02` 192.168.1.122 | Xeon E5603 ×4 | **no** | 94 GB (73) | 78 GB | GTX 260 896 MB (2008) | **No** |
| Mac (this workstation) | i9-9880H ×16 | **yes** (AVX2+FMA) | 32 GB | 90 GB | Radeon Pro 560X 4 GB | **Demo only** — 8B at Q4, a few tokens/s |

Two independent blockers, not one:

- **No AVX2 anywhere on the servers.** `llama.cpp` and vLLM both default to AVX2 builds;
  without it the CPU path falls back to scalar code, which is 10–30× slower and not
  worth measuring. The Mac is the only AVX2 machine in the estate.
- **No CUDA GPU anywhere.** The RX 5500M is RDNA1 (no supported ROCm), the GTX 260 has
  896 MB and no usable compute stack at all.

So the model does not live on `.196`/`.203`/`.122`. That is a measured conclusion, not a
preference.

## 2. What the model actually needs

| model (self-hosted) | weights at Q4_K_M | + KV cache @ 8k ctx | tiny fit | comfortable fit |
|---|---|---|---|---|
| DeepSeek-R1-Distill-Qwen-7B | ≈ 4.7 GB | ≈ 1 GB | 8 GB | 24 GB |
| DeepSeek-R1-Distill-Qwen-14B | ≈ 9 GB | ≈ 2 GB | 16 GB | 24 GB |
| DeepSeek-R1-Distill-Qwen-32B | ≈ 20 GB | ≈ 4 GB | 24 GB (tight, 4k ctx) | **48 GB** |
| DeepSeek-R1-Distill-Llama-70B | ≈ 42 GB | ≈ 6 GB | 48 GB (tight) | 80 GB |
| DeepSeek-V3 / R1 (671B MoE) | ≈ 350–400 GB | — | **8× 80 GB HBM** | a node |

Memory figures are the model-card/GPTQ-Q4 sizes, not measured on this estate — Sprint 3
measures tokens/s and VRAM on whichever box we pick.

## 3. The four ways to buy a GPU, priced 2026-12-22

### 3.1 Buy new — measured on Newegg.ca, 2026-12-22

| card | VRAM | price seen | CA$ per GB VRAM |
|---|---|---|---|
| RTX 5090 32 GB (Zotac / Asus TUF, from CA$11,969 / CA$16,899) | 32 GB | **CA$11,969 – CA$18,297** | ≈ CA$374 |
| RTX 5090 DV2 24 GB (TUF) | 24 GB | CA$9,659 – CA$11,200 | ≈ CA$402 |
| RTX 6000 Ada 48 GB (marketplace sellers, from China) | 48 GB | **CA$22,999 – CA$33,999** | ≈ CA$479 |

New consumer/workstation silicon is **not** a budget answer in December 2026. At
CA$374–479 per GB of VRAM you are paying more per gigabyte than cloud rental will cost
you for a year.

### 3.2 Buy used — measured on Newegg.ca, 2026-12-22

| card | VRAM | sold price seen | CA$ per GB |
|---|---|---|---|
| RTX 3090 24 GB (Zotac / Strix / MSI / EVGA / PNY, sold prices) | 24 GB | **CA$799.99 – CA$1,099.99** | **≈ CA$33–46** |

That is **roughly one tenth** of the new-card price per GB of VRAM, and the 3090 is the
card that made Q4 13B–32B inference work in the first place (350 W, 936 GB/s HBM-free
GDDR6X, mature CUDA support in every server and quantisation stack).

### 3.3 Rent, Canadian jurisdiction — OVHcloud Public Cloud, measured 2026-12-22

From the OVHcloud Canada public-cloud price page (CA$, hourly and monthly as published;
monthly = hourly × 720 on their own listing):

| flavour | GPU | CA$/h | CA$/month |
|---|---|---|---|
| `l4-90` | 1× L4 24 GB | 1.20 | 864 |
| `a10-45` | 1× A10 24 GB | 1.20 | 876 |
| `t2-45` | 1× V100S 32 GB | 1.16 | 840 |
| **`l40s-90`** | **1× L40S 48 GB** | **2.20** | **1,584** |
| `l40s-180` | 2× L40S 48 GB | 4.40 | 3,168 |
| `a100-180` | 1× A100 80 GB | 4.07 | 1,628 |
| `h100-380` | 1× H100 80 GB | 4.05 | 2,810 |
| `h100-760` | 2× H100 80 GB | 8.10 | 5,610 |

*Not measured:* whether each GPU flavour is offered in the Canadian region at order
time — OVHcloud lists regions per flavour and that has to be confirmed in the console
when the project is created. Treat region availability as **to confirm**, price as
measured.

Why OVHcloud and not the cheaper US clouds: the data is PHSA patient information, and
BC FIPPA means it stays in Canada under a Canadian processor. OVHcloud's BHS
(Beauharnois, QC) is the residency story.

### 3.4 Rent, cheapest — RunPod community cloud, measured 2026-12-22 (USD/hr)

| GPU | VRAM | US$/h |
|---|---|---|
| RTX A5000 | 24 GB | 0.27 |
| RTX 3090 | 24 GB | 0.50 |
| RTX A6000 | 48 GB | 0.69 |
| L40 | 48 GB | 0.82 |
| RTX 4090 | 24 GB | 0.89 |
| L40S | 48 GB | 1.09 |
| RTX 5090 | 32 GB | 1.39 |
| A100 PCIe | 80 GB | 2.09 |

This is the cheapest per hour in the world and **not a fit for PHI** — community-cloud
hosts are third-party operators outside Canada with no data-processing agreement. Use
it for model evaluation on synthetic data only, never for patient content.

## 4. The recommendation

**Rent hourly in Canada for sprints 2–4; buy a 2× RTX 3090 box at the sprint-4 gate.**

| stage | what | cost |
|---|---|---|
| Sprint 2–4 (weeks 3–8) | OVHcloud CA `l4-90` (24 GB) for the 14B model, hourly, stopped when idle — ~176 h/month of dev use | ≈ CA$211/month |
| Sprint 3–4 (32B evaluation) | OVHcloud CA `l40s-90` (48 GB) hourly, ~80 h/month | ≈ CA$176/month |
| Sprint 5 onward (pilot) | **2× RTX 3090 24 GB** in a used workstation — 48 GB VRAM | **CA$3,000–3,800 one-off** |
| running cost | ≈ 700 W under inference; NB Power ≈ CA$0.14–0.16/kWh (*estimate — confirm from a bill*) → 24/7 ≈ CA$72–82/month, 8 h/day ≈ CA$25/month | ≈ CA$25–80/month |

Why: 48 GB VRAM runs **DeepSeek-R1-Distill-32B at Q4/Q5 with 8–16k context** and
leaves room on the second card for `bge-m3` embeddings and a reranker. The same box
serves the whole RAG stack — retrieval, embeddings, generation — for the price of
**two months** of the equivalent OVHcloud L40S rental (CA$1,584/month).

Break-even, stated plainly:

- 2× 3090 box at CA$3,400 vs `l40s-90` at CA$1,584/month → **payback in 2.2 months**, then power only.
- 2× 3090 box at CA$3,400 vs `l4-90` at CA$864/month (24 GB, 14B only) → **payback in 3.9 months**.
- 1× 3090 (CA$800–1,100) vs `l4-90` at CA$864/month → **payback in about one month** — the cheapest possible high-performance start, if the 14B clears the Sprint-4 evaluation gate.

Decision rule at the gate (Sprint 4): **if the 14B clears groundedness, buy one 3090;
if only the 32B clears, buy two.** Do not buy before the gate — the evaluation decides
the memory requirement, not the other way round.

What protects the decision: buying used consumer cards is a capital purchase with a
12-month power cost and no warranty; buy from a seller with a return window, and record
the serial numbers in the asset register. Buying two 3090s is also the cheapest way to
learn whether health-document retrieval needs 32B at all.

## 5. What this budget does **not** buy

- **DeepSeek-V3 / R1 (671B)**: 350–400 GB of weights → 8× 80 GB HBM. On the measured
  OVHcloud Canada list that is `h100-1520` (4× H100) at CA$11,230/month, twice over, or
  CA$123,530 for a 12-month reserved 8-GPU Rubin node. That is a procurement, not a
  pilot line item.
- **Fine-tuning**: Adam states cost roughly 4× inference memory; a LoRA on the 14B needs
  about 48 GB and a second pipeline. Not in this budget.
- **Serving at scaled concurrency**: two 3090s give you a handful of concurrent users at
  a workable token rate. A production ward-wide rollout is a multi-GPU node conversation
  with its own business case.

## 6. What changes in the sprint plan

- **Sprint 2**: create the OVHcloud project in a Canadian region; launch `l4-90` on
  demand; write down the region and the flavour actually obtained.
- **Sprint 3**: run DeepSeek-R1-Distill-14B and -32B behind vLLM; record tokens/s, time
  to first token, VRAM and the model id in the worklog — *these are the numbers that
  decide the purchase*.
- **Sprint 4**: evaluation gate decides 14B vs 32B → decides one 3090 vs two.
- **Sprint 5**: purchase, rack, power, and repoint `MODEL_ID` — no code change, because
  the serving endpoint is configuration (see `05-rag-health-system.md`).

## 7. Open

- OVHcloud Canadian region availability for `l4-90` / `l40s-90` — unconfirmed until the
  console is opened.
- No token-rate has been measured on any GPU yet; everything in §4 is an expectation,
  and Sprint 3 is where it becomes a measurement.
- NB Power marginal rate — the CA$0.14–0.16/kWh figure is a remembered number, not a
  reading from a bill.
- Used 3090s are end-of-life silicon: watch the VRAM temperature on the 24 GB cards and
  keep a spare PSU.
- A Mac Studio-class unified-memory box (128 GB) would run 70B at low speed with no
  GPU drivetrain, but its price was not measurable on 2026-12-22 (apple.com/ca renders
  prices client-side) and it was not priced against the 2× 3090 option here.
