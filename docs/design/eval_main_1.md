# Evaluation — Attempt 1

## Overall Verdict: PASS

> Threshold-level pass: both HIGH criteria are 2, both MEDIUM criteria are 1 (the floor). The
> direction and the brief are met; the issues below are execution polish, and the two mobile
> items are the ones I would fix before calling this finished.

## Overall Assessment

The build is a restrained operations console that behaves like new rooms in the existing
dashboard: same shell, same tokens, dense rows, mono identifiers, and colour used only for
status. The identity sub-nav with per-section count badges and the enabled/disabled/total
strip are exactly the memorable details the brief asked for, and the empty and admin-API-down
states are handled honestly. The weaknesses are in execution: numeric table headers are
left-aligned while their cells are right-aligned, the overview summary strip orphans its
fourth card at 1440, and at 390 the tables collapse into 2–4-character wrapped columns inside
a scroll wrapper that only overflows by 57–142 px (the shell header also makes the document
1198 px wide at a 390 viewport).

Measured on `docs/design/snapshots/*.html` opened via `file://` with `agent-browser`
(Chrome 158): 1440×900, 768×1024, 390×844; screenshots in `docs/design/eval-shots/`
(`<page>-<width>.png`, plus `detail-*.png`).

## Scores

| Criterion | Score | Status | Weight | Notes |
|-----------|-------|--------|--------|-------|
| Design Quality | 2/3 | PASS | HIGH | Coherent "restrained operations console": tokens, density, mono identifiers, rare status colour, tabs + summary strip. Not 3: the KPI strip and the cramped 6-column SP table weaken the whole, and the overview card strip visibly breaks at 1440. |
| Originality | 2/3 | PASS | HIGH | Deliberate custom components exist (count-badge tab pills, enabled/total summary cards, mono measured-error banner, status-as-colour discipline) rather than library defaults. Not 3: the foundation is — correctly, per the brief — the existing dashboard's house style. |
| Craft | 1/3 | PASS | MEDIUM | Mostly solid at 1440, but noticeable execution defects: `th` left vs `td.num` right on four tables, 3+1 card wrap on `/identity`, mid-word identifier wrapping at 1440, mobile tables collapsing in the scroll wrapper, no hover/focus cues, amber badge contrast 3.95:1. At the floor of the pass band. |
| Functionality | 1/3 | PASS | MEDIUM | All four required states render and navigation works; confusion points (Overview count `11` is a sum of mixed object types; IdP health shows 3 providers while SAML IdPs says 2) and missing interactive cues (no `:hover`/`:focus-visible` rules in `STYLE`; active tab lacks `aria-current`). At the floor of the pass band. |

## What's Working Well

- **Sub-nav with count badges.** `.tabs` + `.tab` + `.count` is consistent on all 10 snapshots, the active tab is unambiguous (`--accent` border + accent count on `--paper`), and at 390 it wraps into 4 clean rows inside the 390 px column. Matches the brief's "memorable detail".
- **The error state is the best page in the set.** `identity-admin-api-down.html` keeps the sub-nav (counts `—`), uses the red left rule on paper rather than painting the page, prints the measured OS error in mono (`connect 127.0.0.1:55174: Connection refused (os error 61)`), names the env vars to check, and offers a Retry control. That is the "one honest state for failure" the brief asked for.
- **Empty state names the object.** `identity-clients-empty.html`: zeros in the strip, then `No OIDC clients are registered with the admin API.` in `.empty`. No blank page.
- **Identifier discipline.** Entity IDs, SSO/ACS URLs, URNs, correlation IDs and session user are `.mono`, never ellipsised, and wrap rather than truncate (e.g. the full `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress` on SAML SPs). The SAML IdP page reads cleanly at 1440.
- **Colour discipline.** Ten snapshots are almost entirely ink + muted + `--line`; green/amber/red appear only on status badges and the error rule. Statuses carry text ("healthy", "degraded", "unknown", "enabled", "disabled"), so colour is not the only channel.
- **Density.** 0.45rem row padding, 0.8rem uppercase tracked headers, 1 px `--line` rules — the tables scan as tables, not as cards. Subpage summary strips (1 / 1 / 2) answer "enabled vs total" before scrolling.

## Issues Found

### Issue 1: Numeric column headers are left-aligned while their cells are right-aligned
- **What**: `td.num` is `text-align:right`, but `<th>` has no `num` variant, so the header sits at the left edge of the column and the values sit at the right edge. Measured on `identity-monitoring.html` (1440): "SESSIONS" header at x=843 with values at the right edge x=1240 — a ~400 px gap; same pattern for Latency (overview/monitoring), Mappings (attribute maps) and Requests/s, Success %, Error % (auth rate). On attribute maps the count `2` reads as if it were part of the Id column (`2  am-1`).
- **Where**: `/identity` and `/identity/monitoring` (IdP health → Latency), `/identity/attribute-maps` (Mappings), `/identity/monitoring` (Auth rate, Bridge traffic).
- **Why it matters**: This is the most visible desktop defect in the set. It makes finished tables look unfinished and breaks the eye's column tracking on exactly the pages where operators compare numbers.
- **Suggested fix**: add `th.num{text-align:right}` and mark those headers `<th class="num">`; or drop `td.num` right-alignment on the low-cardinality count columns and left-align both header and cell. Either way header and cells must share one alignment.

### Issue 2: Overview summary strip orphans its fourth card at 1440, and the strip is inconsistent across pages
- **What**: `/identity` has four `.card`s with long uppercase labels; at 1440 the `main` content box is 1080 px and the four cards measure 242 + 254 + 259 + 299 px + 3 gaps = 1102 px, so the 4th card ("bridge routes") wraps to a second row alone (measured y=343 vs y=232). At 390 the four stacked cards have different widths (242/254/259/299), leaving a ragged right edge. Subpages use a different strip model (separate Enabled / Disabled / Total cards) with plain numbers; overview uses a `1/2` compound number.
- **Where**: `<div class="cards wrap">` on `/identity`; compare `/identity/clients`, `/identity/monitoring`.
- **Why it matters**: The summary strip is the brief's signature element ("the question is answered before scrolling"), and at the primary 1440 viewport its layout is visibly incomplete. Two different KPI metaphors (compound `1/2` vs separate cards) also make the console feel assembled from parts.
- **Suggested fix**: make the strip a grid, not a flex wrap — `.cards.strip{display:grid;grid-template-columns:repeat(auto-fit,minmax(11rem,1fr))}` (4 across at 1440, 2×2 at ≤760). Shorten labels to `Clients`, `SAML SPs`, `SAML IdPs`, `Bridge routes` with the value `1/2` and a small "enabled / total" caption, and use the same card grammar on every page.

### Issue 3: Tables collapse at 390 instead of scrolling at a readable width
- **What**: `.tablewrap` is present and `overflow-x:auto`, so the wrapper works — but nothing gives the table a minimum width. At 390 the wrapper is 350 px and the tables are only 407–421 px (SAML SPs/IdPs), 407 px (bridge routes), 422 px (sessions), 492 px (clients) and 350 px (monitoring, attribute maps). Cells therefore wrap every 2–6 characters: `https://sp.example/m` / `etadata`, `urn:oas` / `is:name` / `s:tc:SA`… and on clients the grant-types cell is clipped at the wrapper edge mid-token (`authorizatior…`). The SAML SP table ends up ~6 lines per cell.
- **Where**: all `.tablewrap` tables at 390 (`identity-saml-sps-390.png`, `identity-clients-390.png`, `identity-bridge-routes-390.png`, `identity-sessions-390.png`).
- **Why it matters**: The brief's "tables scroll horizontally on mobile" only helps if the table is wider than the viewport; here it is 57–142 px wider, so the user gets neither a fit nor a useful scroll. For the stated "occasionally on a phone to look at a count" audience, the counts are fine but the rows are unreadable.
- **Suggested fix**: give the table a floor width, e.g. `.tablewrap table{min-width:44rem}` (or per-page 48–56rem for the 6-column SP/IdP tables), and `white-space:nowrap` on the short columns (Name, Binding, Enabled/State); keep `overflow-wrap:anywhere` only on Entity ID / URL / URN columns. Verify at 390 that the wrapper actually scrolls (`scrollWidth` well above `clientWidth`) and that no cell wraps to fewer than ~12 characters.

### Issue 4: The shell header makes the document 1198 px wide at a 390 viewport
- **What**: measured at 390: `innerWidth` 390, `document.documentElement.scrollWidth` **1198** on every one of the 10 snapshots; `header.top nav` is 805 px wide, the search form adds more, and there is no `@media` rule for `.top` (the only breakpoint is `@media(max-width:760px)` covering `.inline`, `.grid2`, `.row`). The main column still lays out correctly at 390; the page simply extends ~1200 px to the right of it.
- **Where**: `<header class="top">` in every snapshot; the header CSS is the pre-existing shell, not the identity additions.
- **Why it matters**: On a phone the page has a horizontal scrollbar and blank space to the right of the content; the nav links past ~390 px are off-screen. Even though this is inherited from the existing shell, the snapshots are the deliverable and the brief names the phone as a secondary target.
- **Suggested fix**: add one narrow-viewport rule for the header (wrap the nav to its own row with `overflow-x:auto`, or collapse it), scoped under the existing 760 px breakpoint so existing pages are not otherwise restyled. Target: `document.scrollWidth == innerWidth` at 390.

### Issue 5: Amber status text is below AA contrast
- **What**: `--amber: #b46a00` on `.badge` background `--paper: #f6f8fb` = **3.95:1**, on `--bg` = **4.20:1**; the badge text is 0.78rem (~12.5 px), so AA needs 4.5:1. Affected: `degraded`, `unknown`, `disabled`, `draft` badges. (Green is 5.32:1, red 6.54:1, accent 4.95:1, muted 5.12–5.45:1 — all pass.)
- **Where**: `.badge.draft`, `.badge` amber usages on `/identity`, `/identity/monitoring`, `/identity/saml-sps`, `/identity/saml-idps`, `/identity/clients`, `/identity/bridge-routes`.
- **Why it matters**: Status is the first thing the eye lands on per the brief; the most frequent "needs attention" token is the one that is hardest to read, and it fails an accessibility bar the rest of the palette meets.
- **Suggested fix**: darken the amber used for text (e.g. ~`#8a5200`) or render the badge with ink text and an amber border/background. Do not change the `--amber` token globally (existing pages); add a scoped token or class.

### Issue 6: No hover or focus-visible styling, and the active tab has no ARIA state
- **What**: `grep` over `STYLE` finds zero `:hover` and zero `:focus` rules; hovering a `.tab` leaves `background rgb(246,248,251)` and the 1 px border unchanged; `grep` also finds no `aria-current` on `.tab.active` and no `scope` on any `<th>`. The active tab is visually indicated (accent border/text) only.
- **Where**: `.tabs`/`.tab` on all pages; `th` on all tables.
- **Why it matters**: Tabs look like pills and are the primary navigation on these pages; with no hover change they give no pre-click feedback, and with no `aria-current` the active section is invisible to screen readers (the `<nav aria-label="Identity sections">` itself is good).
- **Suggested fix**: add `.tab:hover{border-color:var(--accent)}`, `.btn:hover{filter:brightness(.95)}`, a `:focus-visible` outline, `aria-current="page"` on the active tab, and `scope="col"` on table headers.

### Issue 7: Content inconsistencies read as bugs
- **What**: (a) the Overview tab badge says `11`, which is the sum of six heterogeneous counts (2+2+2+1+2+2); "11" answers no operator question. (b) IdP health on `/identity` and `/identity/monitoring` lists **3** providers (Corp IdP, Backup IdP, No Metrics IdP) while the SAML IdPs tab and its summary strip say **2**. (c) Sessions shows `inactive` in a red `.badge.err` — the brief reserves red for error/expired, and an ended session is normal history.
- **Where**: tab counts; IdP health table; `/identity/sessions` Active column.
- **Why it matters**: The operator asked "is the IdP healthy / who is signed in"; a count that disagrees with the list underneath it undermines trust in the whole console ("which number is right?").
- **Suggested fix**: either drop the Overview count or label it ("11 objects"); make IdP health rows come from the same source as SAML IdPs (or caption the section "IdPs seen by health checks — 3"); use a neutral/amber badge for `inactive` and reserve red for expired/error.

### Issue 8: SAML SP table column allocation squeezes the Name column
- **What**: at 1440 the 6-column SP table gives Name ~65 px, so "Legacy SP" wraps to two lines while Binding and NameID format (the widest text) dominate; identifiers are forced to wrap mid-word at ~20 characters per line even at 1440. SAML IdP (6 columns, shorter identifiers) fits on one line per row, showing that the layout is content-dependent rather than governed by column rules.
- **Where**: `/identity/saml-sps` (1440), `detail-sps-table.png`.
- **Why it matters**: Wrapping is explicitly allowed by the brief, but a primary label wrapping while an adjacent technical column has spare width looks like an auto-layout accident, and two-line rows halve the density advantage.
- **Suggested fix**: set `white-space:nowrap` on the Name and Enabled columns (or a `min-width` on the first column) and let Entity ID / ACS URL / Binding / NameID format own the wrapping. A `table-layout:fixed` with explicit percentages per table is the robust version.

### Issue 9 (minor): Client name and client ID read as one token
- **What**: the cell is `Pet Portal <span class="mono">client-pets</span>` — a single space between the display name and the mono ID. It is legible, but the two fields are not visually separated the way the brief separates "the object" from its identifier.
- **Where**: `/identity/clients` Client column (all viewports).
- **Why it matters**: The operator copies the ID; it should be visually separable from the name at a glance, especially when the name ends in a word that could be part of an ID.
- **Suggested fix**: stack the ID under the name (e.g. `display:block` on the mono span, `--muted`), or add a muted separator (`·` / line break). This mirrors how the SAML pages present Name + Entity ID as two columns.

## Priority Fixes for Next Attempt

1. Add `th.num{text-align:right}` (and mark the numeric headers) so every numeric column's header aligns with its cells — fixes the 400 px header/value gap in Bridge traffic and the `2  am-1` collision in Attribute maps.
2. Replace the flex-wrapping KPI strip with a grid: 4 equal cards across at 1440 (no orphan "bridge routes" card), 2×2 at ≤760, short labels, one consistent card grammar across all pages.
3. Give `.tablewrap table` a min-width (and `white-space:nowrap` on Name/Binding/Enabled) so 390 px tables scroll at a readable width instead of wrapping to 2–4 characters; and add a ≤760 px header rule so `document.scrollWidth` equals `innerWidth` (currently 1198 at 390).
4. Scoped amber text contrast ≥ 4.5:1 for badges; add `:hover` / `:focus-visible` states, `aria-current="page"` on the active tab, `scope="col"` on `<th>`.
5. Reconcile the counts: IdP health (3 rows) vs SAML IdPs (2), and the Overview `11` badge; make `inactive` sessions neutral/amber rather than red.

## Should the next attempt REFINE or PIVOT?

**REFINE.** The direction is right and the hard requirements of the brief are met — shell reuse, tokens, sub-nav with counts, summary strip, mono identifiers, empty state, honest error state. Nothing here needs a different approach; the work is alignment, grid discipline, table column rules and narrow-viewport behavior, all of which are local CSS and markup changes inside `crates/dashboard-api/src/lib.rs` and do not touch existing pages.
