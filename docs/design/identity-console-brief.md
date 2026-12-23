# Design brief — the identity pages of the Ironstone dashboard console (option B)

## Objective

Give the operator of the estate one console. The dashboard (`../ironstone-dashboard`, Rust +
maud, server-rendered) already manages gateway APIs; this build adds the **identity** pages that
only the admin API (`/api/admin/*` in the `ironstone` binary) holds: OIDC clients, SAML service
providers, SAML identity providers, attribute maps, bridge routes, sessions and monitoring.

The design target is the **existing** dashboard: same shell, same tokens, same table-and-card
density — these are new rooms in the same house, not a new house.

## Audience

One operator, at a desk, on a laptop (1280–1440), occasionally on a phone to look at a count.
They came to answer a question: *"which clients are enabled, which SAML SP is pointed where, is
the IdP healthy, who is signed in, what did the bridge just do?"* They are not browsing; they
scan, compare, and copy an entity ID.

## Aesthetic direction — "restrained operations console"

- **Density over air.** Rows are short, identifiers are mono, the eye lands on status first and
  the ID second. No hero sections, no illustrations, no marketing.
- **Status is colour, and colour is rare.** Green = enabled / active / ok; amber = draft /
  disabled / skipped; red = error / expired. Everything else is ink and muted. A page with nothing
  wrong should look almost monochrome.
- **The identifier is the object.** Entity IDs, client IDs, fingerprints, session ids are the
  things being copied — set them in `ui-monospace` and never truncate an ID to an ellipsis in the
  table (wrap allowed).
- **One honest state for failure.** When the admin API cannot be reached the page says so, with
  the reason it was given (the measured error string), and keeps the sub-navigation usable —
  never a blank 500.
- **Memorable detail:** an identity sub-nav with a count badge per section (e.g. "SAML SPs 12"),
  and a summary strip at the top of each identity page: enabled / disabled / total, so the
  question is answered before scrolling.

## Technical conventions (must follow — this is an existing app)

- **Framework:** maud in `crates/dashboard-api/src/lib.rs`. Shell is `page(title, body)`; styles
  are the `const STYLE` (served at `/style.css`). Tokens already present: `--ink`, `--muted`,
  `--line`, `--bg`, `--paper`, `--accent`, `--red`, `--green`, `--amber`; classes `.top`, `.brand`,
  `.lede`, `.meta`, `.hint`, `.crumb`, `.row`, `.right`, `.cards`, `.card .num .label`, `.btn`,
  `.btn.ghost`, `table`, `.mono`, `.badge`, `.badge.published`, `.badge.draft`, `.empty`.
  Add classes/tokens only where the list above cannot express the design; do not restyle
  existing pages.
- **Data client:** new `crates/dashboard-core/src/admin_api.rs` — a small loopback HTTP client
  (raw `std::net::TcpStream`, no new crate; refuse `https://` by name) for the admin API.
  - Base URL: `IRONSTONE_ADMIN_API_URL`, default `http://127.0.0.1:8080`.
  - Auth: `IRONSTONE_ADMIN_TOKEN`, or `POST /api/admin/login` with
    `IRONSTONE_ADMIN_EMAIL` / `IRONSTONE_ADMIN_PASSWORD` (JSON `{email,password}` → `{token}`).
    The JWT lives in `AppState` server-side; **the browser never sees it** — the browser holds
    the dashboard's own `iron_dash_session` cookie.
  - Reads needed (all `GET`, all JSON `{"data":[...],"total":N,...}` or a JSON object):
    `/api/admin/identity/clients`, `/api/admin/identity/saml/sps`, `/api/admin/identity/saml/idps`,
    `/api/admin/identity/bridge/attribute-maps`, `/api/admin/identity/bridge/routes`,
    `/api/admin/identity/sessions`, `/api/admin/monitoring/idp-health`,
    `/api/admin/monitoring/auth-rate`, `/api/admin/monitoring/bridge-traffic`.
  - Response field names (from `admin/src/api/identity.rs` on the gateway side):
    clients `{id, tenant_id, client_name, redirect_uris[], grant_types[], enabled}`;
    SAML SP `{id, tenant_id, entity_id, name, acs_url, acs_binding, name_id_format, enabled}`;
    SAML IdP `{id, tenant_id, entity_id, name, sso_url, sso_binding, name_id_format, enabled}`;
    attribute map `{id, tenant_id, name, description, mappings[]}`;
    bridge route `{id, tenant_id, name, source_protocol, target_protocol, source_id, target_id,
    enabled, is_draft}`; session `{id, tenant_id, correlation_id, source_protocol, target_protocol,
    source_user, expires_at, is_active}`. Deserialise with `#[serde(default)]` everywhere; a
    missing field must not fail the page.
- **Pages (all under `/identity/*`), each gated by the dashboard's own session**:
  `GET /identity` (overview: counts + health), `GET /identity/clients`, `GET /identity/saml-sps`,
  `GET /identity/saml-idps`, `GET /identity/attribute-maps`, `GET /identity/bridge-routes`,
  `GET /identity/sessions`, `GET /identity/monitoring`.
  Add an `Identity` link to the top nav in `page()`.
- **States every identity page must render:**
  1. populated — summary strip + table;
  2. empty — `.empty` message naming the object ("No OIDC clients are registered with the admin API.");
  3. admin API unreachable / error — a red banner `div .banner.err` with the measured error text
     and a retry hint, sub-nav still present;
  4. not signed in while `authz_mode == enforce` — reuse the dashboard's existing refusal path
     (`require_session`), never render data.
- **Tests (in the existing `mod http_tests` in `crates/dashboard-api/src/lib.rs`):** a fake admin
  API on `127.0.0.1:0` (a `TcpListener` answering canned JSON — same idea as `fake_gateway` in
  `release.rs`), one test per page: 200 + a row's text present + the count present; a dead-port
  test asserting the error banner; and the enforce-mode-without-session test. Unit tests in
  `admin_api.rs` for URL building, the error mapping and the parsing.
- **Acceptance:** `cargo test --workspace` green; no new crate; no `/tmp` paths; coverage (the
  lcov run) must not drop below the current 99.52%.

## Content structure (what each page shows)

| Page | Summary strip | Table columns |
|---|---|---|
| `/identity` | clients, SAML SPs, SAML IdPs, bridge routes (enabled/total each) | IdP health rows (name, status, latency if present) |
| `/identity/clients` | enabled / disabled / total | Client (name + id), Tenant, Redirect URIs (count + first host), Grant types, Enabled |
| `/identity/saml-sps` | enabled / disabled / total | Name, Entity ID (mono), ACS URL, Binding, NameID format, Enabled |
| `/identity/saml-idps` | enabled / disabled / total | Name, Entity ID (mono), SSO URL, Binding, NameID format, Enabled |
| `/identity/attribute-maps` | total, mappings total | Name, Description, Mappings (count), Id (mono) |
| `/identity/bridge-routes` | enabled / draft / total | Name, Source → Target protocol, Source id → Target id, Attribute map, Enabled/Draft |
| `/identity/sessions` | active / total | User (mono), Source → Target protocol, Correlation id (mono), Expires, Active badge |
| `/identity/monitoring` | auth rate last point, bridge traffic | IdP health table; auth-rate series (as a small table, no JS charting) |

## Typography & colour

- System font stack as the existing `body`; mono `ui-monospace, Menlo, Consolas, monospace`
  (`.mono`). No web fonts, no external assets.
- Palette: the existing CSS variables only; `--green` for enabled/active, `--amber` for
  draft/disabled, `--red` for errors and expired. A `.banner.err` new class may be added
  (`border-left: 3px solid var(--red)` on `--paper`).
- Layout: the identity sub-nav is a horizontal row of tabs under the page title (`.tabs`), each
  `.tab` with a `.count` badge; wraps on narrow screens. Tables scroll horizontally on mobile
  (`overflow-x:auto` wrapper).

## Images

None. No icons beyond text glyphs already used (`—`, `→`). No generated images.

## Out of scope

- Writes (create/update/delete) against the admin API — this build is read-only pages.
- The WASM console in `../ironstone-gateway-core/admin/frontend` — untouched.
- Any change to the gateway binary, the admin API itself, or the existing dashboard pages.

## Iteration 2 (owner feedback, 2026-12-23) — design quality and originality to 3/3

Iteration 1 was evaluated in `docs/design/eval_main_1.md`: PASS at threshold (Design Quality 2/3,
Originality 2/3, Craft 1/3, Functionality 1/3). The owner's instruction is explicit: **this is
not a polish pass — raise Design Quality and Originality to 3/3.** All four brief requirements
above still hold (existing tokens, the four states, read-only, no new crate), as do the technical
conventions and the acceptance tests.

### The idea: this console is a map of trust, not a set of tables

An identity operator's real question is *who federates with whom, and is the link healthy*. The
identity section gets a point of view that the rest of the dashboard does not have:

1. **The overview draws the federation** — a trust graph in CSS grid + mono connectors (no JS, no
   images, no charting library): a column of IdP nodes (name, protocol pill, health dot, latency),
   the bridge routes as the hops between them (`IdP ──▶ route ──▶ SP`, the protocol named on the
   connector), and a column of SAML SPs and OIDC clients, each node carrying its enabled/total
   count. It must degrade to a single stacked column at ≤760 px with no horizontal scroll. Below
   it the summary strip as a four-card grid: equal columns at ≥1100 px, 2×2 at ≤760 px, no orphan
   card at 1440.
2. **A sticky identity rail on desktop (≥1100 px)** — the eight sections as a left column with
   their counts and a hairline active marker; below 1100 px the existing `.tabs` row. The rail is
   what the operator's eye rests on; the page content scrolls beside it.
3. **A typographic system, not browser-default tables** — micro-labels (uppercase, letter-spaced,
   11–12 px, muted) for every column header and summary label; counts in mono with
   `font-variant-numeric: tabular-nums`, larger optical size in the summary strip; identifiers
   mono and never ellipsised; hairline rules between rows rather than boxes.
4. **One row grammar on every page** — the first cell is a two-line object cell (name in ink, id
   in mono muted underneath), status is a pill with a leading dot, protocol is a pill pair
   (`SAML ▸ OIDC`), and the row's state lives in the right-hand column.
5. **The failure state is a card, not a banner** — the measured error in mono on `--paper` with a
   red left rule, the hint below it, a Retry button on the accent; the rail/tabs stay usable.
6. **Keep what iteration 1 got right**: count badges in the sub-nav, mono identifiers that wrap
   rather than truncate, rare colour (green enabled/active, amber draft/disabled, red
   error/expired), the four states, the read-only scope.

### Must fix from `docs/design/eval_main_1.md` (all measured there)

1. `th.num { text-align: right }` (or left-aligned numeric cells) so a numeric header sits over
   its values — monitoring, IdP-health latency, attribute-map counts, auth rate.
2. Summary strip as an equal-column grid: no 1102 px row inside a 1080 px box, no orphan fourth
   card at 1440, no ragged stack at 390.
3. At 390 px `document.scrollWidth` must equal `innerWidth`: add a ≤760 px header rule, and give
   `.tablewrap table` a `min-width` with `white-space: nowrap` on short columns so the table
   scrolls inside its wrapper at a readable width instead of wrapping to three characters a line.
4. Amber badge text on `--paper` to ≥4.5:1 (darken to about `#8a4f00` for text on paper and
   `--bg`); add `:hover` and `:focus-visible` for links, buttons and tabs; `aria-current="page"`
   on the active tab or rail item; `scope="col"` on every `<th>`.
5. Reconcile the counts: IdP health shows 3 while SAML IdPs shows 2 — either explain it on the
   page or show the same number; the Overview tab badge must not be a meaningless sum of six
   heterogeneous counts; an inactive session is amber/neutral, never red.

### Implementation constraints for iteration 2

- Everything stays in `crates/dashboard-api/src/lib.rs` (maud + `const STYLE`); no new crate, no
  JS, no external font or asset.
- New CSS classes are prefixed `id-` where a generic name could touch another dashboard page; do
  not change the look of the non-identity pages (`home`, `/apis`, `/deployments`, `/pq`, `/authz`,
  `/audit`). Existing shared classes (`.top`, `.cards`, `.card`, `.btn`, `.tablewrap`, `table`,
  `.mono`, `.badge`) may be extended, not restyled into something the other pages do not want.
- The existing tests in `mod http_tests` must still pass; extend them for anything new the markup
  promises (rail/tabs present, honest counts, `aria-current`).
- `cargo test --workspace` green; coverage must not fall below 99.52 %.
- Regenerate the design snapshots with
  `cargo test -p dashboard-api --lib write_identity_page_snapshots -- --ignored`
  (writes `docs/design/snapshots/identity-*.html`, stylesheet inlined).

## Iteration 3 (owner feedback, 2026-12-23) — motion, and pages that keep their length

The owner, looking at the live console: *"make sure the UI is human friendly, especially when it
comes to movement — use fade in and fade out as you navigate through pages, to bring in form
filling input boxes, much like you did for the corporate website, except this is much more
technical — use vertical and horizontal scrolling combined with fade in/out to keep the length of
pages under control."*

So iteration 3 is about **movement and containment**, in the same restrained register as the rest
of the console: short, small, no bounce, no parallax, and everything switched off under
`prefers-reduced-motion: reduce`.

The corporate site's reference implementation is
[`staging-corporate/app/engineering/EngineeringSite.tsx`](../../ironstone-gateway-magic-wan/staging-corporate/app/engineering/EngineeringSite.tsx:935)
(`Reveal`: `IntersectionObserver`, threshold 0.12, translate + opacity, 700 ms ease-out, delay prop;
`Stat`: count-up on first intersection, `requestAnimationFrame`, cubic ease-out; both short-circuit
on `prefers-reduced-motion`). Copy the *pattern*, not the duration: a console wants 180–320 ms and
6–10 px, not 700 ms and 24 px.

### 1. Page-to-page fade
- Every page's `<main>` fades and rises in on load: opacity 0 → 1, translateY 6 px → 0, ~220 ms,
  ease-out, via a CSS `@keyframes` (no JS needed for the enter).
- A same-origin link click fades the page **out** over ~120 ms before navigating. This needs a tiny
  progressive-enhancement script (below); without it navigation is instant and the fade-in still
  plays, so nothing is broken when JS is off.

### 2. One tiny script, no dependency, no build step
- New `const APP_JS: &str` in `crates/dashboard-api/src/lib.rs`, served at **`GET /app.js`**
  (`content-type: text/javascript; charset=utf-8`, `Cache-Control: no-store`), included by `page()`
  as `<script src="/app.js" defer></script>`.
- It does four things and nothing else:
  1. adds `document.documentElement.classList.add('id-js')` so reveal styles only apply when the
     script actually ran (with JS off, every section is visible);
  2. `IntersectionObserver` reveal: any element with `data-reveal` gets `.id-in` when it intersects
     (threshold 0.12, once), with a per-element `--i` stagger of 40 ms;
  3. link fade-out: a click on a same-origin `<a>` (not `target=_blank`, not a modifier click, not
     `#hash`) adds `.id-leaving` to `main` and navigates after ~120 ms;
  4. count-up for `data-count`: animates 0 → the number over ~700 ms, once, on first intersection
     (the number is already in the HTML as text, so the value is correct with JS off).
- `prefers-reduced-motion: reduce` short-circuits 2, 3 and 4 and the CSS animations are disabled in
  that media query.

### 3. Form filling brought in
- Every form on the console (login, import, try, set-status/upstream/policies, deploy, rollback,
  consumer, subscribe, authz settings, search) gets:
  - its fields revealed in a small stagger when the form scrolls into view (`data-reveal` +
    `--i`), and on page load for the login form;
  - a real focus treatment: the label lifts into the accent, the input's bottom rule grows from
    0 to 100 % width (transform, not layout), `:focus-visible` keeps a visible ring;
  - `:user-invalid` styling (the red rule) with the message already in the HTML;
  - a submit button that depresses 1 px on `:active` and shows a "Working…" label while the
    request is in flight (the form is a normal POST; the label change is cosmetic and does not
    block submission).
- No field is hidden behind an animation: if JS is off or reduced motion is on, they are just there.

### 4. Vertical + horizontal scrolling to keep the page short
- Tables get their own scroll pane: `.id-tablewrap { max-height: min(68vh, 720px); overflow-y: auto;
  overflow-x: auto; }` with a **sticky `thead`** (and a subtle shadow under the sticky header once
  scrolled). A 200-row client list scrolls inside the pane; the page length stays constant.
- A scroll-edge affordance: a 12 px gradient fade at the bottom of a pane that has more content
  below, and at the right edge when the table is wider than its pane — removed when the pane is
  scrolled to its end. CSS-first (the gradient is always there and hidden by a
  `scroll-timeline` / `animation-timeline: scroll(self block)` where supported, otherwise the
  script toggles `.id-end` on `scroll`).
- Long sections (the identity trust graph, the policy list on `/authz`, the audit log, the
  deployments ledger) sit inside a `max-height` pane rather than pushing the page down; the page
  itself keeps the summary strip and the rail/tabs in view.
- The sticky rail keeps the page orientation while the panes scroll; `scroll-margin-top` on pane
  anchors so a jump does not hide the heading under the header.
- No page may exceed ~3 viewport heights on the populated fixture at 1440 px, and no page may
  produce a horizontal document scrollbar at 390 px (measured, as in iteration 2).

### 5. What must not change
- The four states (populated, empty, refused, error card) still render identically and are still
  the only content that matters — motion must never delay the rendering of a refusal or an error.
- `th.num` alignment, the trust graph reading left-to-right, the honest counts, `aria-current`,
  `scope="col"`, amber contrast ≥ 4.5:1, `scrollWidth == innerWidth` at 390 — all still required.
- The non-identity pages may gain the same page-enter fade and reveal **only through the shared
  `page()` shell**; their layout and content do not change.
- No new crate, no build step, no external asset, no web font. One more route (`/app.js`) is the
  only addition to the 50 handler inventory — record it in the conformance inventory.
- Tests: the existing `mod http_tests` must still pass; add checks for `GET /app.js` (200,
  `text/javascript`, contains the `IntersectionObserver` and the reduced-motion guard) and for the
  `data-reveal` / `data-count` hooks on the identity pages and on the login form. The static
  snapshot writer must still produce pages that look right with JS disabled (they have no script
  running, so the content must be visible — verify one snapshot by eye).
