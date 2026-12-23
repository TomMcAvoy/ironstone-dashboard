# Evaluation — Attempt 2 (Iteration 3)

## Overall Verdict: PASS

> Owner's bar met: Design Quality **3/3**, Originality **3/3**. The console now reads as a
> technical instrument rather than a set of tables, and the iteration-3 motion is restrained,
> complete and measurable. The four states, honest counts, trust graph, rail/tabs and table
> grammar still hold. Remaining issues are narrow and do not change the verdict.

## Overall Assessment

Iteration 2 gave the identity section a point of view (a trust graph, a sticky rail, a row
grammar and a typographic system); iteration 3 gives it a movement language in the same register
— a 220 ms page enter, a 120 ms link fade-out, 240 ms section reveals, form fields that lift into
the accent, count-up on numeric summary cards, sticky table headers and scroll-edge fades. I
measured the live console at `http://127.0.0.1:8096` (signed in as the seeded admin) and the
populated static snapshots in Chrome 158 via `agent-browser` 0.45.0 at 1440x900 and 390x844.

All identity pages stay well under the 3-viewport limit (maximum 1.56 at 1440 live, 1.42 on the
populated fixture; 2.04 at 390), no identity page produces a horizontal document scrollbar at
either width, a 200-row client table stays inside a 612 px pane with a sticky header and working
edge fades, and `prefers-reduced-motion: reduce` stops every animation and leaves nothing hidden.
The remaining defects are visual/craft-level: the edge fade is script-dependent in the JS-off
snapshots, the 390 px clients table still breaks the word "default", and the error state still
plays the page-enter fade.

## Scores

| Criterion | Score | Status | Weight | Notes |
|-----------|-------|--------|--------|-------|
| Design Quality | 3/3 | PASS | HIGH | A unified, unmistakable "restrained operations console": federation trust graph with protocol-labelled hops, sticky counted rail, micro-label tables, two-line object cells, rare status colour, and motion that uses the same restrained grammar. The summary strip is a real grid (4 x 215 px at 1440, 2 x 2 at 390), the error card is still the best state in the set, and every page reads as the same instrument. |
| Originality | 3/3 | PASS | HIGH | The CSS-grid federation graph (`IdP ──▶ route ──▶ SP/OIDC`) is a genuinely custom composition; the monotone hops, protocol pill pairs, clickable count rail and mono identifiers are deliberate design decisions, not library defaults. The technical motion language (fade, rise, count-up, sticky panes with edge fades) reinforces that identity rather than decorating a template. |
| Craft | 2/3 | PASS | MEDIUM | Very clean execution at 1440 and 390: baseline alignment fixed, tap targets and focus rings visible, contrast passes, no overflow. Not 3 because at 390 the clients Tenant value wraps as `defaul` / `t`, the trust graph/table panes have no edge fade when JS is off, and SAML identifiers still break mid-token in the 1440 six-column table. |
| Functionality | 2/3 | PASS | MEDIUM | All four motion/containment promises work in a real browser: page fade-out/in, reveal on real scroll (0 elements left at opacity 0), form focus states, count-up, sticky headers, pane fades, reduced-motion short-circuit and JS-off visibility. Two small friction points: the Help `<details>` has no outside-click/Escape dismissal, and the error page's 220 ms enter fade briefly hides the measured error. |

## Measurements

### Identity page height (populated snapshots at 1440x900 and 390x844)

| Page | 1440 scrollHeight / innerHeight | 1440 ratio | 390 scrollHeight | 390 ratio |
|---|---|---|---|---|
| `/identity` | 1151 / 900 | 1.28 | 1720 | 2.04 |
| `/identity/clients` | 900 / 900 | 1.00 | 930 | 1.10 |
| `/identity/saml-sps` | 900 / 900 | 1.00 | 980 | 1.16 |
| `/identity/saml-idps` | 900 / 900 | 1.00 | 980 | 1.16 |
| `/identity/attribute-maps` | 900 / 900 | 1.00 | 866 | 1.03 |
| `/identity/bridge-routes` | 900 / 900 | 1.00 | 945 | 1.12 |
| `/identity/sessions` | 900 / 900 | 1.00 | 923 | 1.09 |
| `/identity/monitoring` | 1275 / 900 | 1.42 | 1711 | 2.03 |
| `identity-admin-api-down` | 900 / 900 | 1.00 | 992 | 1.18 |
| `identity-clients-empty` | 900 / 900 | 1.00 | 844 | 1.00 |

Live empty state at 1440: all eight identity pages are 900 / 900 = 1.00 except
`/identity/monitoring` at 1406 / 900 = 1.56. **All pages <= 3 viewport heights.**
`document.documentElement.scrollWidth == innerWidth` on every identity snapshot at 1440 (1440)
and at 390 (390); the header nav wraps at 390 and the search box is hidden.

### Motion measured

- **Page enter**: `main` computed animation `id-enter 0.22s`; closes with opacity 1 / no transform.
- **Page leave**: probe 70 ms after a real tab click on `/identity/clients -> /identity/sessions`:
  `main.className == "id-leaving"`, opacity `0.769`, transform `translateY(-0.92px)`; after
  navigation the new page reports `id-enter 0.22s`.
- **Reveal**: all ten populated snapshots with `/app.js` injected, after
  `window.scrollTo(0, document.documentElement.scrollHeight)`, left **0** `[data-reveal]`
  elements at opacity 0 (monitoring starts with 2 below the fold, 0 after scroll; overview
  starts with all in-viewport). Stagger hooks `--i:0..4` present on login and import forms.
- **Forms**: focusing `#spec` on `/apis/import` makes the label accent
  `rgb(14, 124, 134)` with `translateY(-1px)`, the textarea bottom rule
  `background-size: 100% 2px` (grows from 0), border accent, and a 2 px accent focus ring.
  On `/login`, typing `not-an-email` and tabbing matches `:user-invalid` with red border/rule
  `rgb(179, 38, 30)`. Dispatching submit changes the import button to `Working…` with
  `data-busy="1"` without blocking the form.
- **Reduced motion**: `matchMedia('(prefers-reduced-motion: reduce)').matches == true`;
  `main` animation `none`, all reveal transitions `0s`, 0 hidden reveals, count text already
  final (`1/2` in the overview fixture, `1.50/99.5/0.5/3` live) with no count-up, and a real
  link click navigates with no `id-leaving` class. CSS `animation/transition: none !important`
  and `opacity: 1 !important` are present.
- **JS off**: static snapshots have no `id-js` class and all `[data-reveal]` computed opacity
  is 1; content, summary strip and error card all render without the script.

### Scroll containment measured

- **200-row client table at 1440**: `.id-tablewrap` clientHeight **612** (max-height
  `min(68vh, 720px)` = 612), scrollHeight **13365**, page scrollHeight **1043** (1.16 viewport).
  Each row is a sane 64 px tall. At `scrollTop=120`, the sticky `th` stays at the pane top,
  `.id-scrolled` adds a shadow, pane class is `id-more-y`, fade `opacity: 1`; at the end the
  pane becomes `id-end-y` and fade opacity is 0.
- **200-row client table at 390**: wrapper clientWidth **350**, scrollWidth **640** (table
  `min-width: 640px`), clientHeight **574**, page scrollHeight **1324** (1.57 viewport),
  `scrollWidth == innerWidth` (390). Right edge fade `::before` is 1 at scrollLeft 0 and 0 at
  the end; bottom fade `::after` is 1 until vertically at the end; both removed by end.
- **Trust graph at 390**: `.id-graphscroll` is 489.52 px tall with scrollHeight 850, pane gets
  `id-more-y` and a fade (opacity 1) with JS; columns stack to a single 350 px column. At 1440
  the graph is 864 x 339 with three columns (234 / 293 / 234 px) and the strip is 4 x 215 px.
- **Numeric alignment**: every `.num` `th` computes `text-align: right` (Latency, Mappings,
  Requests/s, Success %, Error %, Sessions). Every `th` has `scope="col"`.

### Accessibility and consistency measured

- Contrast on `--paper` / `--bg`: amber-ink (`#8a4f00`) **6.17 / 6.56**, red (`#b3261e`)
  **6.14 / 6.54**, green (`#1f7a4d`) **5.00 / 5.32**, protocol pill muted **5.12** — all pass
  the 4.5:1 bar for the 12 px badge text.
- Active navigation has `aria-current="page"` on both the rail item and the tab (two per page);
  inactive items use `aria-current="false"`.
- Rail hover changes left border to `rgb(14, 124, 134)` on `--paper`; `:focus-visible` rules
  produce a 2 px accent outline with 2 px offset on links, buttons, tabs, inputs and rail items.
- Honest counts: Overview's rail/tab has no count; tabs show 2 / 2 / 2 / 1 / 2 / 2; IdP health is
  captioned "3 IdPs reported by health checks — 2 registered as SAML IdPs"; inactive sessions
  use the neutral `id-pill-off` (muted), not red.

## What's Working Well

- **The motion system is coherent, not decorative.** The timings sit in the 180–320 ms band the
  brief asked for (220 ms enter, 120 ms leave, 240 ms reveal, 16–18 ms focus), the movement is
  6 px rise / 1 px label lift, there is no bounce or parallax, and the reduced-motion path is a
  first-class branch rather than an afterthought.
- **Page-to-page navigation has both halves.** The link handler adds `.id-leaving`, the CSS
  fades and rises out in 120 ms, and the next page fades/rises in with `id-enter 0.22s`; a probe
  measured the leaving frame, not just the presence of a rule.
- **Containment genuinely keeps pages short.** A 200-row client list at 1440 grew the page to
  only 1043 px while the table scrolled 13365 px inside a 612 px pane; at 390 it stayed at
  1324 px with a 350/640 horizontal scroll and no page overflow. Sticky header shadow and both
  edge fades change state exactly at the ends.
- **Form filling is brought in without hiding it.** Login and import fields stagger with `--i`,
  the focused label lifts into the accent, the bottom rule grows from 0 to 100 % width, the
  focus-visible ring is visible, `:user-invalid` turns red, and the submit button reports
  `Working…`. With reduced motion, transitions are 0 s and fields are present.
- **The trust graph and row grammar survived intact.** The overview still reads left-to-right
  (IdP -> protocol-labelled hop -> receiving app), the single-column 390 degradation has no
  horizontal scroll, and every data page keeps the two-line object cell, mono identifiers,
  pill-pair protocol and right-hand state.
- **Iteration-1 defects are fixed and measured.** Numeric headers align right (no 400 px gap),
  the KPI strip is a true grid (no orphan card, equal widths), 390 tables scroll at a readable
  640 px minimum width, the shell header no longer produces a 1198 px document, amber is
  6.17:1 (was 3.95:1), hover/focus/ARIA/scope exist, counts reconcile and client name + ID are
  stacked.
- **Static snapshots still work without JavaScript.** No `id-js` class, reveal opacity is 1,
  and the empty, populated and error states are all visible; the popover Help menu also opens
  as an inline panel at 390 instead of overflowing the header.

## Issues Found

### Issue 1: Edge fades in static snapshots depend on the script (spec says CSS-first)

- **What**: At 390, `identity-clients.html` has a `.id-tablewrap` that is 350 px wide with
  640 px of content, but the right `::before` fade computes to `opacity: 0` because
  `.id-more-x` / `.id-more-y` are only added by `/app.js`. With JS off (the snapshot
  deliverable), the table ends abruptly at the right edge and the trust graph appears clipped
  with no cue that more exists below. The brief asked for the gradient to be always present
  and hidden by `scroll-timeline`/`animation-timeline` where supported, with the script only
  as the toggle fallback.
- **Where**: `.id-pane::before` / `::after` CSS and `syncPane()` in `APP_JS`; visible on
  `identity-clients-390-full.png` and `overview-populated-390-full.png`.
- **Why it matters**: The whole point of the containment is that the page stays short without
  hiding content from the operator; a clipped table with no edge cue is the one place where
  "short" becomes "missing".
- **Suggested fix**: Drive the base gradient from `@supports (animation-timeline: scroll())`
  so it is present without JS and only fades out at the end, and keep `.id-more-*` class
  toggling as the fallback for browsers without scroll-driven animations. Verify on a static
  snapshot with JS off that the 350/640 table shows the 14 px right fade.

### Issue 2: A short value still wraps mid-word at 390

- **What**: On the 390 clients snapshot the Tenant cell renders `defaul` on line 1 and `t`
  on line 2; on the 390 SAML SP snapshot entity IDs and ACS URLs also break mid-token, and
  the 1440 SP table breaks `metadata`, `SAML:...nameid...` and bindings across 3 lines.
  Identifier wrapping is allowed by the brief, but a single-character orphan on `default` is
  an auto-layout accident.
- **Where**: `/identity/clients` Tenant column at 390; `/identity/saml-sps` at 390 and 1440.
- **Why it matters**: It is the first visual defect an operator sees on the phone view and
  makes the table look unfinished despite the fixed min-width.
- **Suggested fix**: Add `white-space: nowrap` to short columns (Tenant, State, Name, Enabled,
  Binding) and keep `overflow-wrap: anywhere` only on Entity ID / URL / URN columns; raise the
  SP/IdP table `min-width` (e.g. 44–48 rem) so identifiers get a longer line before wrapping.

### Issue 3: The error page still plays the 0.22 s entry fade from opacity 0

- **What**: `main { animation: id-enter .22s ease-out }` applies to the admin-API-down page
  too (measured `id-enter 0.22s` on `identity-admin-api-down.html`). The error text is in the
  DOM immediately, but its first paint is opacity 0 and it fades up over 220 ms. Iteration 3
  §5 says motion must never delay the rendering of a refusal or an error.
- **Where**: shared `<main>` animation in the shell; all error/refusal renders.
- **Why it matters**: The failure state is the one place where time-to-truth matters most;
  even a short fade is a visual delay in the state that should be instantaneous.
- **Suggested fix**: Have the error/refusal path add a class that sets
  `main { animation: none }`, or restrict the enter animation to `main:not(.id-instant)` and
  mark error/refusal pages server-side.

### Issue 4 (minor): Help panel has no light-dismiss

- **What**: The Help menu is a native `<details>` and closes only when its summary is clicked;
  it stays open on outside click or Escape, and at 1440 it overlays the lede and summary strip
  until re-clicked.
- **Where**: header `.navmenu`; opened on `/identity` at 1440 and 390.
- **Why it matters**: It is a small interruption to the scan-first flow, especially on the
  identity overview where the summary strip is the first thing the operator wants.
- **Suggested fix**: Add a small outside-click / Escape close in `APP_JS` (the script already
  exists), without preventing native toggle on the summary.

## Priority Fixes for Next Attempt

1. Make the pane edge fade CSS-first so the 390 snapshots show the right/bottom cue with JS
   off, and keep the script only as fallback.
2. Add `white-space: nowrap` to short columns and widen the 390 SP/IdP table minimum so
   `default` no longer becomes `defaul` / `t`.
3. Skip the 0.22 s `main` enter animation on error/refusal states; add outside-click/Escape
   dismissal to the Help panel.

## Should the next attempt REFINE or PIVOT?

**REFINE.** The direction is right and the owner's 3/3 bar is met: the trust graph, counted
rail, typographic system, honest counts and technical motion now reinforce one identity. No
pivot is warranted. If another pass is made, it should only tighten the three craft items above
(edge fade fallback, 390 column wrapping, error-state instant paint) and the Help dismissal.

---

### Files and evidence

- Screenshots from this round: `docs/design/eval-shots/eval2/` (including
  `overview-populated-1440-full.png`, `overview-populated-390-full.png`,
  `clients-390-full.png`, `saml-sps-390-full.png`, `table-pane-scrolled-1440.png`,
  `login-focus.png`, `import-focus.png`, `help-open-1440.png`, `help-open-390.png`).
- Static snapshots evaluated: `docs/design/snapshots/identity-*.html` (10 files).
- Live console: `http://127.0.0.1:8096` (signed in as admin@localhost / ironstone; admin API
  returns empty lists, so populated-state evidence is from snapshots and injected 200-row
  tables used only in-page for scroll measurement).
