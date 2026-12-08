---
target: security dashboard interface
total_score: 22
max_score: 40
na_heuristics: 
p0_count: 0
p1_count: 3
target_identity: "file:C:\\Users\\Programador 14\\Downloads\\security_dashboard v3\\frontend\\src\\App.tsx"
target_fingerprint: "sha256:37e0faad865024fbf093215e85b46afaf0409b8eb62c4945b1d378957591dfd8"
target_path: "C:\\Users\\Programador 14\\Downloads\\security_dashboard v3\\frontend\\src\\App.tsx"
timestamp: 2026-12-08T17-45-58Z
slug: frontend-src-app-tsx
---
# Security dashboard critique

## Design Health Score

**22/40 — Acceptable**

| # | Heuristic | Score | Key issue |
|---|---|---:|---|
| 1 | Visibility of System Status | 2/4 | Connection and refresh states appear, but there is no last-updated time; “ACTUAL” may overstate a periodically refreshed view. |
| 2 | Match System / Real World | 3/4 | Spanish labels fit the audience; P1 severity and “bouncers” may need explanation. |
| 3 | User Control and Freedom | 2/4 | Navigation and retry are available; the events list has no visible reset or pagination. |
| 4 | Consistency and Standards | 3/4 | Status treatments are consistent, but disabled destinations look available. |
| 5 | Error Prevention | 2/4 | Aggregate counts lack a time window, which can lead to incorrect interpretation. |
| 6 | Recognition Rather Than Recall | 3/4 | Navigation and empty states are clear; the significance of several metrics must be inferred. |
| 7 | Flexibility and Efficiency | 1/4 | No visible shortcuts, bulk triage, or way to move past the first 100 events. |
| 8 | Aesthetic and Minimalist Design | 3/4 | Cohesive dark palette; tiny labels and an oversized placeholder chart weaken scanability. |
| 9 | Error Recovery | 2/4 | Retry is clear, but raw API errors may not explain a next step. |
| 10 | Help and Documentation | 1/4 | A help card appears, but it does not seem to open guidance. |
| **Total** | | **22/40** | **Acceptable; notable usability work remains.** |

## Design Specificity Verdict

The interface feels more authored than a generic SOC template: the Spanish copy and the explicit warning that missing reporting data is not evidence of safety help establish product character. However, the main screen leans on familiar metric cards and an empty chart, while leaving the key operational question—what needs attention now?—unclear.

The detector found no issues in `frontend/src/App.tsx`. Scanning all of `frontend/src` found one `overused-font` warning for Inter in `frontend/src/styles.css:2`. The app rendered in a fresh local browser tab, but the hub returned an API 500 error, so populated data states were unavailable for visual inspection. Script injection was unavailable, so no overlay is available. Critique of populated states relies on source review.

## Overall Impression

The structure is coherent and the empty states are unusually candid about missing data. The biggest opportunity is to put critical events and their time scope ahead of accumulated totals.

## What's Working

- The report note warns users not to treat missing history or coverage as proof that there are no threats.
- Empty states explain what data is missing and sometimes how to supply it.
- Labeled navigation and consistent status treatments help operators move between summary, events, hosts, and reports.

## Priority Issues

1. **[P1] Totals have no time scope.** “Total almacenado en el hub” and “Datos disponibles en el hub” do not tell an operator when the counts apply. This makes alert volume and severity hard to interpret during response. **Fix:** Show a consistent “as of” time and an explicit aggregation window; add range selection when the data supports it. **Suggested command:** `$impeccable clarify`.
2. **[P1] Critical risk does not lead the scan.** Four metric cards have equal visual weight, while critical events appear farther down in a dense table with very small text. **Fix:** Give the critical count and newest critical events a prominent first-scan position, with legible event details. **Suggested command:** `$impeccable layout`.
3. **[P1] Small text undermines scanability and access.** Many labels, table cells, and badges are 8–10 px, with secondary text using muted contrast. **Fix:** Increase body and table type sizes, strengthen secondary text contrast, and make controls easier to target. **Suggested command:** `$impeccable audit`.
4. **[P2] The empty chart consumes prime space while implying live history.** Axes, a legend, and the “ACTUAL” tag suggest a plotted series, even though the panel says history is unavailable. **Fix:** Make the unavailable state the main content until a series exists; remove misleading live-chart framing and show a useful next step if one is available. **Suggested command:** `$impeccable distill`.
5. **[P2] Some elements suggest unavailable actions.** The help card looks interactive but does not open guidance; disabled admin destinations lack a reason. **Fix:** Make help navigable, and explain or remove unavailable destinations. **Suggested command:** `$impeccable clarify`.

## Persona Red Flags

- **Alex, power user:** The events view appears capped at 100 results and offers search plus a type filter, but no visible pagination or bulk triage.
- **Sam, accessibility-dependent user:** Tiny table text and badges may be difficult to read, and status relies heavily on color. Keyboard and screen-reader behavior of the mobile menu needs direct checking.
- **Jordan, first-timer:** P1 and “bouncers” may be unfamiliar; the help card does not appear to open the promised guidance.

## Minor Observations

Event search has no visible clear action. The events table can overflow horizontally on mobile, making column comparison harder. Reconcile “ACTUAL” with periodic refresh and the missing historical health series.

## Questions to Consider

- Which single item should an operator notice first when a critical event arrives?
- What timeframe do users expect the headline totals to represent?
- What should the chart panel offer before history exists?
