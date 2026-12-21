# Swarm Governor dashboard rework

Design and implementation plan based on the UI at `72c68f3`. All four dashboard sessions are implemented. [Session 4 results](#session-4-results) lists the remaining API gaps.

| Session | Deliverable | Operator question |
| --- | --- | --- |
| [1](#1-shared-shell-and-navigation) | Shared shell and navigation | Is the dashboard current, and can I reach an alert? |
| [2](#2-overview) | Overview | What needs my attention right now? |
| [3](#3-audit-ledger) | Audit ledger | What happened, and what has been verified? |
| [4](#4-cross-page-investigations) | Cross-page investigations | How do I follow a decision and return to where I started? |

Keep the Flint palette, square edges, typography and restrained use of status colors. Preserve the read-only workflow. Analytics owns trends and outcomes over time. Topology owns organizational structure and authority. Use the existing admin API first.

## Review baseline

The review used a local dashboard build in Chromium with synthetic data, including 12 pending proposals, multiple policy leaves and five seated jurors per jury. These observations are reproduction cases, not production measurements.

| Observation | Where to address it |
| --- | --- |
| At 390 × 850, the sticky header occupied up to 337 px. No proposals appeared on the first screen. | 1, 2 |
| Clicking Alerts twice at 1100 px left the page at the top both times. The inbox followed the entire left column. | 1, 2 |
| At 1440 × 850, only two complete proposals fit on screen. At 1100 px, Alerts started over 3,000 px down the page. | 2 |
| At 960 px, the Audit summary had zero width. The event hash still occupied 132 px. | 3 |
| With Audit filtered to votes, opening a juror replacement from Overview showed the event over a list that excluded it. | 1, 4 |

## 1. Shared shell and navigation

Start in [HeaderStrip](../web/src/components/HeaderStrip.tsx), [App](../web/src/App.tsx), [OverviewPage](../web/src/pages/OverviewPage.tsx) and [useGovernorStore](../web/src/store/useGovernorStore.ts).

Keep the current server, governance mode, stream connection, unread alerts and navigation easy to find. On small screens, condense secondary controls into a menu and keep the tabs on one accessible row. Retain a shortcut to verification.

Separate governance mode from connection status. The original header defaulted to Active before health returned, and the Overview activity indicator stayed green regardless of stream status. Show unknown or stale state explicitly. Keep authorization and external-origin warnings visible.

### Acceptance criteria

- [x] A cold start, failed health request or disconnected stream cannot imply a confirmed healthy state. Paused governance remains distinguishable from an offline stream.
- [x] Alerts opens and focuses the inbox from any tab, including Overview itself. The sticky header leaves the heading visible. Check when the pending scroll request is cleared relative to the animation frame.
- [x] Opening a sequence from another page clears incompatible filters. Reproduce with a votes-only filter and a juror replacement. Session 4 adds return navigation and surrounding history.
- [x] At 390 px, navigation and status remain usable by keyboard and touch without a tall stack of sticky controls.

### Session 1 results

- The header shows **Unknown** until health returns. It marks the last known mode **stale** on a failed refresh, expired snapshot, newer stream sequence or disconnected stream. Health expires after 45 seconds, allowing 15 seconds beyond the live polling interval. Overview and the header share the same stream indicator.
- Alerts focuses the inbox heading before clearing the request inside the animation frame. Initial panel loads keep the heading visible unless the operator moves focus or scrolls away.
- Chromium checks used synthetic data at 390, 960, 1100, 1280 and 1440 px wide and 850 px tall. The sticky header measured 110 px at the first three widths and 66 px at the other two. The 390 px layout kept all four tabs on one row. Keyboard and touch checks covered Alerts, the menu, verification and connection settings.
- Checked quiet and busy queues, delayed proposals, a pause, failed health requests, stream closure, reconnection and authorization errors. Checked the external-origin warning at 390 px. Opened Alerts twice on Overview and from each other tab. Jumping to juror replacement #1223 cleared the votes-only filter. With 1,225 events, #1020 stayed selected on the second page when #1225 arrived.
- `bun install --frozen-lockfile` and `bun run verify` passed, including 46 tests. Vite still warns about the Topology chunk size. No admin API changes were needed.

**Session 2 handoff.** The inbox still follows the proposal queue below 1280 px. Put urgent items first and preserve the focus target when moving the inbox. Session 3 still owns narrow Audit rows. Session 4 adds return navigation and surrounding history.

## 2. Overview

Start in [OverviewPage](../web/src/pages/OverviewPage.tsx), [TopologyPage](../web/src/pages/TopologyPage.tsx), [API types](../web/src/api/types.ts) and [formatters](../web/src/lib/format.ts).

Replace the four large cards with a compact status line for active agents, pending proposals, queued effects and ledger head. Link to Topology and Audit for detail. Put urgent items before the proposal queue at every width.

**Attention.** Surface new human escalations, imminent deadlines, juries without reserves, permanent delivery failures, pauses and connection problems. Give each a plain-language explanation and a link to the relevant evidence. Keep the healthy state brief. Marking an alert read only changes the local unread count. An empty reserve alone does not establish quorum failure.

**Proposals.** Keep Pending, Resolved and All views, deadline ordering for pending proposals, and cursor pagination. Lead with the action and ID. Show stage, participation, next deadline or outcome, and a history link. Expand in place for parameters, individual policies, exact weights, seated jurors, replacement timers and reserves.

| Example action | Stage | Participation | Time left |
| --- | --- | --- | --- |
| Approve budget · P-401 | 2/2 | 3/5 votes · No reserves | 04:12 |
| Deploy service · P-405 | 1/2 | 4/5 votes · 2 reserves | 07:50 |

**Secondary panels.** Combine queued effects and recent outcomes into Delivery. Turn the raw stream into readable activity with links where a sequence exists. Keep revocations and alert history accessible. Highlight saturation near the rate limit and put routine usage in details. Move the full group rollup to Topology, preserving access to group counts and strikes.

### Acceptance criteria

- [x] With the review workload, aim for 8–10 collapsed proposals at 1440 × 850 in a quiet state. At 390 px, the first screen shows an alert or a proposal.
- [x] A long proposal list never pushes urgent alerts below the entire queue. Loading, unavailable and genuinely empty panels are distinguishable.
- [x] Multiple policies retain separate tallies. Never infer a combined quorum from participation. Preserve server clock adjustment, frozen timers during pauses, and per-juror replacement times.
- [x] Expanding a proposal, loading more and receiving live updates preserve the operator's place and selection.

### Session 2 results

- The compact status line links to Topology and Audit. The Alerts inbox stays above the queue in every view, including Resolved and All. New stream alerts have a local unread count. **Mark read** leaves the server history and independent delivery, jury and deadline warnings intact. Alert history shows up to 100 records.
- Overview flags active stage deadlines within 60 seconds and escalation usage at 80% of the limit. Unavailable reserves and zero reserves are distinct. Only a pending policy in the current stage can trigger a reserve warning. The dashboard makes no quorum prediction.
- Collapsed rows show separate participation counts for current-stage policies. Expand for parameters, tallies, exact weights, jurors and individual timers. Delivery combines queued effects and recent outcomes. Activity links to the relevant events. Topology now includes the group counts and strikes table.
- In Chromium at 850 px tall, the quiet 12-proposal workload showed 3 complete rows at 390 px, 7 at 960 px and 8 at 1100, 1280 and 1440 px. At 390 px, the busy view showed the pause, a new alert and a jury warning on the first screen. Checked repeated Alerts jumps, loading, empty and unavailable panels, failed refreshes, reconnects and authorization errors.
- With 57 proposals, checked all three views, deadline order, a one-day server clock offset, frozen replacement times, expansion, pagination and a live reorder. An expanded proposal that moved beyond the loaded cursor reopened when its page loaded. Loading another page moves keyboard focus to the first new proposal. With a delayed verification request, Escape returned focus to the mobile menu button.
- A votes-only Audit filter cleared on opening juror replacement #1223. With 1,225 events, #1020 remained selected when #1225 arrived.
- `bun install --frozen-lockfile` and `bun run verify` passed, including 53 tests. The existing Vite size warning for Topology remains. No admin API changes were needed.

**Session 3 handoff.** Overview checks deadlines on loaded pending pages in deadline order. For longer queues, Analytics supplies the total number of depleted juries and up to eight priority proposals across all pages. The inbox states its coverage. Session 3 owns the narrow Audit layout and inspector. Session 4 still needs to restore the originating filter, expanded row and scroll position after navigation.

## 3. Audit ledger

Start in [LedgerPage](../web/src/pages/LedgerPage.tsx), [EventInspectorDrawer](../web/src/components/EventInspectorDrawer.tsx), [HeaderStrip](../web/src/components/HeaderStrip.tsx), [query invalidation](../web/src/api/queries.ts) and the [events endpoint](../crates/swarm-governor-mcp/src/admin/ledger.rs).

Use a resizable desktop split view. Keep the virtualized event list visible as the operator selects successive events. On small screens, use compact event rows and a full-screen inspector with previous, next and back controls.

**Event history.** Prioritize sequence, date and time with explicit timezone, event kind, actor and readable summary. Move hashes into the inspector. Keep server-side filters, both sort directions and cursor pagination. Add direct sequence lookup, removable filters and shortcuts for governance, voting, sanctions and execution. Use a kind selector within a category if the endpoint only supports one kind. Filtering one loaded page cannot represent the full ledger.

**Inspector.** Keep the selected tab when stepping between events.

| Tab | Contents |
| --- | --- |
| Summary | What happened, who acted, affected entities and recorded outcome |
| Context | Related proposal history, preceding actions and linked effects where available |
| Payload | Decoded JSON, canonical CBOR and copy controls |
| Integrity | Signature, event and previous hashes, checkpoint reference and verification coverage |

**Verification.** Show the head, last verified sequence, time of verification, checkpoint and events since verification. Retain the existing sequence, head hash and state root comparison for a current result. Distinguish unchecked, running, current, outdated and failed checks. A newer head alone does not mean verification failed.

### Acceptance criteria

- [x] Summaries remain readable at 960 px and on phones. The inspector supports keyboard navigation and returns focus to the selected row on close.
- [x] Label counts independently, for example “7 matching events loaded · 1,225 events in ledger”. The API's `total_ledger_events` is the ledger-wide count.
- [x] Follow live can be turned off. New commits then leave selection and scroll position stable, with a way to see new events. Re-enable it to catch up.
- [x] Sequence lookup handles genesis #0, events beyond the first page, missing events and invalid input. Detail requests retain on-demand CBOR loading and expose retry on failure.
- [x] Switching servers or receiving a restored-ledger resync clears obsolete selection and verification state.

### Session 3 results

- Audit uses a resizable split view from 896 px and a full-screen inspector below that width. Drag the divider or focus it and use Left and Right. Up and Down in the inspector step through the displayed order and retain the tab. Back or Escape restores row focus.
- The virtual list shows UTC dates and times, actors and summaries. The kind selector groups all 17 server filters under Governance, Voting, Sanctions and Execution. Each request selects at most one kind. Checked author, proposal and range filters, removal, empty results, both cursor directions and “7 matching events loaded · 1,225 events in ledger”.
- Direct lookup clears unrelated filters. For older events it sets a removable upper bound four sequences beyond the target so the first page includes nearby events. Checked genesis #0, #42, missing #1700 and invalid input. Payload and Integrity request canonical CBOR and the full signature on demand. Checked detail and list retries, copying CBOR and linked delivery in Context.
- With Follow live off, the list stays bounded at the loaded head across pagination and reconnects. The new-event count covers the whole ledger. Re-enabling closes the inspector and catches up with the current filters. **Show latest** also clears filters and restores newest first. With 400 rows loaded, #1020 and the scroll offset held when #1225 arrived. Repeated catch-up five times at 1280 px after fixing a race with focus restoration.
- Audit and the header share verification state. A newer head makes a successful check outdated. A failed request preserves the last successful check and time. Changing servers or receiving `cursor_ahead` retires old queries, clears selection and verification, and discards late responses.
- Chromium checks used synthetic responses at 390, 960, 1100, 1280 and 1440 px wide by 850 px tall. At 960 px the test summary measured 266 px across in the full list and 438 px in the split view. At 390 px it measured 338 px. Checked idle and live histories, paused governance, stream reconnection and errors.
- `bun install --frozen-lockfile` and `bun run verify` passed with 62 tests. The existing Vite size warning for Topology remains. No admin API changes were needed.

**Session 4 handoff.** Context shows up to five preceding events and opens the full proposal history oldest first. Preserve the originating filters, selection and scroll position when adding URL and browser history support. The author filter matches substrings. Recent outcomes provide command IDs but lack proposal IDs and resolving sequences. Avoid inferring a causal link from adjacent events.

## 4. Cross-page investigations

Start in [useGovernorStore](../web/src/store/useGovernorStore.ts), [AnalyticsPage](../web/src/pages/AnalyticsPage.tsx), [AgentInspectorDrawer](../web/src/components/topology/AgentInspectorDrawer.tsx) and the Overview and Audit components above.

Make tab, selected sequence, order and useful filters shareable through the URL. Keep credentials and connection settings out of links. Resolve links against the currently configured server. Use browser history to restore the originating page, filters, scroll position and expanded item.

### Acceptance criteria

- [x] From an Overview escalation, open its event highlighted in context. Follow the associated proposal chronologically, inspect a vote, then return to the same Overview row.
- [x] From Analytics, open a proposal's history. From Topology, open an agent's authored events. Back restores the original chart selection or agent view.
- [x] Reloading a link restores its investigation after connection. Missing or excluded events have an explicit recovery path. Unrelated filters cannot silently hide the selection.
- [x] Only present relationships supported by returned data. Record any API gaps for richer causal links or historical state inspection as follow-up work.

### Session 4 results

- Copy the address bar to share the active investigation. For example, `?tab=ledger&order=asc&proposal=prop-5&seq=6&view=Context` opens the selected event within a proposal history. Links use the recipient’s configured server. The dashboard ignores connection parameters and keeps credentials out of URLs and history state.
- Browser Back and Forward restore the originating tab, filters, selection, expanded proposals and scroll positions. Closing a row inspector returns to its originating list entry. A direct link closes in place. Typing a filter or stepping between events updates the current entry. Analytics remembers the selected interval by its midpoint as the reporting window moves. Topology restores the group, roster filters, agent and activity tab.
- Overview automatically searches up to five pages of 50 proposals to restore expanded rows on reload or Back. If a row is missing, use **Load more proposals** when available, open its history or dismiss the expansion.
- Overview alerts open the highlighted sequence in Context. Context uses the event’s proposal ID when available. For a permanent failure it can also use the proposal ID from an `action_permanent_failure` alert at the same sequence. Reserve alerts link directly to their proposal in Overview because their sequence is the ledger head at the time of the alert. A synthetic permanent-failure alert at #1221 led to proposal history oldest first, vote #6 and back to the same focused alert. A standalone escalation at #1222 offered no proposal link.
- **Authored events** uses the new optional `exact_author=true` flag with `author` on `GET /admin/events`. This applies the store’s exact match before pagination. Manual author searches retain substring matching. The dashboard rejects mismatched authors from older servers. The health and SSE fixture is unchanged.
- Deep Audit links can add a removable range bound near the selection to avoid loading every intervening page. Excluded events offer **Show in context**. Missing events offer retry, connection settings and the latest events. Updating credentials on the same server retains the investigation. Changing servers or restoring a ledger rotates an opaque tab-local identifier so Back cannot reopen obsolete selections after a reload.
- Chromium checks used synthetic responses at 390, 960, 1100, 1280 and 1440 px wide by 850 px tall. Checked an expanded second-page row among 57 proposals, scroll and focus in a 30-alert history, chart and agent selections, author prefix collisions, a pause and a live commit during inspection, reconnection, authorization recovery, reload, excluded and missing events, genesis and a restored-ledger resync. Back restored frozen event #1020 on the second page of a 1,225-event ledger.
- `bun install --frozen-lockfile` and `bun run verify` passed with 68 frontend tests. The existing Vite chunk size warning for Topology remains. Rust formatting, Clippy, workspace tests (88 passed, one ignored doctest) and rustdoc with warnings denied passed.

**API follow-up.** The runtime records standalone agent escalations without a proposal ID. Their evidence references do not establish a proposal relationship. A direct link would require an explicit association. Context can check the latest 100 alerts and locally unread alerts. Older alert-only links need lookup by sequence. Recent outcomes lack the resolving sequence and proposal ID, so command IDs alone cannot reconstruct every delivery chain. The state endpoint returns the current snapshot. Inspecting governance state at a past sequence would require a historical snapshot or replay endpoint.

## Verification for each session

Run the frontend checks from the repository root.

```sh
(cd web && bun install --frozen-lockfile && bun run verify)
```

The [Chromium regression suite](../web/tests/dashboard.mjs) uses synthetic admin responses and the production build. Install the matching headless browser once, then run the suite with Node 22 and Bun available.

```sh
(cd web && bunx playwright-core install --only-shell chromium)
(cd web && bun run test:browser)
```

Exercise the affected flows at 390, 960, 1100, 1280 and 1440 px wide. Include quiet, busy, paused, reconnecting and error states. Use synthetic data for repeatable checks. Exercise an event history longer than one page and a live commit while inspecting an older event. Add regression tests for changed state transitions, query behavior and formatting.

If an admin API change becomes necessary, follow [AGENTS.md](../AGENTS.md) for Rust and frontend contract updates, tests and shared fixture handling.
