# Swarm Briefing for Overview

**Status — Proposal.** Add an opt-in, read-only analyst to the admin dashboard. Its job is to answer three questions for an operator opening Overview. What changed? What needs attention? Where can I check the evidence?

## What the operator sees

Place a compact **Swarm Briefing** between the status counters and Alerts on [Overview](../web/src/pages/OverviewPage.tsx). Show one headline, a short summary, up to three linked takeaways and an optional suggested focus. Label it as AI-generated and show the snapshot time and ledger sequence. Keep [Alerts](../web/src/components/overview/Attention.tsx) visible and authoritative even when the briefing is unavailable.

An illustrative briefing using synthetic data might read like this.

> **Swarm Briefing** · AI-generated · 2 minutes ago · through #1842
>
> **More proposals are opening, while decision times are holding steady.** The swarm opened 24 proposals in the past day, up from 12 the day before. Median decision time stayed at six minutes.
>
> - Five of the 14 decisions in the past day were failures. **View outcomes in Analytics**
> - Three pending proposals have active juries with no reserves. **Inspect prop-42, prop-51 and prop-57**
> - Two recent deliveries failed permanently. **View events #1810 and #1836**
>
> **Suggested focus** — Check which juries still need votes before their deadlines.

On a quiet day, a single sentence can be enough. Avoid filling space with generic advice, predicting quorum or implying that two observations share a cause without supporting evidence.

## How to connect the analyst

Start with one server-side model call per refresh behind a provider-independent Rust interface. Give the model a bounded snapshot and ask it to prioritize and explain the evidence. Keep the analyst outside the governed agent roster. It needs no signer, private keys, nonces, voting rights or command tools.

| Option | Trade-off |
| --- | --- |
| Backend model call | Recommended first version. One shared result, predictable cost and explicit control over the data sent to the provider. |
| External agent with read-only MCP tools | Useful for investigating anomalies. Requires scoped access, tool budgets and more round trips. |
| Browser model call | Easy to prototype, but complicates credential handling and repeats work for each viewer. |

### 1. Build the evidence in Rust

Add a context builder beside [admin analytics](../crates/swarm-governor-mcp/src/admin/analytics.rs). Start with one published state and the matching [analytics window](../crates/swarm-governor-mcp/src/runtime/analytics.rs). Capture 48 hours once to compare the latest 24 hours with the preceding 24 and highlight changes in the last hour. Bound additional ledger reads by the captured head. Release locks before aggregation and provider calls.

| Signal | Evidence to include |
| --- | --- |
| Current conditions | Pause status, active agents, pending proposals and queued effects |
| Decisions | Openings, resolutions, pass rate, failure codes and median decision time |
| Participation | Aggregate turnout, silent juror replacements, active juries without reserves and deadlines adjusted for pauses |
| Operations | Recent delivery outcomes, alert codes and severities, with coverage limits |
| Sources | Stable references to analytics windows, proposals and ledger events |

Compute counts, rates and differences in Rust across the full relevant population. Include denominators and distinguish zero observations from missing data. For capped lists, describe the sample and avoid claims about the whole window. Respect the [dashboard's known relationship gaps](dashboard-rework.md#session-4-results). In particular, a shared sequence alone does not establish that an alert belongs to a proposal.

### 2. Generate and validate the briefing

Send only allowlisted fields. Exclude raw command parameters, secret ballots, credentials and free-form alert or delivery text. Treat any agent-supplied strings as untrusted data. Keep provider credentials on the server and make external processing an explicit deployment choice.

Give each fact a short identifier. Ask the model for structured output like this abbreviated example.

```json
{
  "headline": "Three pending proposals have juries without reserves",
  "summary": "No replacement jurors are available for these active juries.",
  "takeaways": [
    {
      "text": "Check the outstanding votes before the next deadline.",
      "evidence_ids": ["jury-42", "jury-51", "jury-57"]
    }
  ],
  "suggested_focus": null
}
```

Validate field lengths, item counts and evidence IDs against the snapshot. Resolve references to dashboard links in application code. Render plain text and reject unknown references. Prefer inserting exact figures from the referenced facts in the UI. Reference checks alone cannot guarantee that an interpretation is correct.

### 3. Share one cached result

- Serve the latest validated result from a proposed authenticated `GET /admin/briefing` route in the [admin router](../crates/swarm-governor-mcp/src/admin.rs). Include server-owned snapshot time, generation time, source sequence and refresh status. A page load should never wait for inference.
- Start with a background check every 5–10 minutes. Refresh when relevant facts change, including changes caused by rolling windows or approaching deadlines. Debounce urgent triggers such as a pause or critical escalation.
- Let an operator request a refresh through a rate-limited `POST /admin/briefing/refresh`. Coalesce concurrent requests and allow one generation at a time per governor.
- Apply a timeout and retry backoff. On failure, label the last valid briefing as stale or show a short unavailable state. Hide the card when disabled. Discard cached and in-flight results when the ledger is restored, and clear the client view when switching servers.
- Keep generated text out of the governance ledger, replay and state roots. The analyst cannot submit commands or suppress alerts.

## Verification and follow-up

Use a fake provider to test empty and partial data, paused deadlines, missing baselines, redaction, invalid evidence, concurrent requests, timeouts and ledger restores. Cover the admin contract in Rust and [the dashboard client](../web/src/api/), then test that evidence links open the correct investigation and that failures leave Alerts usable.

If operators need deeper explanations, expose narrowly scoped read-only tools for comparing windows, inspecting proposals, checking aggregate participation and looking up delivery failures or audit events. Limit calls, time and returned records per investigation. An **Ask follow-up** action could then answer questions such as “Which groups account for the drop in participation?” using the same evidence and access rules.
