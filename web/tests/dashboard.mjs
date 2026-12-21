import assert from "node:assert/strict";
import { before, after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const home = "http://127.0.0.1:5179/";
const dist = fileURLToPath(new URL("../dist/", import.meta.url));
let browser;
before(async () => {
  browser = await chromium.launch();
});
after(async () => browser?.close());

const reserve = {
  id: 1,
  seq: 73,
  code: "sortition_reserve_exhausted",
  proposal_id: "prop-10",
  message: "No reserves",
  created_at: 1,
};
const alerts = [
  reserve,
  { ...reserve, id: 2, seq: 74 },
  { ...reserve, id: 3, seq: 74, code: "action_permanent_failure", proposal_id: "prop-11" },
];

function event(seq) {
  const failure = seq === 74;
  return {
    seq,
    timestamp: 1,
    author: "agent:a",
    kind: failure ? "action_outcome" : seq === 73 ? "escalate" : "vote",
    payload: failure ? { status: "permanent_failure", command_id: "cmd" } : {},
    proposal_id: failure || seq === 73 ? null : "prop-1",
  };
}

async function dashboard(t, width = 1280) {
  const page = await browser.newPage({ viewport: { width, height: 850 } });
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  t.after(async () => {
    await page.close();
    assert.deepEqual(errors, []);
  });
  const state = { head: 999, count: 57, cursors: [] };
  await page.addInitScript(() => {
    const original = window.fetch;
    window.fetch = (url, options) =>
      String(url).endsWith("/admin/stream")
        ? Promise.resolve(
            new Response(
              new ReadableStream({
                start(controller) {
                  window.connections = (window.connections ?? 0) + 1;
                  window.emit = (message) =>
                    controller.enqueue(
                      new TextEncoder().encode("data: " + JSON.stringify(message) + "\n\n"),
                    );
                  window.disconnect = () => controller.close();
                },
              }),
              { headers: { "Content-Type": "text/event-stream" } },
            ),
          )
        : original(url, options);
  });
  await page.route("**/*", async (route) => {
    const { pathname, searchParams: q } = new URL(route.request().url());
    if (!pathname.startsWith("/admin/"))
      return route.fulfill({
        path: dist + (pathname === "/" ? "index.html" : decodeURIComponent(pathname.slice(1))),
      });
    const server_time = Math.floor(Date.now() / 1000);
    const data = {
      health: { last_seq: state.head, mode: "active", last_checkpoint_id: 2, server_time },
      alerts: { alerts, total: alerts.length, server_time },
      effects: { pending_effects: [], recent_outcomes: [] },
      revocations: { revocations: [], total: 0 },
      "org/summary": { totals: { active: 1 } },
      analytics: { attention: [], jury: { no_reserve: 0 } },
    };
    if (pathname === "/admin/proposals") {
      const start = Number(q.get("cursor"));
      state.cursors.push(start);
      const end = Math.min(start + 50, state.count);
      const proposals = Array.from({ length: end - start }, (_, i) => ({
        id: "prop-" + (start + i),
        proposer: "a",
        action_type: "deploy",
        created_at: 1,
        active_stage: 0,
        total_stages: 1,
        status: "pending",
        stage_expires_at: server_time + 500 + start + i,
        leaves: [],
      }));
      data.proposals = {
        proposals,
        server_time,
        total_matched: state.count,
        next_cursor: end < state.count ? String(end) : null,
      };
    }
    if (pathname === "/admin/events") {
      const limit = Number(q.get("limit"));
      const items = Array.from({ length: state.head + 1 }, (_, i) => event(i)).filter(
        (e) =>
          e.seq >= Number(q.get("from_seq")) &&
          e.seq <= Number(q.get("to_seq") ?? state.head) &&
          (!q.has("kind") || q.get("kind") === e.kind) &&
          (!q.has("proposal_id") || q.get("proposal_id") === e.proposal_id),
      );
      if (q.get("order") === "desc") items.reverse();
      const events = items.slice(0, limit);
      data.events = {
        events,
        total_ledger_events: state.head + 1,
        has_more: items.length > limit,
        next_from_seq: events.at(-1)?.seq + 1,
        next_to_seq: events.at(-1)?.seq - 1,
      };
    }
    const json = data[pathname.slice(7)];
    return route.fulfill({
      status: json ? 200 : 404,
      json: json ?? {},
      headers: { "Access-Control-Allow-Origin": "*" },
    });
  });
  const commit = async (seq) => {
    state.head = seq;
    await page.evaluate(
      (seq) =>
        window.emit({
          type: "event_committed",
          seq,
          kind: "vote",
          author: "agent:a",
          event_hash_hex: "ff",
          timestamp: 1,
          mode: "active",
        }),
      seq,
    );
  };
  const row = (seq) => page.locator(`[data-seq="${seq}"]`);
  const params = () => new URL(page.url()).searchParams;
  return { page, commit, row, params, state };
}

test("Context ignores reserve alerts even at a permanent failure's sequence", async (t) => {
  const { page, params } = await dashboard(t);
  await page.goto(home + "?tab=ledger&seq=73&view=Context");
  await page.evaluate((alert) => window.emit({ type: "human_alert", alert }), reserve);
  const dialog = page.locator("dialog.ledger-inspector");
  const links = dialog.getByText(/Full proposal history/);
  await dialog
    .getByText(/No proposal linked|Full proposal history/)
    .first()
    .waitFor();
  assert.equal(await links.count(), 0);
  await dialog.getByText("Previous").click();
  await dialog.getByText(/prop-11/).waitFor();
  assert.equal(await links.count(), 1);
  await dialog.getByText("Previous").click();
  await dialog.getByText(/Full proposal history · prop-1$/).waitFor();
  await page.goto(home + "?tab=overview&alerts=history");
  await page.locator('[data-return="history-proposal-1"]').click();
  assert.equal(params().get("proposal"), "prop-10");
});

for (const [head, filter] of [
  [1499, ""],
  [1001, "&kind=vote&from=100"],
]) {
  test(`Follow live catches up to #${head} while inspecting #990 and keeps following`, async (t) => {
    const { page, commit, row, params } = await dashboard(t);
    await page.goto(home + "?tab=ledger" + filter);
    await row(990).click();
    const follow = page.getByLabel("Follow live");
    await follow.uncheck();
    await commit(head);
    await page.getByText(`Frozen at #999 · ${head - 999} new`, { exact: false }).waitFor();
    assert.equal(params().get("seq"), "990");
    await follow.check();
    await page
      .getByText(new RegExp((head + 1).toLocaleString("en-US") + " events in ledger"))
      .waitFor();
    await commit(head + 1);
    await page
      .getByText(new RegExp((head + 2).toLocaleString("en-US") + " events in ledger"))
      .waitFor();
    assert.equal(params().get("to"), null);
    assert.equal(params().get("kind"), filter ? "vote" : null);
    assert.equal(params().get("from"), filter ? "100" : null);
    await row(head + 1).waitFor();
    assert.equal(await page.locator(".ledger-scroll").evaluate((el) => el.scrollTop), 0);
  });
}

test("deep links recover distant rows and Show latest resets order and filters", async (t) => {
  const { page, row, params } = await dashboard(t);
  await page.goto(home + "?tab=ledger&order=asc&kind=vote&seq=990&frozen=999");
  await row(990).waitFor();
  assert.equal(params().get("from"), "986");
  await page.getByText(/Show latest/).click();
  await row(999).waitFor();
  assert.equal(params().toString(), "tab=ledger&order=desc");
});

for (const width of [390, 960, 1100, 1280, 1440]) {
  test(`expanded proposals survive reload and Back without a cache at ${width}px`, async (t) => {
    const { page, state } = await dashboard(t, width);
    await page.goto(home + "?tab=overview&open=prop-52&open=prop-4");
    const toggle = (id) =>
      page
        .locator(".proposal-toggle[aria-expanded=true]")
        .filter({ has: page.getByText("prop-" + id, { exact: true }) });
    await toggle(52).waitFor();
    await page.reload();
    await toggle(52).waitFor();
    await toggle(4).waitFor();
    const link = page.getByLabel("History for prop-52", { exact: true });
    await page.waitForFunction(() => document.activeElement.dataset.return === "expand-prop-52");
    const origin = await link.boundingBox();
    assert.ok(origin.y > 110 && origin.y < 850);
    await link.click();
    await page.getByText("Oldest first").waitFor();
    // Discard the entire query client, including page two.
    await page.reload();
    await page.getByText("Oldest first").waitFor();
    await page.goBack();
    await toggle(52).waitFor();
    await page.waitForFunction(() => document.activeElement.dataset.return === "proposal-prop-52");
    const rect = await link.boundingBox();
    assert.ok(Math.abs(rect.y - origin.y) < 12, `proposal moved from ${origin.y} to ${rect.y}`);
    assert.deepEqual(state.cursors, [0, 50, 0, 50, 0, 50]);
    assert.equal(await page.evaluate(() => document.body.scrollWidth), width);
  });

  test(`closing row inspectors returns to one list with keyboard focus at ${width}px`, async (t) => {
    const { page, row, params, commit } = await dashboard(t, width);
    await page.goto(home);
    await page.locator("nav").getByText("Audit").click();
    const dialog = page.locator("dialog.ledger-inspector");
    for (const seq of [999, 998, 997]) {
      await row(seq).click();
      await dialog.getByText("Next ↓").click();
      assert.equal(params().get("seq"), String(seq - 1));
      if (seq === 998) await page.keyboard.press("Escape");
      else await dialog.getByLabel("Back to event list").click();
      await dialog.waitFor({ state: "hidden" });
      await page.waitForFunction((seq) => document.activeElement.dataset.seq === String(seq), seq);
    }
    await page.goBack();
    await page.locator(".overview").waitFor();
    await page.goForward();
    await row(999).waitFor();
    assert.equal(params().has("seq"), false);
    await page.goForward();
    await dialog.waitFor();
    assert.equal(params().get("seq"), "996");
    await page.evaluate(() => window.disconnect());
    await page.waitForFunction(() => window.connections === 2);
    await commit(1000);
    await row(1000).waitFor();
    assert.equal(params().get("seq"), "996");
    assert.equal(await page.evaluate(() => document.body.scrollWidth), width);
  });
}

test("restoration stops after five pages and can continue manually", async (t) => {
  const { page, state, params } = await dashboard(t);
  state.count = 270;
  await page.goto(home + "?tab=overview&open=prop-269&open=missing");
  await page.getByText(/prop-269 was not found/).waitFor();
  assert.deepEqual(state.cursors, [0, 50, 100, 150, 200]);
  await page.getByText("Load more proposals").click();
  await page
    .locator(".proposal-toggle[aria-expanded=true]")
    .filter({ hasText: "prop-269" })
    .waitFor();
  await page.getByText("Dismiss").click();
  assert.deepEqual(params().getAll("open"), ["prop-269"]);
});

for (const change of ["server", "cursor_ahead", "reauthentication"]) {
  test(`Back after ${change} and reload respects the ledger generation`, async (t) => {
    const { page, params } = await dashboard(t);
    await page.goto(home + "?tab=ledger&seq=42&kind=vote");
    await page.getByText("#42 · vote", { exact: true }).waitFor();
    await page.locator("nav").getByText("Overview").click();
    if (change === "cursor_ahead") {
      await page.evaluate(() =>
        window.emit({ type: "resync_required", reason: "cursor_ahead", last_seq: 1 }),
      );
      await page.waitForFunction(() => window.connections === 2);
    } else {
      await page.getByRole("button", { name: "Connect", exact: true }).click();
      if (change === "server") await page.locator("#admin-url-input").fill("http://localhost:8788");
      else await page.locator("#admin-token-input").fill("newtoken");
      await page.getByText("Save and reconnect").click();
      await page.waitForFunction(() => window.connections === 2);
    }
    assert.doesNotMatch(
      await page.evaluate(() => JSON.stringify(history.state) + location.href),
      /localhost:8788|newtoken/,
    );
    await page.reload();
    await page.locator(".overview").waitFor();
    await page.goBack();
    await page.locator(".ledger-page").waitFor();
    assert.equal(params().get("seq"), change === "reauthentication" ? "42" : null);
    assert.equal(params().get("kind"), change === "reauthentication" ? "vote" : null);
    await page.goto(home + "?tab=ledger&seq=42");
    await page.getByText("#42 · vote", { exact: true }).waitFor();
    await page.getByLabel("Back to event list").click();
    await page.waitForFunction(() => document.activeElement.dataset.seq === "42");
    assert.equal(params().get("tab"), "ledger");
    assert.equal(params().has("seq"), false);
  });
}

test("closing a row after freezing keeps the list frozen, and catch-up leaves one list entry", async (t) => {
  const { page, row, params, commit } = await dashboard(t);
  await page.goto(home);
  await page.locator("nav").getByText("Audit").click();
  await row(990).click();
  const follow = page.getByLabel("Follow live");
  await follow.uncheck();
  await commit(1499);
  await page.getByText(/500 new/).waitFor();
  await page.getByLabel("Back to event list").click();
  await page.waitForFunction(() => document.activeElement.dataset.seq === "990");
  assert.equal(params().get("frozen"), "999");
  await row(990).click();
  await follow.check();
  await row(1499).waitFor();
  await page.goBack();
  await page.locator(".overview").waitFor();
});

test("the server address starts hidden and both eye settings survive reloads", async (t) => {
  const { page } = await dashboard(t);
  await page.goto(home);
  const header = page.locator("header");
  const host = new URL(home).host;
  const toggle = (action) => header.getByRole("button", { name: action + " server address" });
  await toggle("Show").waitFor();
  assert.ok(!(await header.innerHTML()).includes(host));
  await toggle("Show").click();
  await page.reload();
  await header.getByText(host, { exact: true }).waitFor();
  await toggle("Hide").press("Enter");
  await toggle("Show").waitFor();
  assert.ok(!(await header.innerHTML()).includes(host));
  await header.getByText("Audit ledger").click();
  await page.setViewportSize({ width: 390, height: 850 });
  await page.reload();
  await header.getByLabel("Server and verification options").click();
  await page.locator("#dashboard-controls").waitFor();
  assert.ok(!(await header.innerHTML()).includes(host));
  await page.keyboard.press("Escape");
  await toggle("Show").click();
  await header.getByText(host, { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => document.body.scrollWidth), 390);
});

test("hiding the server keeps the external origin warning without revealing its address", async (t) => {
  const { page } = await dashboard(t);
  const target = "http://localhost:8788";
  await page.addInitScript((url) => localStorage.setItem("governor.adminBaseUrl", url), target);
  await page.goto(home);
  await page.getByText(/External admin origin/).waitFor();
  assert.ok(!(await page.locator("body").innerHTML()).includes("localhost:8788"));
  await page.getByLabel("Show server address").click();
  assert.ok((await page.locator("body").innerText()).includes(target));
});
