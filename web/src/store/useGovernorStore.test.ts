import { afterEach, expect, test } from "bun:test";
import { useGovernorStore } from "./useGovernorStore";

const store = useGovernorStore.getState();
afterEach(() => useGovernorStore.setState(store));

test("Alerts can be requested repeatedly and leaving Overview cancels a pending jump", () => {
  for (const tab of ["ledger", "overview", "analytics", "topology"] as const) {
    store.setActiveTab(tab);
    store.requestOverviewScroll("escalation-inbox");
    expect(useGovernorStore.getState()).toMatchObject({
      activeTab: "overview",
      pendingOverviewScrollTarget: "escalation-inbox",
    });
    store.clearPendingOverviewScroll();
  }
  store.requestOverviewScroll("escalation-inbox");
  store.setActiveTab("analytics");
  expect(useGovernorStore.getState().pendingOverviewScrollTarget).toBeNull();
});

test("opening a juror replacement from Overview clears the votes-only ledger and range", () => {
  store.setLedgerFilters({
    kind: "vote",
    author: "agent:voter",
    proposalId: "unrelated",
    fromSeq: "80",
    toSeq: "90",
    order: "asc",
  });
  store.setStreamState({ lastSeq: 43 });
  store.jumpToSeqInspector(42);
  expect(useGovernorStore.getState()).toMatchObject({
    activeTab: "ledger",
    ledgerFilters: useGovernorStore.getInitialState().ledgerFilters,
    selectedEventSeq: 42,
  });
  store.jumpToSeqInspector(0);
  expect(useGovernorStore.getState().selectedEventSeq).toBe(0);
});

test("new alerts survive activity eviction, and marking read is local and idempotent", () => {
  const message = {
    type: "human_alert",
    alert: { id: 7, code: "critical", message: "Review", proposal_id: null, seq: 3, created_at: 1 },
  } as const;
  store.recordStreamMessage(message);
  store.recordStreamMessage(message);
  for (let seq = 4; seq < 50; seq++)
    store.recordStreamMessage({
      type: "checkpoint",
      seq,
      checkpoint_id: seq,
      covers_seq: seq - 1,
      timestamp: 1,
      state_root_hash_hex: "ab",
    });
  expect(useGovernorStore.getState()).toMatchObject({
    unreadAlertCount: 1,
    unreadAlerts: [message.alert],
  });
  store.markAllAlertsRead([7]);
  store.recordStreamMessage(message);
  expect(useGovernorStore.getState()).toMatchObject({
    unreadAlertCount: 0,
    unreadAlerts: [],
    streamLastSeq: 49,
  });
  store.recordStreamMessage({ ...message, alert: { ...message.alert, id: 8 } });
  store.recordStreamMessage({ type: "resync_required", reason: "cursor_ahead", last_seq: 1 });
  expect(useGovernorStore.getState().unreadAlerts).toEqual([]);
});

test("pause evidence and the ledger head clear old selections and incompatible filters", () => {
  store.setLedgerFilters({ proposalId: "other", kind: "vote", fromSeq: "99" });
  store.setSelectedEventSeq(100);
  store.jumpToLedger("emergency_pause");
  expect(useGovernorStore.getState()).toMatchObject({
    selectedEventSeq: null,
    activeTab: "ledger",
    ledgerFilters: { ...store.ledgerFilters, kind: "emergency_pause" },
  });
  store.jumpToLedger();
  expect(useGovernorStore.getState().ledgerFilters).toEqual(store.ledgerFilters);
});

test("distant lookup includes genesis and changing filters drops the old selection", () => {
  store.setStreamState({ lastSeq: 1224 });
  store.jumpToSeqInspector(0);
  expect(useGovernorStore.getState().ledgerFilters).toEqual({ ...store.ledgerFilters, toSeq: "4" });
  store.jumpToSeqInspector(300);
  expect(useGovernorStore.getState().ledgerFilters.toSeq).toBe("304");
  store.setLedgerFilters({ kind: "vote" });
  expect(useGovernorStore.getState().selectedEventSeq).toBeNull();
});

for (const reset of ["server", "restore"]) {
  test(`${reset} invalidates pending verification, cached history and selection`, async () => {
    const original = globalThis.fetch;
    let finish!: (response: Response) => void;
    const response = new Promise<Response>((resolve) => {
      finish = resolve;
    });
    globalThis.fetch = (() => response) as typeof fetch;
    try {
      store.jumpToSeqInspector(0);
      useGovernorStore.setState({ lastVerificationAt: 42, verificationError: "Previous failure" });
      const pending = store.verifyLedger();
      expect(useGovernorStore.getState().verifying).toBe(true);
      if (reset === "server") store.setConnection("http://localhost:8788", "", false);
      else
        store.recordStreamMessage({ type: "resync_required", reason: "cursor_ahead", last_seq: 1 });
      finish(Response.json({ verified: true, last_seq: 500 }));
      await pending;
      expect(useGovernorStore.getState()).toMatchObject({
        connectionEpoch: store.connectionEpoch + 1,
        selectedEventSeq: null,
        ledgerFilters: store.ledgerFilters,
        lastVerification: null,
        lastVerificationAt: null,
        verificationError: null,
        verifying: false,
      });
    } finally {
      globalThis.fetch = original;
    }
  });
}
