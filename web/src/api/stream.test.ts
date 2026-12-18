import { QueryClient, QueryObserver } from "@tanstack/react-query";
import { committedQueryKeys, adminKey, refreshKeys, invalidations } from "./queries";
import { describe, expect, test } from "bun:test";
import {
  ApiError,
  buildAdminUrl,
  buildAuthHeaders,
  validateAdminToken,
  validateBaseUrl,
} from "./client";
import {
  isEventStreamContentType,
  isValidSseEventId,
  MAX_SSE_BUFFER_BYTES,
  parseAdminStreamFrame,
  parseSseChunk,
} from "./stream";
import {
  computeClockOffsetSecs,
  formatCountdown,
  formatProposalOutcome,
  formatUnixDateTime,
  formatUnixTs,
  formatVoteChoice,
  shortHash,
  summarizeEventPayload,
} from "../lib/format";
import {
  hydrateSessionConnection,
  MAX_SEEN_ALERT_IDS,
  pruneSeenAlertIds,
  useGovernorStore,
} from "../store/useGovernorStore";

describe("Phase 1 web API client & SSE parser", () => {
  test("parseSseChunk parses complete frames and retains partial trailing buffer", () => {
    const frames: { id?: string; event?: string; data: string }[] = [];
    const chunk1 = [
      ":heartbeat",
      "",
      "id: 12",
      "event: event_committed",
      'data: {"type":"event_committed","seq":12}',
      "",
      "id: 13",
      "event: checkpoint",
      'data: {"type":"check',
    ].join("\n");

    const rem1 = parseSseChunk(chunk1, (f) => frames.push(f));
    expect(frames.length).toBe(1);
    expect(frames[0]).toEqual({
      id: "12",
      event: "event_committed",
      data: '{"type":"event_committed","seq":12}',
    });
    expect(rem1).toContain("id: 13");

    const rem2 = parseSseChunk(`${rem1}point","seq":13}\n\n`, (f) => frames.push(f));
    expect(rem2).toBe("");
    expect(frames.length).toBe(2);
    expect(frames[1]).toEqual({
      id: "13",
      event: "checkpoint",
      data: '{"type":"checkpoint","seq":13}',
    });
  });

  test("buildAdminUrl trims trailing slashes and omits empty params", () => {
    expect(
      buildAdminUrl("http://127.0.0.1:8788/", "/admin/events", {
        from_seq: 10,
        kind: "",
        author: undefined,
        include_cbor: true,
      }),
    ).toBe("http://127.0.0.1:8788/admin/events?from_seq=10&include_cbor=true");
  });

  test("validateAdminToken and buildAuthHeaders reject newlines, controls, spaces, and non-ASCII", () => {
    expect(validateAdminToken("  tok_abc-123.XYZ=  ")).toEqual({
      ok: true,
      value: "tok_abc-123.XYZ=",
    });
    expect(validateAdminToken("")).toEqual({ ok: true, value: "" });
    expect(buildAuthHeaders("  tok_abc  ")).toEqual({ Authorization: "Bearer tok_abc" });
    expect(buildAuthHeaders("")).toEqual({});

    for (const bad of [
      "tok\nEvil: 1",
      "tok\r\n",
      "tok with space",
      "tok\x00null",
      "toké",
      "tok🔑",
    ]) {
      const res = validateAdminToken(bad);
      expect(res.ok).toBe(false);
      expect(() => buildAuthHeaders(bad)).toThrow(ApiError);
      try {
        buildAuthHeaders(bad);
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        expect((err as ApiError).code).toBe("invalid_token");
      }
    }
  });

  test("SSE hardening helpers validate Content-Type, frame structure, and buffer cap", () => {
    expect(MAX_SSE_BUFFER_BYTES).toBe(2 * 1024 * 1024);
    expect(isEventStreamContentType("text/event-stream")).toBe(true);
    expect(isEventStreamContentType("Text/Event-Stream; charset=utf-8")).toBe(true);
    expect(isEventStreamContentType("application/json")).toBe(false);
    expect(isEventStreamContentType("text/html")).toBe(false);
    expect(isEventStreamContentType(null)).toBe(false);
    expect(isEventStreamContentType("")).toBe(false);

    expect(parseAdminStreamFrame('{"type":"sync","last_seq":5}')).toBeNull();
    expect(parseAdminStreamFrame("not json")).toBeNull();
    expect(parseAdminStreamFrame("null")).toBeNull();
    expect(parseAdminStreamFrame("123")).toBeNull();
    expect(parseAdminStreamFrame('{"seq":5}')).toBeNull();
  });

  test("shortHash handles tail <= 0 without duplicating string", () => {
    const hex = "0123456789abcdef0123456789abcdef";
    expect(shortHash(hex, 24, 0)).toBe("0123456789abcdef01234567…");
    expect(shortHash(hex, 24, -5)).toBe("0123456789abcdef01234567…");
    expect(shortHash("abcdef", 24, 0)).toBe("abcdef");
    expect(shortHash(hex, 8, 6)).toBe("01234567…abcdef");
    expect(shortHash(null)).toBe("—");
    expect(shortHash("")).toBe("—");
  });

  test("formatUnixTs, formatUnixDateTime, formatCountdown guard invalid/out-of-range inputs", () => {
    expect(formatCountdown(0)).toBe("00:00");
    expect(formatCountdown(-5)).toBe("00:00");
    expect(formatCountdown(Number.NaN)).toBe("00:00");
    expect(formatCountdown(Number.POSITIVE_INFINITY)).toBe("00:00");
    expect(formatCountdown(Number.NEGATIVE_INFINITY)).toBe("00:00");
    expect(formatCountdown(125)).toBe("02:05");
    expect(formatCountdown(3661)).toBe("1:01:01");

    expect(formatUnixDateTime(1_700_000_000)).toBe("2023-11-14 22:13:20Z");
    expect(formatUnixDateTime(null)).toBe("—");
    expect(formatUnixDateTime(0)).toBe("—");
    expect(formatUnixDateTime(Number.NaN)).toBe("—");
    expect(formatUnixDateTime(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatUnixDateTime(1e20)).toBe("—");

    expect(formatUnixTs(null)).toBe("—");
    expect(formatUnixTs(Number.NaN)).toBe("—");
    expect(formatUnixTs(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatUnixTs(1e20)).toBe("—");
    expect(formatUnixTs(1_700_000_000)).not.toBe("—");

    expect(formatProposalOutcome("passed")).toEqual({ label: "Passed", isPassed: true });
    expect(formatProposalOutcome({ failed: "expired" })).toEqual({
      label: "Failed (expired)",
      isPassed: false,
    });
  });

  test("formatVoteChoice and summarizeEventPayload safely handle non-object payload.value", () => {
    expect(formatVoteChoice({ choice: "approve" })).toBe("approve");
    expect(formatVoteChoice("approve")).toBe("approve");
    expect(formatVoteChoice(null, "—")).toBe("—");
    expect(formatVoteChoice(undefined, "—")).toBe("—");
    expect(formatVoteChoice(42, "—")).toBe("42");
    expect(formatVoteChoice(true, "—")).toBe("true");

    const summary = summarizeEventPayload({
      seq: 1,
      timestamp: 1_700_000_000,
      kind: "vote",
      author: "agent:a1",
      author_nonce: 1,
      proposal_id: "prop-1",
      event_hash_hex: "aa",
      prev_hash_hex: "bb",
      recent_checkpoint_hex: "cc",
      signature: { alg: "ed25519", bytes_len: 64, hex_prefix: "aa" },
      payload: { proposal_id: "prop-1", value: "approve" },
    });
    expect(summary).toBe("prop-1 → approve");
  });

  test("computeClockOffsetSecs uses dataUpdatedAt rather than current wall clock", () => {
    // Server was 5s ahead at fetch time (1000s local -> 1005s server), independent of Date.now()
    expect(computeClockOffsetSecs(1005, 1_000_000)).toBe(5);
    expect(computeClockOffsetSecs(995, 1_000_000)).toBe(-5);
    expect(computeClockOffsetSecs(undefined, 1_000_000)).toBe(0);
    expect(computeClockOffsetSecs(1005, 0)).toBe(0);
    expect(computeClockOffsetSecs(Number.NaN, 1_000_000)).toBe(0);
  });

  test("pruneSeenAlertIds bounds growth and store validates tokens & scroll targets", () => {
    const big: Record<number, true> = {};
    for (let i = 1; i <= MAX_SEEN_ALERT_IDS + 250; i++) {
      big[i] = true;
    }
    const pruned = pruneSeenAlertIds(big);
    const keys = Object.keys(pruned).map(Number);
    expect(keys.length).toBe(MAX_SEEN_ALERT_IDS);
    expect(pruned[MAX_SEEN_ALERT_IDS + 250]).toBe(true);
    expect(pruned[1]).toBeUndefined();

    const beforeEpoch = useGovernorStore.getState().connectionEpoch;
    useGovernorStore.getState().setConnection("http://127.0.0.1:8788", "bad\ntoken", false);
    expect(useGovernorStore.getState().connectionEpoch).toBe(beforeEpoch);
    expect(useGovernorStore.getState().streamError).toContain("printable ASCII");

    useGovernorStore.getState().setConnection("http://127.0.0.1:8788", "good_token", false);
    expect(useGovernorStore.getState().connectionEpoch).toBe(beforeEpoch + 1);
    expect(useGovernorStore.getState().adminToken).toBe("good_token");

    useGovernorStore.getState().setActiveTab("ledger");
    useGovernorStore.getState().requestOverviewScroll("escalation-inbox");
    expect(useGovernorStore.getState().activeTab).toBe("overview");
    expect(useGovernorStore.getState().pendingOverviewScrollTarget).toBe("escalation-inbox");
    useGovernorStore.getState().clearPendingOverviewScroll();
    expect(useGovernorStore.getState().pendingOverviewScrollTarget).toBeNull();
  });

  test("security diff regressions: origin-bound session hydration, SSE cursor/frame validation, and URL traversal", () => {
    // 1. Cross-origin session token hydration blocked on multi-tab localStorage baseUrl swap or invalid URL fallback.
    expect(
      hydrateSessionConnection(
        "https://prod.internal",
        "1",
        "PROD_TOKEN",
        "https://prod.internal",
        "https://ui.local",
      ),
    ).toEqual({
      baseUrl: "https://prod.internal",
      adminToken: "PROD_TOKEN",
      persistTokenInSession: true,
      tokenOriginMismatch: false,
    });
    expect(
      hydrateSessionConnection(
        "https://attacker.example",
        "1",
        "PROD_TOKEN",
        "https://prod.internal",
        "https://ui.local",
      ),
    ).toEqual({
      baseUrl: "https://attacker.example",
      adminToken: "",
      persistTokenInSession: false,
      tokenOriginMismatch: true,
    });
    // Legacy/invalid remote HTTP URL fallback to same-origin must NOT reuse old remote token.
    expect(
      hydrateSessionConnection(
        "http://10.0.0.5:8788",
        "1",
        "REMOTE_TOKEN",
        "https://ui.local",
        "https://ui.local",
      ),
    ).toEqual({
      baseUrl: "",
      adminToken: "",
      persistTokenInSession: false,
      tokenOriginMismatch: true,
    });

    // 2. SSE Last-Event-ID validation rejects CR/LF/NUL/non-ASCII/oversized IDs, accepts valid cursors.
    expect(isValidSseEventId("42")).toBe(true);
    expect(isValidSseEventId("42:3:10")).toBe(true);
    expect(isValidSseEventId("")).toBe(false);
    expect(isValidSseEventId("42\rX-Evil: 1")).toBe(false);
    expect(isValidSseEventId("42\x00")).toBe(false);
    expect(isValidSseEventId("42é")).toBe(false);
    expect(isValidSseEventId("1".repeat(200))).toBe(false);

    // parseSseChunk normalizes bare \r and ignores NUL id: lines.
    const frames: { id?: string; data: string }[] = [];
    parseSseChunk('id: 1\x00bad\rdata: {"type":"sync","last_seq":1}\r\r', (f) => frames.push(f));
    expect(frames.length).toBe(1);
    expect(frames[0].id).toBeUndefined();

    // 3. Strict SSE frame validation rejects malformed variant payloads that would poison NaN or crash UI.
    expect(parseAdminStreamFrame('{"type":"sync"}')).toBeNull();
    expect(parseAdminStreamFrame('{"type":"resync_required","last_seq":"nope"}')).toBeNull();
    expect(parseAdminStreamFrame('{"type":"human_alert"}')).toBeNull();
    expect(
      parseAdminStreamFrame('{"type":"human_alert","alert":{"id":"toString","code":"x"}}'),
    ).toBeNull();
    expect(parseAdminStreamFrame('{"type":"revocation"}')).toBeNull();
    expect(parseAdminStreamFrame('{"type":"unknown_event"}')).toBeNull();
    expect(parseAdminStreamFrame('{"type":"revocation","receipt":{"agent_id":"a1"}}')).toBeNull();

    // 4. validateBaseUrl rejects literal `..`, encoded `%2e%2e`, `%2f`, and `;` BEFORE URL normalization.
    for (const badUrl of [
      "https://example.com/a/../b",
      "https://example.com/%2e%2e/secret",
      "https://example.com/a%2fb",
      "https://example.com/..;/admin",
    ]) {
      expect(validateBaseUrl(badUrl).ok).toBe(false);
    }

    // 5. Medium #7: parseSseChunk preserves id: and data: when CRLF (`\r\n`) splits across chunks.
    const splitFrames: { id?: string; event?: string; data: string }[] = [];
    let rem = parseSseChunk("id: 42\r", (f) => splitFrames.push(f));
    expect(splitFrames.length).toBe(0);
    rem = parseSseChunk(
      `${rem}\nevent: event_committed\r\ndata: {"type":"event_committed","seq":42,"kind":"vote","author":"a1"}\r\n\r`,
      (f) => splitFrames.push(f),
    );
    expect(splitFrames.length).toBe(0);
    rem = parseSseChunk(`${rem}\n`, (f) => splitFrames.push(f));
    expect(rem).toBe("");
    expect(splitFrames).toEqual([
      {
        id: "42",
        event: "event_committed",
        data: '{"type":"event_committed","seq":42,"kind":"vote","author":"a1"}',
      },
    ]);

    // 6. Medium #8: parseAdminStreamFrame validates all rendered fields to prevent Overview crashes.
    expect(
      parseAdminStreamFrame(
        '{"type":"event_committed","seq":1,"kind":"vote","author":{"toString":null}}',
      ),
    ).toBeNull();
    expect(
      parseAdminStreamFrame('{"type":"checkpoint","seq":2,"checkpoint_id":"bad","covers_seq":2}'),
    ).toBeNull();
    expect(
      parseAdminStreamFrame('{"type":"effect_status","command_id":"c1","status":"ok"}'),
    ).toBeNull();
    expect(
      parseAdminStreamFrame('{"type":"event_committed","seq":1,"kind":"vote","author":"a1"}'),
    ).toBeNull();
    expect(
      parseAdminStreamFrame('{"type":"checkpoint","seq":2,"checkpoint_id":1,"covers_seq":2}'),
    ).toBeNull();
    expect(
      parseAdminStreamFrame(
        '{"type":"effect_status","command_id":"c1","handler_id":"h1","status":"ok"}',
      ),
    ).toBeNull();

    // 7. Medium #9: localStorage failure in setConnection must not prevent clearing sessionStorage.
    const prevWindow = (globalThis as { window?: unknown }).window;
    const removedKeys: string[] = [];
    (globalThis as { window?: unknown }).window = {
      location: { origin: "https://ui.local" },
      localStorage: {
        setItem: () => {
          throw new Error("QuotaExceededError");
        },
        removeItem: () => {
          throw new Error("QuotaExceededError");
        },
      },
      sessionStorage: {
        setItem: () => {},
        removeItem: (k: string) => {
          removedKeys.push(k);
        },
      },
    };
    try {
      useGovernorStore.getState().setConnection("https://prod.internal", "", false);
      expect(removedKeys).toContain("governor.adminToken");
      expect(removedKeys).toContain("governor.adminTokenOrigin");
      expect(removedKeys).toContain("governor.persistTokenInSession");
    } finally {
      (globalThis as { window?: unknown }).window = prevWindow;
    }
  });
});

test("a sanction finalized at expiry refreshes active organization and agent views", async () => {
  const client = new QueryClient();
  let suspended = false;
  const views = (["orgSummary", "agents", "agentDetail"] as const).map((key) => {
    const observer = new QueryObserver(client, {
      queryKey: adminKey(key, "server", 1, "agent-1"),
      queryFn: async () => suspended,
      staleTime: Infinity,
    });
    return { observer, unsubscribe: observer.subscribe(() => {}) };
  });
  await Promise.all(views.map(({ observer }) => observer.refetch()));
  // With early finalization off the vote doesn't change status. Only expiry does.
  suspended = true;
  await Promise.all(
    committedQueryKeys("proposal_expired").map((key) =>
      client.invalidateQueries({ queryKey: adminKey(key, "server", 1) }),
    ),
  );
  for (const { observer, unsubscribe } of views) {
    expect(observer.getCurrentResult().data).toBe(true);
    unsubscribe();
  }
  client.clear();
});

const sync = {
  type: "sync",
  last_seq: 5,
  last_checkpoint_id: 1,
  mode: "active",
  caught_up_from: 2,
  server_time: 1,
} as const;
const resync = { type: "resync_required", last_seq: 5, reason: "broadcast_lagged" } as const;
for (const frame of [
  sync,
  resync,
  {
    type: "event_committed",
    kind: "vote",
    seq: 3,
    author: "a",
    event_hash_hex: "ab",
    timestamp: 1,
    mode: "active",
  },
  {
    type: "checkpoint",
    seq: 4,
    checkpoint_id: 1,
    covers_seq: 3,
    state_root_hash_hex: "ab",
    timestamp: 1,
  },
  {
    type: "human_alert",
    alert: { id: 2, code: "x", message: "msg", seq: 4, created_at: 1, proposal_id: null },
  },
  {
    type: "revocation",
    receipt: {
      agent_id: "a",
      pubkey_alg: "ed",
      pubkey_hex: "ab",
      signature_hex: "ab",
      revoked_seq: 4,
      timestamp: 1,
    },
  },
  {
    type: "effect_status",
    command_id: "c",
    handler_id: "h",
    status: "ok",
    action_type: "x",
    resolving_seq: 4,
    timestamp: 1,
  },
]) {
  test(frame.type + " requires complete fields", () => {
    expect(parseAdminStreamFrame(JSON.stringify(frame))).toEqual(frame);
    for (const key of Object.keys(frame))
      expect(parseAdminStreamFrame(JSON.stringify({ ...frame, [key]: undefined }))).toBeNull();
  });
}
for (const msg of [sync, resync]) {
  test(msg.type + " refreshes only the connected server and epoch", async () => {
    const client = new QueryClient();
    const keys = [
      adminKey("health", "a", 1),
      adminKey("health", "a", 2),
      adminKey("health", "b", 1),
    ];
    for (const key of keys) client.setQueryData(key, true);
    for (const queryKey of refreshKeys("a", 1, invalidations(msg)))
      await client.invalidateQueries({ queryKey });
    expect(keys.map((k) => client.getQueryState(k)?.isInvalidated)).toEqual([true, false, false]);
    client.clear();
  });
}
test("incomplete frames are capped in UTF-8 bytes independently of completed frames", () => {
  const data = "é".repeat(MAX_SSE_BUFFER_BYTES / 2);
  let count = 0;
  expect(
    parseSseChunk(
      "data:" + data.slice(5) + "\n\ndata:" + data.slice(5) + "\n\n" + data,
      () => count++,
    ),
  ).toBe(data);
  expect(count).toBe(2);
  expect(() => parseSseChunk(data + "x", () => {})).toThrow("2 MiB");
});

test("a restored ledger resets the dashboard head and allows alert IDs to be reused", () => {
  const previous = useGovernorStore.getState();
  const { recordStreamMessage } = previous;
  const alert = {
    type: "human_alert",
    alert: { id: 2, code: "x", message: "msg", seq: 6, created_at: 1, proposal_id: null },
  } as const;
  try {
    recordStreamMessage({ ...sync, last_seq: 50, caught_up_from: null });
    recordStreamMessage(alert);
    recordStreamMessage({ ...sync, caught_up_from: 50, catchup_pending: true });
    expect(useGovernorStore.getState().streamLastSeq).toBe(50);
    recordStreamMessage({ ...resync, reason: "cursor_ahead", after_seq: 50 });
    expect(useGovernorStore.getState().streamLastSeq).toBe(5);
    expect(useGovernorStore.getState().unreadAlertCount).toBe(0);
    expect(useGovernorStore.getState().recentStreamFeed).toHaveLength(1);
    recordStreamMessage({
      type: "event_committed",
      kind: "escalate",
      seq: 6,
      author: "a",
      event_hash_hex: "ab",
      timestamp: 2,
      mode: "active",
    });
    recordStreamMessage(alert);
    expect(useGovernorStore.getState().streamLastSeq).toBe(6);
    expect(useGovernorStore.getState().unreadAlertCount).toBe(1);
  } finally {
    useGovernorStore.setState(previous);
  }
});
