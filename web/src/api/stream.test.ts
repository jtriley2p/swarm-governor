import { describe, expect, test } from "bun:test";
import { buildAdminUrl } from "./client";
import { parseSseChunk } from "./stream";
import { formatCountdown, formatProposalOutcome } from "../lib/format";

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

  test("formatCountdown and formatProposalOutcome handle edge cases", () => {
    expect(formatCountdown(0)).toBe("00:00");
    expect(formatCountdown(-5)).toBe("00:00");
    expect(formatCountdown(125)).toBe("02:05");
    expect(formatCountdown(3661)).toBe("1:01:01");

    expect(formatProposalOutcome("passed")).toEqual({ label: "Passed", isPassed: true });
    expect(formatProposalOutcome({ failed: "expired" })).toEqual({
      label: "Failed (expired)",
      isPassed: false,
    });
  });
});
