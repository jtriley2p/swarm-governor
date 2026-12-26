import { expect, test } from "bun:test";
import { governanceStatus, streamPresentation } from "./dashboardStatus";

const active = { mode: "active", last_seq: 10 } as const;

test("a live stream alone cannot confirm governance health", () => {
  expect(governanceStatus(undefined, false, "connecting", null)).toEqual({
    label: "Unknown",
    current: false,
  });
  expect(governanceStatus(undefined, true, "live", 10).label).toBe("Unknown");
  expect(governanceStatus(active, true, "live", 10)).toEqual({
    label: "Active · stale",
    current: false,
  });
  expect(governanceStatus(active, false, "live", 11).current).toBe(false);
  expect(governanceStatus(active, false, "live", 10)).toEqual({ label: "Active", current: true });
});

test("disconnection preserves the last known pause and removes live indicators", () => {
  const paused = { ...active, mode: "paused" } as const;
  expect(governanceStatus(paused, false, "live", 10).label).toBe("Paused");
  for (const status of ["connecting", "reconnecting", "auth_error", "error"] as const) {
    expect(governanceStatus(paused, false, status, 10)).toEqual({
      label: "Paused · stale",
      current: false,
    });
    expect(governanceStatus(active, false, status, 10).current).toBe(false);
    expect(streamPresentation[status].color).not.toBe(streamPresentation.live.color);
    expect(streamPresentation[status].label).not.toBe("Live");
  }
});
