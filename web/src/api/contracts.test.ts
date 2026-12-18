import { expect, test } from "bun:test";
import fixture from "./dashboard.fixture.json";
import { parseAdminStreamFrame } from "./stream";
import type { AdminHealthResponse } from "./types";

test("Rust health response includes nullable fields and all dashboard counters", () => {
  const expected: AdminHealthResponse = {
    mode: "active",
    paused_at: null,
    last_seq: 0,
    last_timestamp: 0,
    head_hash_hex: "00".repeat(32),
    state_root_hash_hex: expect.any(String),
    last_checkpoint_id: 0,
    agent_count: 0,
    group_count: 0,
    proposal_count: 0,
    pending_proposals_count: 0,
    resolved_proposals_count: 0,
    pending_effects_count: 0,
    escalation_rate_limit: null,
    server_time: 123,
  };
  expect(fixture.health).toEqual(expected);
});

test("Rust notices preserve SSE discriminants and omit absent optional fields", () => {
  const messages = fixture.events.map((notice) => parseAdminStreamFrame(JSON.stringify(notice)));
  expect(messages).toEqual(fixture.events);
  expect(messages[0]).toMatchObject({
    type: "event_committed",
    kind: "proposal",
    proposal_id: "prop-1",
    mode: "active",
  });
  expect(messages[1]?.type).toBe("effect_status");
  expect(messages[1]).not.toHaveProperty("proposal_id");
  expect(messages[1]).not.toHaveProperty("detail");
});
