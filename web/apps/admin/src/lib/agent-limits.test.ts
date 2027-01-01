import { describe, expect, it } from "vitest";

import { keeps, limitOf, withLimit } from "./agent-limits";

describe("the limit of a login on one connection", () => {
  // Sent as a limit, all four would hold back a kind of action that is added later; left out, a limit would be lost.
  it("is sent for anything less than everything, always with reading", () => {
    expect(limitOf(undefined)).toBeUndefined();
    expect(limitOf("read")).toEqual(["read"]);
    expect(limitOf([])).toEqual(["read"]);
    expect(limitOf(["high_risk", "write"])).toEqual(["read", "write", "high_risk"]);
    expect(limitOf(["high_risk", "outward", "write", "read"])).toBeUndefined();
  });

  // An older gateway leaves the limits out of its answer; what it made then may do everything.
  it("counts as kept only when the gateway's answer has it", () => {
    const asked = [{ id: "con_a", limit: ["read"] }];
    expect(keeps(asked, { con_a: ["read"] })).toBe(true);
    expect(keeps(asked, { con_a: ["read", "write"] })).toBe(false);
    expect(keeps(asked, { con_b: ["read"] })).toBe(false);
    expect(keeps(asked, undefined)).toBe(false);
    expect(keeps([], undefined)).toBe(true);
  });

  it("is never shown as no limit", () => {
    expect(withLimit("slack", undefined)).toBe("slack");
    expect(withLimit("slack", [])).toBe("slack (may do nothing)");
    expect(withLimit("slack", ["read", "write"])).toBe("slack (only reads, writes)");
  });
});
