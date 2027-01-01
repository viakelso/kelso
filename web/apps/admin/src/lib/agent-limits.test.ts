import { describe, expect, it } from "vitest";

import { limitOf, withLimit } from "./agent-limits";

describe("the limit of a login on one connection", () => {
  // Sent as a limit, all four would hold back a kind of action that is added later; left out, a limit would be lost.
  it("is sent for anything less than everything, always with reading", () => {
    expect(limitOf(undefined)).toBeUndefined();
    expect(limitOf("read")).toEqual(["read"]);
    expect(limitOf([])).toEqual(["read"]);
    expect(limitOf(["high_risk", "write"])).toEqual(["read", "write", "high_risk"]);
    expect(limitOf(["high_risk", "outward", "write", "read"])).toBeUndefined();
  });

  it("is never shown as no limit", () => {
    expect(withLimit("slack", undefined)).toBe("slack");
    expect(withLimit("slack", [])).toBe("slack (may do nothing)");
    expect(withLimit("slack", ["read", "write"])).toBe("slack (only reads, writes)");
  });
});
