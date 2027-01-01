import { describe, expect, it } from "vitest";

import { choiceOf, keeps, limitOf, limitsLine, withLimit } from "./agent-limits";

describe("the limit of a login on one connection", () => {
  // Sent as a limit, all four would hold back a kind of action that is added later; left out, a limit would be lost.
  it("is sent for anything less than everything", () => {
    expect(limitOf(undefined)).toBeUndefined();
    expect(limitOf("read")).toEqual(["read"]);
    expect(limitOf([])).toEqual([]);
    expect(limitOf(["high_risk", "write"])).toEqual(["write", "high_risk"]);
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

  // A form that opens with more than is stored would give the agent more with the next save.
  it("comes back from what is stored as it was", () => {
    for (const limit of [["read"], ["read", "write"], ["read", "outward", "high_risk"], ["write"], ["outward", "high_risk"]]) expect(limitOf(choiceOf(limit))).toEqual(limit);
  });

  it("is named for each connection, and its absence for the whole login", () => {
    const label = (id: string) => id.replace("con_", "");
    expect(limitsLine({ read_only: false, connections: ["con_a", "con_b"], may: { con_a: ["read"] } }, label)).toBe("does what you may: a (only reads), b");
    expect(limitsLine({ read_only: true }, label)).toBe("only reads: all connections you can use, also ones added later");
  });
});
