import { describe, expect, it } from "vitest";

import { notOpen } from "./ceiling";

const c = (over: object) => ({ access: "read" as const, ops: ["*"], raw: "deny" as const, mcp: "deny" as const, rate: { rps: 5, burst: 20, concurrency: 4 }, ...over });
const all = c({ access: "read_write", files: "allow", raw: "allow", mcp: "allow" });

describe("notOpen", () => {
  it("names what the broker left out of what was asked for", () => {
    expect(notOpen({ requested_ceiling: all, stored_ceiling: c({ files: "read" }) })).toEqual(["writes", "uploads", "raw", "tools"]);
    expect(notOpen({ requested_ceiling: all, stored_ceiling: c({ access: "read_write", raw: "read", mcp: "allow" }) })).toEqual(["uploads", "raw"]);
  });
  it("names nothing the service doesn't have, so nothing that wasn't asked for", () => {
    expect(notOpen({ requested_ceiling: c({ access: "read_write", files: "allow" }), stored_ceiling: c({}) })).toEqual(["writes", "uploads"]);
    expect(notOpen({ requested_ceiling: c({}), stored_ceiling: c({ files: "read" }) })).toEqual([]);
    expect(notOpen({ requested_ceiling: all, stored_ceiling: all })).toEqual([]);
  });
  it("names nothing for a connection somebody set to read only", () => {
    expect(notOpen({ requested_ceiling: all, stored_ceiling: { ...all, access: "read" } })).toEqual([]);
  });
  it("names changes for a read-only one made on the broker's host", () => {
    expect(notOpen({ stored_ceiling: c({}) })).toEqual(["writes"]);
    expect(notOpen({ stored_ceiling: c({ access: "read_write" }) })).toEqual([]);
    expect(notOpen({})).toEqual([]);
  });
});
