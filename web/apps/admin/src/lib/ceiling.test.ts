import { describe, expect, it } from "vitest";

import { noChanges, notOpen, opened } from "./ceiling";

const c = (over: object) => ({ access: "read" as const, ops: ["*"], raw: "deny" as const, mcp: "deny" as const, rate: { rps: 5, burst: 20, concurrency: 4 }, ...over });
const all = c({ access: "read_write", files: "allow", raw: "allow", mcp: "allow" });

describe("notOpen", () => {
  it("names what the broker left out of what was asked for", () => {
    expect(notOpen({ requested_ceiling: all, stored_ceiling: c({ files: "read" }) })).toEqual(["writes", "uploads", "raw", "tools"]);
    expect(notOpen({ requested_ceiling: all, stored_ceiling: c({ access: "read_write", raw: "read", mcp: "allow" }) })).toEqual(["uploads", "raw"]);
  });
  it("names nothing the service doesn't have, so nothing that wasn't asked for", () => {
    expect(notOpen({ requested_ceiling: c({ access: "read_write", files: "allow" }), stored_ceiling: c({}) })).toEqual(["writes", "uploads"]);
    expect(notOpen({ requested_ceiling: all, stored_ceiling: all })).toEqual([]);
  });
  it("names changes for a connection made or set to read only", () => {
    expect(notOpen({ requested_ceiling: all, stored_ceiling: { ...all, access: "read" } })).toEqual(["writes"]);
    expect(notOpen({ requested_ceiling: c({}), stored_ceiling: c({ files: "read" }) })).toEqual(["writes"]);
  });
  it("names changes for a read-only one made on the broker's host", () => {
    expect(notOpen({ stored_ceiling: c({}) })).toEqual(["writes"]);
    expect(notOpen({ stored_ceiling: c({ access: "read_write" }) })).toEqual([]);
    expect(notOpen({})).toEqual([]);
  });
});

describe("opened", () => {
  it("is true once the command has nothing left to open", () => {
    expect(opened(all)).toBe(true);
    for (const less of [{ access: "read" }, { files: "read" }, { files: undefined }, { raw: "read" }, { mcp: "deny" }]) expect(opened({ ...all, ...less } as typeof all)).toBe(false);
    expect(opened(undefined)).toBe(false);
  });
  it("doesn't wait for uploads that have no second slot", () => {
    expect(opened({ ...all, files: "read", rate: { rps: 5, burst: 20, concurrency: 1 } } as typeof all)).toBe(true);
  });
});

describe("noChanges", () => {
  const s = (over: Record<string, "allow" | "ask" | "deny">, own = false, op?: "ask" | "deny") => ({
    own,
    permissions: { read: "allow" as const, write: "deny" as const, outward: "deny" as const, high_risk: "deny" as const, ...over },
    overrides: op ? [{ op: "github.issue.create", permission: op, changed_since_set: false }] : [],
  });
  it("holds only where no category and no single action allows a change", () => {
    expect(noChanges(s({}))).toBe(true);
    expect(noChanges(s({}, false, "deny"))).toBe(true);
    expect(noChanges(s({ outward: "ask" }))).toBe(false);
    expect(noChanges(s({}, false, "ask"))).toBe(false);
    expect(noChanges(undefined)).toBe(false);
  });
  it("goes by the owner's shortcut on a personal connection, within the admin's limit for it", () => {
    expect(noChanges(s({ write: "allow" }), "read-only")).toBe(true);
    expect(noChanges(s({}), "full-access")).toBe(false);
    expect(noChanges(s({}, true), "full-access")).toBe(true);
  });
});
