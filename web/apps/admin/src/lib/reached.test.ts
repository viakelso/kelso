import { describe, expect, it } from "vitest";

import { categories, type Settings, text } from "./permissions";
import { type Loosens, looserConnections, reachedNames, reachedText } from "./reached";

const t = text.en;
const access = { unless_used: true, soon: false } as never;
const device = (name: string, more: object = {}) => ({ name, scopes: ["ops:read"], ...more });

const write = categories.filter((c) => c !== "read"); // a change that says no more than that
const on = (x: Record<string, Loosens>) => new Map(Object.entries(x));

describe("whom a looser setting reaches", () => {
  const h = {
    devices: [
      device("laptop"),
      device("triage", { connections: ["con_a"] }),
      device("empty", { connections: [] }),
      device("closed", { stopped: true }),
      device("audit-only", { scopes: ["audit:read"] }),
    ],
    apps: [
      { name: "Notes", scopes: ["ops:write"], connections: ["con_b"], access },
      { name: "Ended", scopes: ["ops:write"], connections: ["con_b"] },
    ],
  };

  it("names those that can call the connection, and nobody who can't", () => {
    expect(reachedNames(h, on({ con_a: categories, con_b: categories }))).toEqual(["laptop", "Notes", "triage"]);
    expect(reachedNames(h, on({ con_a: categories }))).toEqual(["laptop", "triage"]);
    expect(reachedNames(h, on({ con_b: categories }))).toEqual(["laptop", "Notes"]);
  });

  it("doesn't name a login that may only read for a looser write", () => {
    expect(reachedNames(h, on({ con_a: write, con_b: write }))).toEqual(["Notes"]);
    const raw = { devices: [device("raw", { scopes: ["http:raw"] }), device("raw-writes", { scopes: ["http:raw", "ops:write"] })], apps: [] };
    expect(reachedNames(raw, on({ con_a: write }))).toEqual(["raw-writes"]);
  });

  it("names a login limited on a connection only for what its limit leaves there", () => {
    const limited = { devices: [device("half", { scopes: ["ops:read", "ops:write"], connections: ["con_a", "con_b"], may: { con_a: ["read"] } }), device("shut", { scopes: ["ops:write"], may: { con_a: [] } })], apps: [] };
    expect(reachedNames(limited, on({ con_a: write }))).toEqual([]);
    expect(reachedNames(limited, on({ con_a: categories }))).toEqual(["half"]);
    expect(reachedNames(limited, on({ con_b: write }))).toEqual(["half", "shut"]);
  });

  it("never says nobody when the accesses couldn't be read", () => {
    expect(reachedText(t, "unread", on({}), false)).toBe(t.reached.unread);
    expect(reachedText(t, undefined, on({}), false)).toBeUndefined();
    expect(reachedText(t, { devices: [], apps: [] }, on({ con_a: categories }), true)).toBe(`${t.reached.none} ${t.reached.others}`);
  });

  it("says how many it leaves out", () => {
    const many = { devices: Array.from({ length: 11 }, (_, i) => device(`agent-${String(i).padStart(2, "0")}`)), apps: [] };
    expect(reachedText(t, many, on({ con_a: categories }), false)).toBe("agent-00, agent-01, agent-02, agent-03, agent-04, agent-05, agent-06, agent-07, and 3 more, within what each of them was given.");
  });

  it("names nobody when every connection keeps its own value, and says so when it can't tell", () => {
    const own = { services: { con_b: { write: "deny" } } } as const;
    const before: Settings = { read: "allow", write: "ask", ...own };
    const limited = { devices: [device("reader", { connections: ["con_b"] }), device("writer", { scopes: ["ops:write"] })], apps: [] };
    expect(reachedText(t, limited, looserConnections(before, { ...before, write: "allow" }, ["con_b"]), false)).toBe(t.reached.none);
    // The page is asked only when the gateway says that something loosens: then nobody would be a false answer.
    expect(reachedText(t, limited, looserConnections(before, before, ["con_b"]), true)).toBe(`${t.reached.unknown} ${t.reached.others}`);
    expect(looserConnections(before, { ...before, confirm_by: { high_risk: ["reviewer"] } } as Settings, ["con_b"])).toBe("unknown");
  });

  it("names a login that may only read for unknown requests only when they weren't allowed before", () => {
    const raw = { devices: [device("raw", { scopes: ["http:raw"] }), device("raw-writes", { scopes: ["http:raw", "ops:write"] })], apps: [] };
    const reached = (from: Settings["unknown"], to: Settings["unknown"]) => {
      const looser = looserConnections({ read: "allow", unknown: from }, { read: "allow", unknown: to }, ["con_a"]);
      return looser === "unknown" ? looser : reachedNames(raw, looser);
    };
    expect(reached("deny", "reads")).toEqual(["raw", "raw-writes"]);
    expect(reached("deny", "allow")).toEqual(["raw", "raw-writes"]);
    expect(reached("reads", "reads_ask")).toEqual(["raw-writes"]);
    expect(reached("reads", "allow")).toEqual(["raw-writes"]);
    expect(reached("reads_ask", "allow")).toEqual(["raw-writes"]);
  });

  it("names a limited login only for the kinds of calls that get looser", () => {
    const login = (name: string, may?: readonly string[]) => device(name, { scopes: ["ops:read", "ops:write"], ...(may ? { may: { con_a: may } } : {}) });
    const limited = { devices: [login("writes", ["read", "write"]), login("posts", ["read", "outward"]), login("free")], apps: [] };
    const all: Settings = { read: "allow", write: "ask", outward: "ask", high_risk: "ask" };
    const reached = (after: Settings) => reachedNames(limited, looserConnections(all, after, ["con_a"]) as ReadonlyMap<string, Loosens>);
    expect(reached({ ...all, high_risk: "allow" })).toEqual(["free"]);
    expect(reached({ ...all, outward: "allow" })).toEqual(["free", "posts"]);
    expect(reached({ ...all, write: "allow" })).toEqual(["free", "writes"]);
    // Which kinds a single action is of isn't known here.
    expect(reached({ ...all, services: { con_a: { ops: { "x.do": { permission: "allow" } } } } })).toEqual(["free", "posts", "writes"]);
  });

  it("counts only the connections that get looser", () => {
    const looser = (before: Settings, after: Settings) => Object.fromEntries(looserConnections(before, after, ["con_a", "con_b"]) as ReadonlyMap<string, Loosens>);
    const all = { read: "allow", write: "ask", outward: "ask", high_risk: "ask" } as const;
    // Its own value holds against the workspace's.
    expect(looser({ ...all, services: { con_b: { write: "deny" } } }, { ...all, write: "allow", services: { con_b: { write: "deny" } } })).toEqual({ con_a: ["write"] });
    // A tightening beside a loosening.
    expect(looser({ ...all, services: { con_a: { write: "ask" }, con_b: { write: "allow" } } }, { ...all, services: { con_a: { write: "allow" }, con_b: { write: "deny" } } })).toEqual({ con_a: ["write"] });
    // What also lets a login do more that may only read.
    expect(looser(all, { ...all, sensitive: "mark" })).toEqual({ con_a: categories, con_b: categories });
    expect(looser({ ...all, read: "ask" }, { ...all, services: { con_b: { read: "deny" } } })).toEqual({ con_a: ["read"] });
    expect(looser({ ...all, steering: "ask" }, all)).toEqual({ con_a: write, con_b: write });
    expect(looser(all, { ...all, services: { con_a: { ops: { "x.get": { permission: "allow" } } }, con_b: { ops: { "x.get": { permission: "deny" } } } } })).toEqual({ con_a: categories });
  });
});
