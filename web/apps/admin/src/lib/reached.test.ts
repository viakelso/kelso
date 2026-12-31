import { describe, expect, it } from "vitest";

import { text } from "./permissions";
import { changedConnections, reachedNames, reachedText } from "./reached";

const t = text.en;
const access = { unless_used: true, soon: false } as never;
const device = (name: string, more: object = {}) => ({ name, scopes: ["ops:read"], ...more });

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
    expect(reachedNames(h)).toEqual(["laptop", "Notes", "triage"]);
    expect(reachedNames(h, ["con_a"])).toEqual(["laptop", "triage"]);
    expect(reachedNames(h, ["con_b"])).toEqual(["laptop", "Notes"]);
  });

  it("never says nobody when the accesses couldn't be read", () => {
    expect(reachedText(t, "unread", undefined, false)).toBe(t.reached.unread);
    expect(reachedText(t, undefined, undefined, false)).toBeUndefined();
    expect(reachedText(t, { devices: [], apps: [] }, undefined, true)).toBe(`${t.reached.none} ${t.reached.others}`);
  });

  it("says how many it leaves out", () => {
    const many = { devices: Array.from({ length: 11 }, (_, i) => device(`agent-${String(i).padStart(2, "0")}`)), apps: [] };
    expect(reachedText(t, many, undefined, false)).toBe("agent-00, agent-01, agent-02, agent-03, agent-04, agent-05, agent-06, agent-07, and 3 more.");
  });

  it("looks at one connection only when nothing else changed", () => {
    expect(changedConnections({ write: "ask" }, { write: "ask", services: { con_a: { write: "allow" } } })).toEqual(["con_a"]);
    expect(changedConnections({ write: "ask", services: { con_b: { read: "deny" } } }, { write: "ask", services: { con_b: { read: "deny" }, con_a: { write: "allow" } } })).toEqual(["con_a"]);
    expect(changedConnections({ write: "ask" }, { write: "allow", services: { con_a: { read: "allow" } } })).toBeUndefined();
  });
});
