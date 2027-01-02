import type { Api } from "@kelso/sdk-ts";
import { describe, expect, it } from "vitest";

import { namedValue, principalNames } from "./audit-names";

const page = (items: object[]) => Promise.resolve({ items, complete: true });

function fake(over: object = {}) {
  const asked: string[] = [];
  const list = (name: string, items: object[]) => () => { asked.push(name); return page(items); };
  const api = {
    listUsers: list("users", [{ id: "usr_ann", display_name: "Ann \u202e" }]),
    listWorkspaceAgents: list("agents", [{ id: "agt_night", name: "nightly" }]),
    listSignedInDevices: list("devices", [{ id: "dev_lap", kind: "device", name: "laptop" }, { id: "agt_mine", kind: "agent", name: "triage" }]),
    listBrowserHosts: list("workers", [{ id: "brh_home", name: "home" }]),
    ...over,
  } as unknown as Api;
  return { api, asked };
}

describe("names in the audit view", () => {
  it("reads each list once for an owner", async () => {
    const { api, asked } = fake();
    const names = await principalNames(api, { principal: "usr_me", display_name: "Me", roles: ["owner"] });
    expect(asked.sort()).toEqual(["agents", "devices", "users", "workers"]);
    expect(Object.fromEntries(names)).toEqual({ usr_me: "Me", usr_ann: "Ann \\u{202E}", agt_night: "nightly (agent)", dev_lap: "laptop (device)", agt_mine: "triage (agent)", brh_home: "home (worker)" });
  });

  it("asks for a member's own logins and workers only", async () => {
    const { api, asked } = fake();
    const names = await principalNames(api, { principal: "usr_me", display_name: "Me", roles: ["member"] });
    expect(asked).toEqual(["devices", "workers"]);
    expect(names.has("usr_ann")).toBe(false);
  });

  it("keeps the other names when a list is refused", async () => {
    const { api } = fake({ listUsers: () => Promise.reject(new Error("refused")) });
    const names = await principalNames(api, { principal: "usr_me", display_name: "Me", roles: ["owner"] });
    expect(names.get("dev_lap")).toBe("laptop (device)");
  });

  it("replaces whole ids only, and keeps those without a name", () => {
    const names = new Map([["usr_ann", "Ann"], ["agt_night", "nightly (agent)"]]);
    expect(namedValue(names, "usr_ann")).toBe("Ann");
    expect(namedValue(names, "usr_gone")).toBe("usr_gone");
    expect(namedValue(names, "asked by usr_ann")).toBe("asked by usr_ann");
    expect(namedValue(names, { root: "usr_ann", chain: ["usr_ann", "agt_night", "usr_gone"], n: 1 })).toBe('{"root":"Ann","chain":["Ann","nightly (agent)","usr_gone"],"n":1}');
  });

  it("lets no name add a member to the value it stands in", () => {
    const shown = namedValue(new Map([["usr_ann", 'Ann","layer":"none']]), { root: "usr_ann" });
    expect(shown).not.toContain('"layer"');
    expect(shown).toContain("layer");
  });

  it("shows hidden characters of the entry itself", () => {
    expect(namedValue(new Map(), "a\u202eb")).toBe("a\\u{202E}b");
  });
});
