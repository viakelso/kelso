// The web admin's app helpers: app registration checks and the widening rule, the consent's connection
// choice, and the watch and subscription status texts.
import { readFileSync } from "node:fs";

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import type { Schemas } from "@kelso/sdk-ts";

import { wideningOf } from "../../mock/apps";
import { type AppForm, checkForm, formOf, httpsURL, maxAgeOf, lines, needsFloor, parseJWKS, patchOf, plainName, summaryLines, widening } from "./apps";
import { appLink, appLinkQuery, outcomeFor, returnWith } from "./app-access";
import { chosenConnections, initialTicks, ruleServices } from "./consent";
import { backlogText, contentText } from "./subscriptions";
import { cadenceText, groupWatches, hasStream, latencyText, pausedText, reasonText, seconds, sourceState, worst } from "./watches";

type App = Schemas["App"];

const board: App = {
  id: "app_boardboardboardboardboard",
  client_id: "app_boardboardboardboardboard",
  name: "Example app",
  redirect_uris: ["https://board.example/cb"],
  grants: ["authorization_code", "refresh_token"],
  scopes: ["catalog:read", "ops:read", "agents:mint"],
  automation: "automated",
  mint_taint_floor: "base",
  level: "standard",
  status: "active",
  created_at: "2026-12-01T00:00:00Z",
  jwks_url: "https://board.example/jwks.json",
};

describe("app registration", () => {
  it("automation is required, with no default", () => {
    const f = { ...formOf(), name: "Board", redirects: "https://b.example/cb", jwksURL: "https://b.example/jwks", scopes: ["ops:read"] };
    expect(f.automation).toBe("");
    expect(checkForm(f).errors.automation).toBeDefined();
    expect(checkForm({ ...f, automation: "automated" }).reg).toMatchObject({ automation: "automated", jwks_url: "https://b.example/jwks", redirect_uris: ["https://b.example/cb"] });
  });

  it("granting agents:mint asks for the floor and the token-exchange grant", () => {
    const base = { ...formOf(), name: "Board", redirects: "https://b.example/cb", jwksURL: "https://b.example/jwks", automation: "interactive" as const, scopes: ["ops:read", "agents:mint"] };
    expect(base.floor).toBe("");
    expect(checkForm(base).errors.floor).toBeDefined();
    expect(checkForm({ ...base, floor: "base" }).errors.grants).toMatch(/Tokens for its agents/);
    const ok = checkForm({ ...base, floor: "base", grants: [...base.grants, "urn:ietf:params:oauth:grant-type:token-exchange"] });
    expect(ok.errors).toEqual({});
    expect(ok.reg?.mint_taint_floor).toBe("base");
    // Without agents:mint no floor is sent at registration.
    expect(checkForm({ ...base, scopes: ["ops:read"], floor: "high" }).reg?.mint_taint_floor).toBeUndefined();
    expect(needsFloor(["agents:mint"])).toBe(true);
    expect(needsFloor(["agents:mint"], board)).toBe(false);
    expect(needsFloor(["agents:mint"], { ...board, scopes: ["ops:read"] })).toBe(true);
  });

  it.each(["http://b.example/cb", "https://u:p@b.example/cb", "https://b.example/cb#x", "javascript:alert(1)", "https://b.example/c b", "https://bé.example/", "/relative"])("refuses the redirect URI %s", (u) => {
    expect(httpsURL(u)).toBe(false);
    expect(checkForm({ ...formOf(), name: "B", redirects: u, jwksURL: "https://b.example/j", scopes: ["ops:read"], automation: "automated" }).errors.redirects).toBeDefined();
  });

  it("refuses duplicate and too many redirect URIs, and reads one per line", () => {
    expect(lines(" https://a.example/1 \r\n\nhttps://a.example/2\n")).toEqual(["https://a.example/1", "https://a.example/2"]);
    const f = { ...formOf(), name: "B", jwksURL: "https://b.example/j", scopes: ["ops:read"], automation: "automated" as const };
    expect(checkForm({ ...f, redirects: "https://a.example/1\nhttps://a.example/1" }).errors.redirects).toMatch(/once/);
    expect(checkForm({ ...f, redirects: Array.from({ length: 11 }, (_, i) => `https://a.example/${i}`).join("\n") }).errors.redirects).toBeDefined();
  });

  it("a pasted key set must be public keys with kids; private and symmetric keys stop in the browser", () => {
    expect(parseJWKS('{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","x":"AA"}]}').jwks).toBeDefined();
    for (const bad of ['{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","x":"AA","d":"BB"}]}', '{"keys":[{"kty":"oct","kid":"a","k":"AA"}]}', '{"keys":[{"kty":"RSA","kid":"a","n":"x","e":"AQAB","p":"x"}]}']) {
      expect(parseJWKS(bad).error).toMatch(/private or symmetric/);
    }
    for (const bad of ["", "[]", "null", '{"keys":[]}', '{"keys":[{"kty":"OKP"}]}', '{"keys":"x"}']) expect(parseJWKS(bad).error).toBeDefined();
  });

  it("never throws on arbitrary pasted text", () => {
    fc.assert(fc.property(fc.oneof(fc.string(), fc.json()), (t) => {
      const r = parseJWKS(t);
      expect((r.jwks === undefined) !== (r.error === undefined)).toBe(true);
    }));
  });

  it("the step-up shows what is registered", () => {
    const r = checkForm({ ...formOf(), name: "Board", redirects: "https://b.example/cb", jwksURL: "https://b.example/j", automation: "interactive", scopes: ["ops:read"] }).reg!;
    expect(summaryLines(r)).toEqual(expect.arrayContaining([{ label: "Automation", value: "interactive" }, { label: "Agent taint floor", value: "no agents" }]));
  });
});

describe("app changes", () => {
  it("patchOf sends only what changed", () => {
    const f = formOf(board);
    expect(patchOf(board, checkForm(f, board).reg!, f)).toEqual({});
    const g = { ...f, automation: "interactive" as const, floor: "none" as const, redirects: "https://board.example/cb\nhttps://board.example/cb2" };
    expect(patchOf(board, checkForm(g, board).reg!, g)).toEqual({ automation: "interactive", mint_taint_floor: "none", redirect_uris: ["https://board.example/cb", "https://board.example/cb2"] });
  });

  it.each<[string, Schemas["AppPatch"], string[]]>([
    ["automated to interactive", { automation: "interactive" }, ["automation: automated to interactive"]],
    ["interactive to automated narrows", { automation: "automated" }, []],
    ["a lower floor", { mint_taint_floor: "none" }, ["mint_taint_floor lowered"]],
    ["a higher floor narrows", { mint_taint_floor: "high" }, []],
    ["more scopes", { scopes: ["catalog:read", "ops:read", "agents:mint", "ops:write"] }, ["scopes added"]],
    ["fewer scopes narrow", { scopes: ["ops:read"] }, []],
    ["another redirect URI", { redirect_uris: ["https://board.example/cb", "https://x.example/cb"] }, ["redirect_uris added"]],
    ["new keys", { jwks_url: "https://board.example/jwks2.json" }, ["keys changed"]],
    ["re-enabling", { status: "active" }, []],
    ["more grants", { grants: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"] }, ["grants added"]],
    ["a name", { name: "Board 2" }, []],
  ])("%s", (_, patch, want) => {
    expect(widening(board, patch)).toEqual(want);
  });

  it("re-enabling a disabled app widens it", () => {
    expect(widening({ ...board, status: "disabled" }, { status: "active" })).toEqual(["re-enabled"]);
  });

  // The shared vectors that gateway/internal/apps checks against the gateway's apply() and widening(): the form
  // turns each edit into exactly the patch the gateway was checked with, and lists the same reasons for a step-up.
  // A refused patch is one the form doesn't send.
  const vectors = JSON.parse(readFileSync(new URL("../../../../../api/testvectors/app-widening.json", import.meta.url), "utf8")) as {
    cases: { name: string; old: App; edit: Partial<AppForm>; patch: Schemas["AppPatch"]; reasons?: string[]; error?: string }[];
  };
  it("has the shared vectors", () => expect(vectors.cases.length).toBeGreaterThan(10));
  it.each(vectors.cases.map((c) => [c.name, c] as const))("vector: %s", (_, c) => {
    const f: AppForm = { ...formOf(c.old), ...c.edit };
    const r = checkForm(f, c.old);
    if (c.error !== undefined) {
      expect(r.reg).toBeUndefined();
      expect(r.errors.floor).toBeDefined();
      return;
    }
    expect(r.errors).toEqual({});
    const patch = patchOf(c.old, r.reg!, f);
    expect(patch).toEqual(c.patch);
    expect(widening(c.old, patch)).toEqual(c.reasons);
  });

  it("client approvals: approvals:decide goes with signed_approval_decisions, and a raised age is a widening", () => {
    const f = { ...formOf(board), signed: true };
    const on = checkForm(f, board).reg!;
    expect(on.scopes).toContain("approvals:decide");
    const patch = patchOf(board, on, f);
    expect(patch).toMatchObject({ signed_approval_decisions: true });
    expect(widening(board, patch)).toEqual(["scopes added", "signed_approval_decisions turned on"]);
    // The form shows the setting, never the scope; turning it off drops the scope with it.
    const signed: App = { ...board, scopes: [...board.scopes, "approvals:decide"], signed_approval_decisions: true, approval_max_age: 300 };
    expect(formOf(signed).scopes).not.toContain("approvals:decide");
    const off = { ...formOf(signed), signed: false };
    const offReg = checkForm(off, signed).reg!;
    expect(offReg.scopes).not.toContain("approvals:decide");
    expect(widening(signed, patchOf(signed, offReg, off))).toEqual([]);
    // The age is whole seconds; empty is the default.
    for (const bad of ["-1", "1.5", "abc", "0x10"]) expect(checkForm({ ...formOf(signed), maxAge: bad }, signed).errors.maxAge).toBeDefined();
    expect(maxAgeOf("")).toBeUndefined();
    expect(maxAgeOf("600")).toBe(600);
    expect(widening(signed, { approval_max_age: 600 })).toEqual(["approval_max_age raised"]);
    expect(widening(signed, { approval_max_age: 60 })).toEqual([]);
    expect(summaryLines(on)).toEqual(expect.arrayContaining([{ label: "Client approvals", value: "on" }, { label: "Approval age", value: "300 s" }]));
  });

  it("approvals:read_all goes with client approvals, as its own choice", () => {
    const signed: App = { ...board, scopes: [...board.scopes, "approvals:decide"], signed_approval_decisions: true, approval_max_age: 300 };
    const f = { ...formOf(signed), readAll: true };
    const reg = checkForm(f, signed).reg!;
    expect(reg.scopes).toEqual(expect.arrayContaining(["approvals:decide", "approvals:read_all"]));
    expect(widening(signed, patchOf(signed, reg, f))).toEqual(["scopes added"]);
    const all: App = { ...signed, scopes: reg.scopes };
    expect(formOf(all)).toMatchObject({ readAll: true });
    expect(formOf(all).scopes).not.toContain("approvals:read_all");
    // Without client approvals the choice is dropped with the setting.
    const off = { ...formOf(all), signed: false };
    expect(checkForm(off, all).reg!.scopes).not.toContain("approvals:read_all");
    expect(checkForm({ ...formOf(board), readAll: true }, board).reg!.scopes).not.toContain("approvals:read_all");
  });

  it("granting agents:mint on an app without it asks for the floor and always sends it", () => {
    const digest: App = { ...board, scopes: ["ops:read"], mint_taint_floor: "none" };
    const f = formOf(digest);
    expect(f.floor).toBe("");
    const tick = { ...f, scopes: [...f.scopes, "agents:mint"], grants: [...f.grants, "urn:ietf:params:oauth:grant-type:token-exchange" as const] };
    expect(checkForm(tick, digest).errors.floor).toBeDefined();
    const chosen = { ...tick, floor: "none" as const };
    expect(patchOf(digest, checkForm(chosen, digest).reg!, chosen).mint_taint_floor).toBe("none");
    // An app that already grants it keeps its floor in the form and sends it only when it changes.
    expect(formOf(board).floor).toBe("base");
  });

  it("an escaped name is not copied into the edit form, and an empty name keeps it", () => {
    expect(plainName("Board")).toBe(true);
    for (const n of ["a\\b", "caf\u00e9", "Bo\u202eard", "\u0000"]) expect(plainName(n)).toBe(false);
    const odd: App = { ...board, name: "Bo\\u202eard" };
    const f = formOf(odd);
    expect(f.name).toBe("");
    const r = checkForm({ ...f, automation: "interactive" }, odd);
    expect(r.errors).toEqual({});
    expect(patchOf(odd, r.reg!, f)).toEqual({ automation: "interactive" });
    const renamed = { ...f, name: "Board" };
    expect(patchOf(odd, checkForm(renamed, odd).reg!, renamed)).toEqual({ name: "Board" });
  });

  // The page's rule and the mock gateway's copy agree on every change the form makes (the shared vectors above
  // tie the page to the gateway itself).
  it("agrees with the mock gateway's copy", () => {
    const sub = <T,>(xs: readonly T[]) => fc.subarray([...xs], { minLength: 1 });
    const scopes = ["catalog:read", "ops:read", "ops:write", "approvals:read", "approvals:wait", "events:read", "events:watch", "agents:mint"];
    const grants: Schemas["AppGrant"][] = ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"];
    const taint = fc.constantFrom<Schemas["Taint"]>("none", "base", "high");
    const app = fc.record({
      scopes: sub(scopes),
      grants: sub(grants),
      redirect_uris: sub(["https://a.example/1", "https://a.example/2", "https://a.example/3"]),
      automation: fc.constantFrom<Schemas["AppAutomation"]>("interactive", "automated"),
      mint_taint_floor: taint,
      status: fc.constantFrom<App["status"]>("active", "disabled"),
    });
    const patch = fc.record(
      {
        scopes: sub(scopes),
        grants: sub(grants),
        redirect_uris: sub(["https://a.example/1", "https://a.example/2", "https://a.example/4"]),
        automation: fc.constantFrom<Schemas["AppAutomation"]>("interactive", "automated"),
        mint_taint_floor: taint,
        status: fc.constantFrom<App["status"]>("active", "disabled"),
        jwks_url: fc.constantFrom("https://a.example/jwks", "https://a.example/jwks2"),
      },
      { requiredKeys: [] },
    );
    fc.assert(
      fc.property(app, patch, (a, p) => {
        const old: App = { ...board, ...a, jwks_url: "https://a.example/jwks" };
        const next: App = { ...old, ...p };
        expect(widening(old, p)).toEqual(wideningOf({ app: old, version: 1 }, { app: next, version: 2 }));
      }),
    );
  });
});

describe("grant rules and the add-account link", () => {
  it("offers a rule for every service a broker has, a connection uses or a rule names", () => {
    expect(ruleServices({ connections: [{ id: "con_a", label: "work", service: "github" }], rules: ["linear"] }, ["slack", "github"])).toEqual(["github", "linear", "slack"]);
    expect(ruleServices({}, [])).toEqual([]);
  });
  it("reads a link only when it names an app, and carries it on", () => {
    const l = appLink(new URLSearchParams("app=app_board&return_to=https%3A%2F%2Fboard.example%2Fa%3Fx%3D1"));
    expect(l).toEqual({ app: "app_board", returnTo: "https://board.example/a?x=1" });
    expect(appLink(new URLSearchParams(appLinkQuery(l)))).toEqual(l);
    expect(appLink(new URLSearchParams("app=../evil"))).toBeNull();
    expect(appLinkQuery(null)).toBe("");
  });
  it("returns the outcome in the query and keeps the app's own parameters", () => {
    expect(returnWith("https://board.example/a?x=1", { result: "connected", connection: "con_a" })).toBe("https://board.example/a?x=1&connection=con_a&result=connected");
    expect(returnWith("https://board.example/a", { result: "pending", connection: "con_a" })).toBe("https://board.example/a?connection=con_a&result=pending");
    expect(returnWith("https://board.example/a?result=connected&connection=con_evil", { result: "cancelled" })).toBe("https://board.example/a?result=cancelled");
  });
});

describe("the add-account link's outcome", () => {
  it("is connected only for a connection the app may use that has an account", () => {
    expect(outcomeFor({ id: "con_a", state: "unchecked" }, true)).toEqual({ result: "connected", connection: "con_a" });
    expect(outcomeFor({ id: "con_a", state: "disconnected" }, true)).toEqual({ result: "pending", connection: "con_a" });
    expect(outcomeFor({ id: "con_a" }, true)).toEqual({ result: "pending", connection: "con_a" });
    expect(outcomeFor({ id: "con_a", state: "ok" }, false)).toEqual({ result: "cancelled" });
  });
});

describe("consent connections", () => {
  const offered = [
    { id: "con_a", label: "work", service: "github", selected: true },
    { id: "con_b", label: "chat", service: "slack" },
    { id: "con_c", label: "mail", service: "google", selected: false },
  ];
  it("starts with the gateway's selection, everything not marked unselected", () => {
    expect([...initialTicks(offered)].sort()).toEqual(["con_a", "con_b"]);
    expect(initialTicks(undefined).size).toBe(0);
  });
  it("sends only offered connections the user left ticked, in the order offered", () => {
    expect(chosenConnections(offered, new Set(["con_b", "con_a", "con_evil"]))).toEqual(["con_a", "con_b"]);
    expect(chosenConnections(offered, new Set())).toEqual([]);
    expect(chosenConnections(undefined, new Set(["con_a"]))).toBeUndefined();
  });
  it("never sends a connection that wasn't offered or was unticked", () => {
    fc.assert(
      fc.property(fc.uniqueArray(fc.string({ minLength: 1 }), { maxLength: 8 }), fc.array(fc.string({ minLength: 1 })), (ids, ticks) => {
        const cs = ids.map((id) => ({ id, label: id, service: "s" }));
        const got = chosenConnections(cs, new Set(ticks))!;
        expect(got.every((x) => ids.includes(x) && ticks.includes(x))).toBe(true);
        expect(new Set(got).size).toBe(got.length);
      }),
    );
  });
});

describe("watch status", () => {
  it("says durations the short way", () => {
    expect([seconds(30), seconds(90), seconds(300), seconds(7200), seconds(-1)]).toEqual(["30 s", "2 min", "5 min", "2 h", "—"]);
  });
  it("cadence and latency", () => {
    expect(cadenceText({ cadence: { min_s: 15, max_s: 60 } })).toBe("every 15 s to 1 min");
    expect(cadenceText({ cadence: { min_s: 30, max_s: 30 } })).toBe("every 30 s");
    expect(cadenceText({})).toBeUndefined();
    expect(latencyText({ cap_s: 30 })).toBe("within 30 s");
    expect(latencyText({ cap_s: 30, expected_latency_s: 120 })).toBe("within 30 s; now about 2 min");
  });
  it("names failing and degraded sources with the reason, only for active watches", () => {
    expect(sourceState({ status: "active", source_status: "failing", source_reason: "unauthorized" })).toMatchObject({ label: "source failing", tone: "destructive" });
    expect(sourceState({ status: "active", source_status: "failing", source_reason: "unauthorized" })?.detail).toContain("the service refused the credential (unauthorized)");
    expect(sourceState({ status: "active", source_status: "degraded", source_reason: "retry_after", cap_s: 30, expected_latency_s: 120 })?.detail).toContain("about 2 min, over the 30 s cap");
    expect(sourceState({ status: "active", source_status: "degraded", source_reason: "poll_budget_shared", budget_shared_connections: 3 })?.detail).toContain("3 connections of the same account or app share one poll budget");
    expect(sourceState({ status: "active", source_status: "degraded", source_reason: "stream_shared" })?.detail).toContain("Some events don't arrive");
    expect(sourceState({ status: "active", source_status: "degraded", source_reason: "stream_down", cap_s: 30 })?.detail).toContain("Events are being lost");
    expect(sourceState({ status: "active", source_status: "failing", source_reason: "stream_unavailable" })?.detail).toContain("no working stream credential");
    expect(sourceState({ status: "active", source_status: "pending", source_reason: "broker_outdated" })?.detail).toContain("has to be updated first");
    expect(sourceState({ status: "active", source_status: "active" })).toBeUndefined();
    expect(sourceState({ status: "active", source_status: "active", source_reason: "no_own_source" })?.detail).toContain("Delete a watch on it");
    expect(sourceState({ status: "active", source_status: "active", source_reason: "broker_outdated" })?.detail).toMatch(/^Events arrive\..*has to be updated/);
    expect(sourceState({ status: "active", source_status: "failing", source_reason: "no_own_source" })?.detail).toContain("No events arrive: the connection has no room");
    expect(sourceState({ status: "paused", source_status: "failing" })).toBeUndefined();
    expect(reasonText("something_new")).toBe("the broker reported a problem (something_new)");
    expect(Object.keys(pausedText).sort()).toEqual(["connection", "consent", "membership", "no_room", "policy", "provider_rule", "reset", "revoked", "source_failing", "stopped", "user"]);
  });
  it("worst picks failing over degraded and ignores paused watches", () => {
    const w = (id: string, status: "active" | "paused", source_status?: "active" | "degraded" | "failing") => ({ id, status, source_status, connection: "c", kind: "k", events: [], subscription: "s", owner: "u", use: "agent" as const, created_at: "" });
    expect(worst([w("a", "active", "degraded"), w("b", "active", "failing"), w("c", "paused", "failing")])?.id).toBe("b");
    expect(worst([w("a", "active", "active"), w("c", "paused", "failing")])).toBeUndefined();
  });
  it("groups by app with kelso's own clients last, or by user", () => {
    const items = [
      { id: "1", app: "app_b", owner: "u2" },
      { id: "2", owner: "u1" },
      { id: "3", app: "app_a", owner: "u1" },
    ];
    expect(groupWatches(items, "app").map(([k, v]) => [k, v.map((x) => x.id)])).toEqual([
      ["app_a", ["3"]],
      ["app_b", ["1"]],
      ["", ["2"]],
    ]);
    expect(groupWatches(items, "user").map(([k]) => k)).toEqual(["u1", "u2"]);
  });
  it("a stream kind is one the connector can push", () => {
    const k = (streamed?: boolean) => ({ kind: "x", op: "y@1", events: {}, cadence: { min_s: 1, max_s: 1 }, ...(streamed === undefined ? {} : { streamed }) });
    expect(hasStream([k(), k(false)])).toBe(false);
    expect(hasStream([k(), k(true)])).toBe(true);
  });
  it("subscription texts", () => {
    expect(contentText("none")).toMatch(/thin/);
    expect(backlogText({ unacked: 3, dead_letters: 1, ttl_s: 259200 })).toBe("3 unacknowledged (kept 72 h at most); 1 dead letter after 50 deliveries");
    expect(backlogText({ unacked: 0, ttl_s: 3600 })).toBeUndefined();
  });
});
