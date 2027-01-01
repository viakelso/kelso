import { readFileSync } from "node:fs";

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { ApiError, type Schemas } from "@kelso/sdk-ts";

import { looksNarrowing, sameCeiling } from "./ceiling";
import { decided } from "./decided";
import { describe as describeError } from "./errors";
import { describeOutcome, flowOutcome, isMessage, outcomeOf } from "./oauth";
import { formatLabels, meetsAssurance, parseLabels, sameLabels } from "./groups";
import { cachedCheck, countStates, fixTarget, hasWatches, rateLimited, sortReports } from "./health";
import { opsByTier, presetOutcomes, presets, tierOf } from "./presets";
import { match, p, safePath } from "./router";
import { decidedOf } from "../screens/audit";

type Ceiling = Schemas["Ceiling"];
const base: Ceiling = { access: "read_write", ops: ["a.*", "b.*"], raw: "read", mcp: "allow", rate: { rps: 10, burst: 20, concurrency: 4 } };

describe("router", () => {
  it.each([
    ["/approvals/:id", "/approvals/apr_x", { id: "apr_x" }],
    ["/approvals/:id", "/approvals/apr_x/", { id: "apr_x" }],
    ["/approvals/:id", "/approvals/a%2Fb", { id: "a/b" }],
    ["/approvals/:id", "/approvals", null],
    ["/approvals/:id", "/approvals/a/b", null],
    ["/approvals/:id", "/approvals/%E0%A4%A", null],
    ["/", "/", {}],
    ["/brokers", "/connections", null],
  ])("match(%s, %s)", (pattern, path, want) => {
    expect(match(pattern, path)).toEqual(want);
  });

  it("p encodes every id so it stays one segment", () => {
    fc.assert(
      fc.property(fc.string(), (id) => {
        expect(match("/connections/:id", p`/connections/${id}`)).toEqual(id === "" ? null : { id });
      }),
    );
  });

  it.each(["https://evil.example/", "//evil.example/", "javascript:alert(1)", "/\\evil.example", "approvals", ""])("safePath refuses %j", (to) => {
    expect(() => safePath(to)).toThrow();
  });
  it("safePath keeps app paths", () => {
    expect(safePath("/approvals?x=1")).toBe("/approvals?x=1");
  });
});

describe("ceiling", () => {
  it.each<[string, Partial<Ceiling>, boolean]>([
    ["equal", {}, true],
    ["fewer ops", { ops: ["a.*"] }, true],
    ["lower access", { access: "read" }, true],
    ["lower tier", { raw: "deny", mcp: "read" }, true],
    ["lower rate", { rate: { rps: 1, burst: 1, concurrency: 1 } }, true],
    ["a new op", { ops: ["a.*", "c.*"] }, false],
    ["higher tier", { raw: "allow" }, false],
    ["higher rate", { rate: { rps: 11, burst: 20, concurrency: 4 } }, false],
  ])("looksNarrowing: %s", (_, change, want) => {
    expect(looksNarrowing(base, { ...base, ...change })).toBe(want);
  });

  it("sameCeiling ignores op order", () => {
    expect(sameCeiling(base, { ...base, ops: ["b.*", "a.*"] })).toBe(true);
    expect(sameCeiling(base, { ...base, ops: ["a.*"] })).toBe(false);
  });

  it("removing any subset of ops narrows", () => {
    fc.assert(
      fc.property(fc.subarray(base.ops), (ops) => {
        expect(looksNarrowing(base, { ...base, ops })).toBe(true);
      }),
    );
  });
});

describe("decided", () => {
  // The places the contract names (Schemas DecidedBy, layer): a new one without words would leave the reader with a code.
  const layers = ["kelso", "service", "broker", "operator", "authorization", "workspace", "connection", "protection"];

  it("has words for every place, and none for one it doesn't know", () => {
    for (const layer of layers) expect(decided({ layer })?.text).toMatch(/\.$/);
    for (const layer of ["later", "toString", undefined, 1]) expect(decided({ layer })).toBeUndefined();
  });

  it("links only to a page where the limit is and that the reader may open", () => {
    const to = (d: Parameters<typeof decided>[0]) => decided(d)?.link?.to;
    for (const layer of ["workspace", "protection"]) {
      expect(to({ layer, policy: true })).toBe("/settings/permissions");
      expect(to({ layer })).toBeUndefined();
    }
    expect(to({ layer: "connection", connection: "con_a", caller: true })).toBe("/connections/con_a/policy");
    expect(to({ layer: "connection", connection: "con_a" })).toBeUndefined();
    expect(to({ layer: "broker", connection: "con_a/b" })).toBe("/connections/con_a%2Fb");
    expect(to({ layer: "broker" })).toBeUndefined();
    for (const layer of ["kelso", "service", "operator"]) expect(to({ layer, connection: "con_a", own: true })).toBeUndefined();
    // Those pages list the reader's own apps and agents only.
    expect(to({ layer: "authorization" })).toBeUndefined();
    expect(to({ layer: "authorization", own: true })).toBe("/devices");
    expect(to({ layer: "authorization", own: true, app: "app_a" })).toBe("/apps");
  });

  it("says that a new work session helps after untrusted content", () => {
    expect(decided({ layer: "protection", rule: "taint.opaque_write" })?.text).toContain("new work session");
    expect(decided({ layer: "protection", rule: "floor.unknown_write" })?.text).not.toContain("new work session");
  });

  // The shapes the gateway writes (pipeline.go, run.entry): the app is the consumer, and no entry says "app" or "caller".
  it("reads an entry of the audit log as the gateway writes it", () => {
    const me = { principal: "usr_me", scopes: ["audit:read"] };
    const entry = (layer: string, more: Record<string, unknown> = {}) => ({
      event: "call.refused", call: "call_1", chain: { root: "usr_me", leaf: "agt_1" }, client_id: "cli_1", consumer: "programs",
      connection: "con_x", connector: "github", op: "github.issue.comment.create@1", tier: "op", refusal: { code: "policy_denied", step: "decide", layer }, ...more,
    });
    const app = { consumer: "app_a" };
    const other = { chain: { root: "usr_other", leaf: "usr_other" } };
    expect(decidedOf(entry("connection"), me, "en")).toEqual({ text: "You don't allow this on your connection. You can change it.", link: { to: "/connections/con_x/policy", label: "Open its permissions" } });
    expect(decidedOf(entry("authorization", app), me, "en")?.link?.to).toBe("/apps");
    expect(decidedOf(entry("authorization"), me, "en")?.link?.to).toBe("/devices");
    expect(decidedOf(entry("authorization", { ...app, ...other }), me, "en")?.link).toBeUndefined();
    expect(decidedOf(entry("workspace"), me, "en")?.link).toBeUndefined();
    expect(decidedOf(entry("workspace"), { ...me, scopes: ["admin:policy"] }, "en")?.link?.to).toBe("/settings/permissions");
    expect(decidedOf(entry("protection", { refusal: { code: "taint_denied", rule: "taint.opaque_write", layer: "protection" } }), me, "en")?.text).toContain("new work session");
    expect(decidedOf({ ...entry("x"), refusal: { code: "policy_denied" } }, me, "en")).toBeUndefined();
  });

  it("tells an owner that the limit is theirs", () => {
    expect(decided({ layer: "connection", caller: true })?.text).toContain("your connection");
    expect(decided({ layer: "connection" })?.text).toContain("Only they");
  });
});

describe("errors", () => {
  it("says who can change the limit that refused", () => {
    const problem = { type: "about:blank", title: "Denied by policy", status: 403, code: "policy_denied", decided_by: { layer: "workspace", changed_by: "workspace_admin" } } as Schemas["Problem"];
    expect(describeError(new ApiError(403, problem))).toBe("Denied by policy. The workspace's permissions refused this. An owner or admin can change them.");
  });

  it("explains the broker's limit once", () => {
    const problem = { type: "about:blank", title: "Broker refused", status: 403, code: "broker_refused", refusal: "ceiling_denied", decided_by: { layer: "broker", changed_by: "broker_operator" } } as Schemas["Problem"];
    expect(describeError(new ApiError(403, problem))).toBe("The broker refused the change (ceiling_denied). The connection's limit at its broker refused this. Whoever runs the broker can widen it on the broker's host.");
  });

  it("explains a broker refusal code and keeps the code", () => {
    const e = new ApiError(409, { type: "about:blank", title: "Broker refused", status: 409, code: "broker_refused", refusal: "request_mismatch" } as Schemas["Problem"]);
    expect(describeError(e)).toMatch(/^The broker refused the change: the request doesn't match .* \(request_mismatch\)\.$/);
    const other = new ApiError(409, { type: "about:blank", title: "Broker refused", status: 409, code: "broker_refused", refusal: "something_new" } as Schemas["Problem"]);
    expect(describeError(other)).toBe("The broker refused the change. (something_new)");
  });

  it("says what a conflict with a detail is about, and keeps the generic text without one", () => {
    const e = new ApiError(409, { type: "about:blank", title: "Conflict", status: 409, code: "conflict", detail: "a connection with this label exists" } as Schemas["Problem"]);
    expect(describeError(e)).toBe("A connection with this label exists.");
    const bare = new ApiError(409, { type: "about:blank", title: "Conflict", status: 409, code: "conflict" } as Schemas["Problem"]);
    expect(describeError(bare)).toBe("Someone changed this in the meantime. Reload and try again.");
    const race = new ApiError(409, { type: "about:blank", title: "Conflict", status: 409, code: "conflict", detail: "If-Match does not match the active policy version" } as Schemas["Problem"]);
    expect(describeError(race)).toBe("Someone changed this in the meantime. Reload and try again.");
    // The page knows a race by the gateway's own words: reworded there, they would be shown as they are.
    const gateway = readFileSync(new URL("../../../../../gateway/internal/policy/store.go", import.meta.url), "utf8");
    expect(gateway).toContain(`kelso.New(problem.Conflict, "${race.problem!.detail}")`);
  });

  it("says why a change set can't be undone and what to do now", () => {
    const detail = "nothing was undone: the record of the policy changes has a gap, so it can't be said what else the undo would take back. " +
      "Before setup mode policy version 3 was active: activate it on the Policy page or with kelso policy activate 3";
    const e = new ApiError(409, { type: "about:blank", title: "Change set stale", status: 409, code: "change_set_stale", detail } as Schemas["Problem"]);
    expect(describeError(e)).toBe(`N${detail.slice(1)}.`);
  });

  it("says what a transient failure with a detail waits for", () => {
    const e = new ApiError(503, { type: "about:blank", title: "Temporary service error", status: 503, code: "transient", detail: "this passkey was registered moments ago and can't be used here until the workspace's audit log records it; try again in a minute" } as Schemas["Problem"]);
    expect(describeError(e)).toBe("This passkey was registered moments ago and can't be used here until the workspace's audit log records it; try again in a minute.");
  });

  it("adds what to do to a pinned-account refusal: the gateway names the connection that holds it", () => {
    const e = new ApiError(409, { type: "about:blank", title: "Broker refused", status: 409, code: "broker_refused", refusal: "account_pinned_elsewhere", detail: "Held by work-github (con_x); remove that connection first." } as Schemas["Problem"]);
    expect(describeError(e)).toBe("The broker refused the change: that account is already connected on another connection of this broker (account_pinned_elsewhere). Held by work-github (con_x); remove that connection first.");
  });

  it("shows the gateway's way out when a connection was opened before it had an account", () => {
    const e = new ApiError(409, { type: "about:blank", title: "Broker refused", status: 409, code: "broker_refused", refusal: "widening_requires_local", detail: "This connection has no account yet. Connect the account on the broker's host: kelso-broker oauth start --connection con_x." } as Schemas["Problem"]);
    expect(describeError(e)).toBe("The broker refused the change: only the broker host may allow this much (widening_requires_local). This connection has no account yet. Connect the account on the broker's host: kelso-broker oauth start --connection con_x.");
  });

  it("says who can change a use that isn't permitted, and the code not at all", () => {
    const e = new ApiError(403, { type: "about:blank", title: "Use not permitted", status: 403, code: "use_not_permitted", refusal: "use_not_permitted", reason: "app_not_verified", detail: "whoever may reconnect the account signs in again" } as Schemas["Problem"]);
    expect(describeError(e)).toBe("This use of the connection isn't permitted. Whoever may reconnect the account signs in again.");
  });

  it("names the server a credential's check couldn't reach: the network, not the password", () => {
    const e = new ApiError(409, { type: "about:blank", title: "Broker refused", status: 409, code: "broker_refused", refusal: "endpoint_unreachable", detail: "The broker could not reach submission://smtp.example.com:465: connect timeout (no answer in 8s); check the host, the port and the broker host's network" } as Schemas["Problem"]);
    // The code once, the broker's detail as the explanation, not a second sentence saying the same.
    const text = describeError(e);
    expect(text).toBe("The broker refused the change (endpoint_unreachable): the broker could not reach submission://smtp.example.com:465: connect timeout (no answer in 8s); check the host, the port and the broker host's network. The credential wasn't checked.");
    expect(text.split("endpoint_unreachable").length - 1).toBe(1);
    // Without a detail of its own (the gateway's detail is then the code), the code's explanation, the code once.
    for (const detail of [undefined, "endpoint_unreachable"]) {
      const bare = new ApiError(409, { type: "about:blank", title: "Broker refused", status: 409, code: "broker_refused", refusal: "endpoint_unreachable", detail } as Schemas["Problem"]);
      expect(describeError(bare)).toBe("The broker refused the change: the broker couldn't connect to the connection's server, so the credential wasn't checked (endpoint_unreachable).");
    }
    // A credential entered for another server: the detail names both, so it is the explanation too.
    const moved = new ApiError(409, { type: "about:blank", title: "Broker refused", status: 409, code: "broker_refused", refusal: "credential_moved", detail: "Nothing was sent: the credential in slot app was entered for https://a.example.org; the connection would now send it to https://b.example.org; enter it again" } as Schemas["Problem"]);
    expect(describeError(moved)).toBe("The broker refused the change (credential_moved): nothing was sent: the credential in slot app was entered for https://a.example.org; the connection would now send it to https://b.example.org; enter it again.");
    // A mail op's refusal says nothing was sent, not that a credential wasn't checked.
    const op = new ApiError(409, { type: "about:blank", title: "Broker refused", status: 409, code: "broker_refused", refusal: "endpoint_unreachable", detail: "Nothing was sent: the broker could not reach imap://imap.example.com:993: connection refused; check the host, the port and the broker host's network" } as Schemas["Problem"]);
    expect(describeError(op)).toBe("The broker refused the change (endpoint_unreachable): nothing was sent: the broker could not reach imap://imap.example.com:993: connection refused; check the host, the port and the broker host's network.");
  });
});

describe("oauth outcome", () => {
  it("reads only known results, connection ids and codes from the query", () => {
    expect(outcomeOf(new URLSearchParams("result=connected&connection=con_abc"))).toEqual({ result: "connected", connection: "con_abc" });
    expect(outcomeOf(new URLSearchParams("result=refused&reason=account_pinned_elsewhere&connection=../x"))).toEqual({ result: "refused", reason: "account_pinned_elsewhere" });
    expect(outcomeOf(new URLSearchParams("result=error&reason=%3Cb%3E"))).toEqual({ result: "error" });
    expect(outcomeOf(new URLSearchParams("result=owned"))).toBeNull();
  });
  it("accepts only well-formed channel messages", () => {
    expect(isMessage({ type: "ack", id: "x" })).toBe(true);
    expect(isMessage({ type: "result", id: "x", result: "connected", connection: "con_a" })).toBe(true);
    expect(isMessage({ type: "result", id: "x", result: "connected", connection: "/evil" })).toBe(false);
    expect(isMessage({ type: "result", id: "x", result: "error", reason: "<b>" })).toBe(false);
    expect(isMessage({ type: "result", result: "connected" })).toBe(false);
    expect(isMessage("result")).toBe(false);
  });
  it("explains known codes and never shows unknown text", () => {
    expect(describeOutcome({ result: "denied" }).retry).toBe(true);
    expect(describeOutcome({ result: "refused", reason: "account_mismatch" }).detail).toContain("pinned to");
    expect(describeOutcome({ result: "refused", reason: "host_oauth_app" }).detail).toContain("Only the host can change that");
    expect(describeOutcome({ result: "error", reason: "internal" }).retry).toBe(false);
    expect(describeOutcome({ result: "error", reason: "made_up" }).detail).toBe("The gateway could not finish the sign-in. (made_up)");
  });
  it("says that the broker couldn't reach the service, and which server only from the gateway's record", () => {
    const o = flowOutcome({ status: "done", result: "refused", reason: "endpoint_unreachable", detail: "https://auth.fakes.test: connection refused" })!;
    expect(describeOutcome(o).title).toBe("The broker couldn't reach the service");
    expect(describeOutcome(o).detail).toContain("could not reach https://auth.fakes.test: connection refused. This is the network of the broker's host");
    const fromAddress = outcomeOf(new URLSearchParams("result=refused&reason=endpoint_unreachable&detail=evil"))!;
    expect(describeOutcome(fromAddress).detail).toContain("could not reach the service; its log names the server. ");
    expect(describeOutcome(fromAddress).detail).not.toContain("evil");
  });
  it("takes the gateway's record of a sign-in only when it is done, with codes only", () => {
    expect(flowOutcome({ status: "done", result: "denied", reason: "redirect_uri_mismatch" })).toEqual({ result: "denied", reason: "redirect_uri_mismatch" });
    expect(flowOutcome({ status: "done", result: "connected" })).toEqual({ result: "connected" });
    expect(flowOutcome({ status: "done", result: "error", reason: "<b>" })).toEqual({ result: "error" });
    expect(flowOutcome({ status: "pending" })).toBeNull();
    expect(flowOutcome({ status: "expired" })).toBeNull();
    expect(flowOutcome({ status: "done", result: "owned" })).toBeNull();
    expect(flowOutcome(null)).toBeNull();
  });
});

describe("permission shortcuts", () => {
  it("places ops in their strictest category, explicit ops apart", () => {
    expect(tierOf({ kind: "read", risk: 1, critical: false, categories: ["read"] })).toBe("read");
    expect(tierOf({ kind: "write", risk: 2, critical: false, categories: ["write"] })).toBe("write");
    expect(tierOf({ kind: "write", risk: 3, critical: false, categories: ["outward"] })).toBe("outward");
    expect(tierOf({ kind: "write", risk: 4, critical: true, categories: ["outward", "high_risk"] })).toBe("high_risk");
    expect(tierOf({ kind: "read", risk: 1, critical: false, categories: ["read"], explicit: true })).toBe("explicit");
    // Without categories (an older gateway): kind, risk and critical.
    expect(tierOf({ kind: "write", risk: 2, critical: true })).toBe("high_risk");
    const g = opsByTier([
      { id: "a.get", title: "Get", kind: "read", risk: 1, critical: false, categories: ["read"] },
      { id: "a.delete", title: "Delete", kind: "write", risk: 2, critical: true, categories: ["high_risk"] },
    ]);
    expect(g.read.map((o) => o.id)).toEqual(["a.get"]);
    expect(g.high_risk.map((o) => o.id)).toEqual(["a.delete"]);
  });
  it("match 30 Shortcuts: reads always run, risky actions ask a person unless full-access", () => {
    for (const p of presets) {
      expect(presetOutcomes[p].read).toBe("allow");
      expect(["ask_person", "deny", "allow"]).toContain(presetOutcomes[p].high_risk);
      // Full access alone allows an explicit op.
      expect(presetOutcomes[p].explicit).toBe(p === "full-access" ? "allow" : "needs_rule");
    }
    expect(presetOutcomes["trusted-writes"].write).toBe("allow");
    expect(presetOutcomes["trusted-writes"].outward).toBe("ask");
    expect(presetOutcomes["read-only"].write).toBe("deny");
    expect(presetOutcomes["full-access"].high_risk).toBe("allow");
  });
});

describe("broker group labels", () => {
  it("round-trip and refuse bad lines", () => {
    expect(parseLabels("network=corp\n\n region = eu ")).toEqual({ labels: { network: "corp", region: "eu" } });
    expect(formatLabels({ region: "eu", network: "corp" })).toBe("network=corp\nregion=eu");
    expect(parseLabels("Network=corp").error).toMatch(/Line 1/);
    expect(parseLabels("a=1\na=2").error).toMatch(/given twice/);
    expect(parseLabels("novalue").error).toMatch(/key=value/);
    expect(sameLabels({ a: "1" }, { a: "1" })).toBe(true);
    expect(meetsAssurance("self-reported", "platform-attested")).toBe(false);
    expect(meetsAssurance("platform-attested", "none")).toBe(true);
  });
});

describe("health", () => {
  type Issue = Schemas["ConnectionHealthIssue"];
  const issue = (action: Issue["fix"]["action"], command?: string): Issue => ({ code: "pending", severity: "error", summary: "s", fix: { action, label: "Do it", ...(command ? { command } : {}) } });
  const r = { connection: "con_a/b", label: "work", broker: { online: false, id: "brk_x" }, calls: { last_error: { at: "2026-01-01T00:00:00Z", code: "policy_denied" as const, op: "github.pull.merge@1" } } };

  it("maps each fix to where it is carried out", () => {
    for (const a of ["reauth", "repaste", "add_credential", "workspace_setting"] as const) expect(fixTarget(r, issue(a))).toEqual({ kind: "link", to: "/connections/con_a%2Fb", label: "Do it" });
    expect(fixTarget(r, issue("adopt"))).toEqual({ kind: "link", to: "/connections", label: "Do it" });
    expect(fixTarget(r, issue("loosen_watches"))).toEqual({ kind: "link", to: "/watches", label: "Open watches" });
    expect(fixTarget(r, issue("broker_online"))).toEqual({ kind: "link", to: "/brokers/brk_x", label: "Open the broker" });
    expect(fixTarget({ ...r, broker: { online: false } }, issue("broker_online"))).toEqual({ kind: "link", to: "/brokers", label: "Open brokers" });
    expect(fixTarget(r, issue("check_now"))).toEqual({ kind: "check" });
    for (const a of ["enable", "widen_ceiling", "wait", "none"] as const) expect(fixTarget(r, issue(a, "kelso-broker status"))).toEqual({ kind: "none" });
    expect(fixTarget(r, { ...issue("policy_rule"), code: "policy_denied" })).toEqual({ kind: "link", to: "/policy?draft=allow_op&connection=con_a%2Fb&op=github.pull.merge", label: "Draft the rule" });
    expect(fixTarget(r, { ...issue("policy_rule"), code: "watches_paused_by_policy" })).toEqual({ kind: "link", to: "/policy", label: "Open the policy" });
  });


  it("lists broken connections first, then by label, and counts every state", () => {
    const rs = [
      { state: "ok", label: "b" },
      { state: "inactive", label: "a" },
      { state: "failing", label: "z" },
      { state: "ok", label: "a" },
      { state: "attention", label: "c" },
    ] as const;
    expect(sortReports(rs).map((x) => `${x.state}:${x.label}`)).toEqual(["failing:z", "attention:c", "ok:a", "ok:b", "inactive:a"]);
    expect(rs[0].label).toBe("b");
    expect(countStates(rs)).toEqual({ failing: 1, attention: 1, unknown: 0, ok: 2, inactive: 1 });
  });

  it("tells a fresh check from the earlier result the gateway returned", () => {
    const pressed = Date.parse("2026-01-01T00:00:10Z");
    expect(cachedCheck("2026-01-01T00:00:02Z", pressed)).toBe(true);
    expect(cachedCheck("2026-01-01T00:00:10.500Z", pressed)).toBe(false);
    expect(cachedCheck(undefined, pressed)).toBe(false);
  });

  it("knows when a rate limit still holds and when there are watches", () => {
    const now = Date.parse("2026-01-01T00:00:00Z");
    expect(rateLimited({ calls: { rate_limited_until: "2026-01-01T00:01:00Z" } }, now)).toBe(true);
    expect(rateLimited({ calls: { rate_limited_until: "2025-12-31T23:59:00Z" } }, now)).toBe(false);
    expect(rateLimited({ calls: {} }, now)).toBe(false);
    const w = { active: 0, paused: 0, paused_by_policy: 0, sources_active: 0, sources_degraded: 0, sources_failing: 0 };
    expect(hasWatches({ watches: w })).toBe(false);
    expect(hasWatches({ watches: { ...w, sources_failing: 1 } })).toBe(true);
  });
});
