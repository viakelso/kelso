import { describe, expect, it } from "vitest";

import type { Schemas } from "@kelso/sdk-ts";

import { auditPages, auditPageSize, auditSince, brokerSummary, setupSteps, duration, healthSummary, listPages, listPageSize, mayRead, mergeEvents, notableEvents, recentChanges, subjectOf, pendingSummary, readPages, sessionLeft, watchProblems, wholeEntry } from "./home";

const approval = (id: string, created_at: string) => ({ id, created_at }) as Schemas["Approval"];
const broker = (id: string, status: Schemas["BrokerStatus"], connected?: boolean) => ({ id, status, connected }) as Schemas["Broker"];
const watch = (id: string, w: Partial<Schemas["Watch"]>) => ({ id, status: "active", ...w }) as Schemas["Watch"];
const issue = (code: string, severity: Schemas["ConnectionHealthIssue"]["severity"]) => ({ code, severity, summary: code, fix: { action: "check_now", label: "Check now" } }) as Schemas["ConnectionHealthIssue"];
const report = (label: string, state: Schemas["ConnectionHealthReport"]["state"], issues: Schemas["ConnectionHealthIssue"][] = []) =>
  ({ connection: `con_${label}`, label, state, issues }) as unknown as Schemas["ConnectionHealthReport"];
const entry = (seq: number, kind: Schemas["AuditKind"], e: Record<string, unknown>) => ({ seq, kind, time: "2026-12-08T10:00:00Z", entry: e }) as Schemas["AuditEntry"];

describe("pendingSummary", () => {
  it("counts and finds the one waiting longest", () => {
    const s = pendingSummary([approval("b", "2026-12-08T10:00:00Z"), approval("a", "2026-12-07T09:00:00Z"), approval("c", "2026-12-08T11:00:00Z")], true);
    expect(s.count).toBe(3);
    expect(s.more).toBe(false);
    expect(s.oldest?.id).toBe("a");
    expect(pendingSummary([], false)).toEqual({ count: 0, more: true });
  });
});

describe("healthSummary", () => {
  it("counts states and lists the issues of failing and attention connections, errors first", () => {
    const s = healthSummary([report("ok", "ok", [issue("ignored", "info")]), report("warn", "attention", [issue("slow", "warning")]), report("bad", "failing", [issue("refused", "error")])]);
    expect(s.counts).toEqual({ failing: 1, attention: 1, unknown: 0, ok: 1, inactive: 0 });
    expect(s.issues.map((x) => x.i.code)).toEqual(["refused", "slow"]);
  });
});

describe("brokerSummary", () => {
  it("splits active brokers by their tunnel, lists the pending and leaves revoked ones out", () => {
    const s = brokerSummary([broker("on", "active", true), broker("off", "active", false), broker("new", "pending", true), broker("gone", "revoked", false)]);
    expect(s.online.map((b) => b.id)).toEqual(["on"]);
    expect(s.offline.map((b) => b.id)).toEqual(["off"]);
    expect(s.pending.map((b) => b.id)).toEqual(["new"]);
  });
});

describe("watchProblems", () => {
  it("names slow and failing sources and pauses not made by the owner, failing first", () => {
    const p = watchProblems([
      watch("ok", { source_status: "active" }),
      watch("mine", { status: "paused", paused_reason: "user" }),
      watch("policy", { status: "paused", paused_reason: "policy" }),
      watch("slow", { source_status: "degraded", source_reason: "poll_budget" }),
      watch("down", { source_status: "failing", source_reason: "something_new" }),
    ]);
    expect(p.map((x) => [x.w.id, x.level])).toEqual([
      ["down", "failing"],
      ["slow", "degraded"],
      ["policy", "paused"],
    ]);
    // A known reason reads as words with its code after it; an unknown one is the code.
    expect(p[1]!.text).toBe("slow: over its share of the connection's poll budget (poll_budget)");
    expect(p[0]!.text).toBe("failing: something_new");
  });
});

describe("wholeEntry", () => {
  it("joins both parts, inside an object that lies in both", () => {
    const e = { entry: { event: "x", result: { status: "ok" } }, content: { label: "gh", result: { ms: 4 } } };
    expect(wholeEntry(e)).toEqual({ event: "x", label: "gh", result: { status: "ok", ms: 4 } });
    expect(wholeEntry({ entry: { event: "x", label: "old" } })).toEqual({ event: "x", label: "old" });
    expect(wholeEntry({})).toBeUndefined();
  });
  it("lets a change be named by the label in its content", () => {
    const e = { ...entry(1, "admin", { event: "connection.created", connection: "con_a" }), content: { label: "gh" } };
    expect(notableEvents([e])[0]).toMatchObject({ subject: "gh" });
  });
});

describe("notableEvents", () => {
  it("keeps policy, credential, connection and broker changes, newest first", () => {
    const ev = notableEvents([
      entry(3, "config", { event: "policy.activated", version: 4, widening: true }),
      entry(5, "admin", { event: "connection.credential_rotate", connection: "con_x", label: "work-github" }),
      entry(6, "admin", { event: "connection.checked", connection: "con_x" }),
      entry(7, "admin", { event: "broker.revoked", broker: "brk_1" }),
      entry(8, "admin", {}),
    ]);
    expect(ev.map((e) => [e.seq, e.title, e.subject])).toEqual([
      [7, "Broker revoked", "brk_1"],
      [5, "Credential rotated", "work-github"],
      [3, "Policy activated", "version 4"],
    ]);
    expect(ev[2]!.widening).toBe(true);
    expect(notableEvents(Array.from({ length: 10 }, (_, i) => entry(i, "admin", { event: "broker.approved" })), 3)).toHaveLength(3);
  });
});

describe("ceiling changes", () => {
  // A ceiling the broker host's operator changed is a recent change too.
  it("lists connection.ceiling_changed with its connection", () => {
    const [e] = notableEvents([entry(4, "admin", { event: "connection.ceiling_changed", connection: "con_x", broker: "brk_1", status: "active" })]);
    expect(e).toMatchObject({ seq: 4, title: "Connection ceiling changed", event: "connection.ceiling_changed", subject: "con_x" });
  });
  it("lists a broker that came back with an older store", () => {
    const [e] = notableEvents([entry(4, "admin", { event: "broker.store_restored", broker: "brk_1", connections: 2 })]);
    expect(e).toMatchObject({ title: "Broker came back with an older store", event: "broker.store_restored" });
  });
  // What the gateway learns or settles late at a broker is a recent change as well.
  it("lists the changes that come after a lost outcome", () => {
    const es = notableEvents([
      entry(8, "admin", { event: "connection.enabled_at_broker", connection: "con_x", broker: "brk_1" }),
      entry(7, "admin", { event: "connection.kept_disabled", connection: "con_x", broker: "brk_1" }),
      entry(6, "admin", { event: "connection.disabled_at_broker", connection: "con_x", broker: "brk_1" }),
      entry(5, "admin", { event: "connection.deleted_at_broker", connection: "con_x", broker: "brk_1" }),
      entry(4, "admin", { event: "connection.record_changed", connection: "con_x", broker: "brk_1", status: "answered" }),
    ]);
    expect(es.map((e) => e.title)).toEqual([
      "Connection enabled on its broker's host",
      "Connection stays disabled after a change on its broker's host",
      "Connection disabled at its broker",
      "Connection was deleted on its broker's host",
      "Connection record changed at its broker",
    ]);
  });
  // The row names the connection by its label, as the other rows do: the entry's own label
  // (the gateway records it now), else the label the connection has today; the id only when neither is known.
  it("names the connection by its label", () => {
    const [labelled, bare] = notableEvents([
      entry(5, "admin", { event: "connection.ceiling_changed", connection: "con_x", label: "work-github", broker: "brk_1" }),
      entry(4, "admin", { event: "connection.ceiling_changed", connection: "con_y", broker: "brk_1" }),
    ]);
    const labels = new Map([["con_x", "renamed"], ["con_y", "home-slack"]]);
    expect(subjectOf(labelled!, labels)).toBe("work-github");
    expect(subjectOf(bare!, labels)).toBe("home-slack");
    expect(subjectOf(bare!, new Map())).toBe("con_y");
  });
});

describe("notable outcomes", () => {
  it("marks an action that failed with its code", () => {
    const [e] = notableEvents([entry(1, "admin", { event: "connection.credential_put", label: "work", outcome: "credential_rejected" })]);
    expect(e).toMatchObject({ title: "Credential stored", subject: "work", failed: "credential_rejected" });
    expect(notableEvents([entry(2, "admin", { event: "connection.credential_put", outcome: "ok" })])[0]?.failed).toBeUndefined();
    // The broker made the connection, within its own limits.
    expect(notableEvents([entry(3, "admin", { event: "connection.created", outcome: "clipped" })])[0]?.failed).toBeUndefined();
  });
});

describe("mergeEvents", () => {
  it("keeps the newest n, each sequence number once", () => {
    const ev = (seq: number) => ({ seq, time: "", title: "", event: "broker.approved" });
    expect(mergeEvents([ev(1), ev(3)], [ev(3), ev(5), ev(4)], "2026-01-01T00:00:00Z", 3).map((e) => e.seq)).toEqual([5, 4, 3]);
  });

  it("drops the events that have left the window", () => {
    const ev = (seq: number, day: string) => ({ seq, time: `2026-03-${day}T12:00:00Z`, title: "", event: "broker.approved" });
    expect(mergeEvents([ev(1, "01"), ev(2, "09")], [ev(3, "10")], auditSince(Date.parse("2026-03-10T12:00:00Z"))).map((e) => e.seq)).toEqual([3, 2]);
  });
});

describe("readPages", () => {
  const pages = (n: number) => (cursor: string | undefined) => {
    const i = cursor ? Number(cursor) : 0;
    return Promise.resolve({ items: [i], complete: i === n - 1, ...(i < n - 1 ? { next: String(i + 1) } : {}) });
  };

  it("follows the cursor to the end", async () => {
    expect(await readPages(pages(3))).toEqual({ items: [0, 1, 2], complete: true });
  });

  it("stops at its bound and says the list goes on", async () => {
    expect(await readPages(pages(9), 4)).toEqual({ items: [0, 1, 2, 3], complete: false });
    expect(listPages * listPageSize).toBe(1000);
  });
});

describe("mayRead", () => {
  it("reads an area only with one of its scopes", () => {
    const approver = ["approvals:decide", "approvals:wait", "events:read"];
    expect(mayRead(approver, "brokers")).toBe(false);
    expect(mayRead(approver, "health")).toBe(false);
    expect(mayRead(approver, "audit")).toBe(false);
    expect(mayRead(approver, "watches")).toBe(true);
    expect(mayRead(["audit:read"], "audit")).toBe(true);
    expect(mayRead(undefined, "watches")).toBe(false);
    expect(mayRead(["admin:personal_connections"], "sharedConnections")).toBe(false);
    expect(mayRead(["admin:connections"], "sharedConnections")).toBe(true);
  });
});

describe("sessionLeft", () => {
  it("is the time to the deadline, idle unless the absolute end comes first", () => {
    const now = Date.parse("2026-12-08T10:00:00Z");
    expect(sessionLeft({ session_expires_at: "2026-12-08T18:00:00Z" }, now + 15 * 60e3, now)).toEqual({ ms: 15 * 60e3, ends: Date.parse("2026-12-08T18:00:00Z"), idle: true });
    expect(sessionLeft({ session_expires_at: "2026-12-08T10:05:00Z" }, Date.parse("2026-12-08T10:05:00Z"), now)?.idle).toBe(false);
    expect(sessionLeft({}, now - 1, now)).toEqual({ ms: 0, idle: true });
    expect(sessionLeft(null, now, now)).toBeUndefined();
  });
  it("formats durations for people", () => {
    expect([45e3, 12 * 60e3, 3 * 3600e3 + 5 * 60e3, 2 * 3600e3, 3 * 86400e3].map((x) => duration(x))).toEqual(["45 s", "12 min", "3 h 5 min", "2 h", "3 days"]);
  });
});

describe("setupSteps", () => {
  const withCred = (label: string, state: Schemas["ConnectionHealthCredential"]["state"], s: Schemas["ConnectionHealthReport"]["state"] = "unknown") => ({ ...report(label, s), credential: { state, source: "unknown" } }) as Schemas["ConnectionHealthReport"];
  it("starts with nothing done, and links each step to where it is done", () => {
    const s = setupSteps(brokerSummary([]), []);
    expect(s.done).toBe(false);
    expect(s.steps.map((x) => [x.id, x.state, x.to])).toEqual([
      ["broker", "todo", "/brokers"],
      ["permissions", "todo", "/settings/permissions"],
      ["connection", "todo", "/connections/new"],
      ["credential", "todo", "/connections"],
    ]);
    expect(s.core).toBe(false);
  });
  it("keeps recovery outside the first-run steps, so an empty install starts with its broker", () => {
    const s = setupSteps(brokerSummary([]), [], { clients: 0 });
    expect(s.steps.map((x) => [x.id, x.state, x.to])).toEqual([
      ["broker", "todo", "/brokers"],
      ["permissions", "todo", "/settings/permissions"],
      ["connection", "todo", "/connections/new"],
      ["credential", "todo", "/connections"],
      ["agent", "todo", "/connect"],
    ]);
    const all = setupSteps(brokerSummary([broker("on", "active", true)]), [withCred("mine", "ok", "ok")], { clients: 1 });
    expect(all.done).toBe(true);
  });
  it("the core steps can be done while a first client is still missing", () => {
    const missingClient = setupSteps(brokerSummary([broker("on", "active", true)]), [withCred("mine", "ok", "ok")], { clients: 0 });
    expect(missingClient.core).toBe(true);
    expect(missingClient.steps.filter((x) => x.state === "todo").map((x) => x.id)).toEqual(["agent"]);
  });
  it("what agents may do is what every workspace starts with once a connection is active, never done without a choice", () => {
    const off = setupSteps(brokerSummary([broker("on", "active", true)]), [withCred("off", "ok", "inactive")]);
    expect(off.steps.find((x) => x.id === "permissions")!.state).toBe("todo");
    const on = setupSteps(brokerSummary([broker("on", "active", true)]), [withCred("mine", "missing")]);
    expect(on.steps.find((x) => x.id === "permissions")!.state).toBe("preset");
    const chosen = setupSteps(brokerSummary([broker("on", "active", true)]), [withCred("mine", "missing")], { chosen: true });
    expect(chosen.steps.find((x) => x.id === "permissions")!.state).toBe("done");
  });
  it("what agents may do counts once somebody chose it, also before the first connection", () => {
    const state = (chosen: boolean) => setupSteps(brokerSummary([]), [], { chosen }).steps.find((x) => x.id === "permissions")!.state;
    expect([state(true), state(false)]).toEqual(["done", "todo"]);
  });
  it("a registered broker waits for its code, and its own page is where that happens", () => {
    const s = setupSteps(brokerSummary([broker("brk_new", "pending", true)]), []);
    expect(s.steps[0]).toEqual({ id: "broker", state: "waiting", to: "/brokers/brk_new" });
  });
  it("a connection without a working credential links to that connection", () => {
    const s = setupSteps(brokerSummary([broker("on", "active", true)]), [withCred("off", "missing", "inactive"), withCred("mine", "missing")]);
    expect(s.steps.map((x) => x.state)).toEqual(["done", "preset", "done", "todo"]);
    expect(s.steps[3]!.to).toBe("/connections/con_mine");
  });
  it("a pending connection counts as waiting, without completing its account or permission steps", () => {
    const pending = { ...withCred("pending", "unknown", "attention"), issues: [issue("pending", "warning")] };
    const bs = brokerSummary([broker("on", "active", true)]);
    const s = setupSteps(bs, [pending]);
    expect(s.steps.map((x) => [x.id, x.state, x.to])).toEqual([
      ["broker", "done", "/brokers"],
      ["permissions", "todo", "/settings/permissions"],
      ["connection", "waiting", "/connections"],
      ["credential", "todo", "/connections"],
    ]);
    expect(s.done).toBe(false);
    expect(s.core).toBe(false);
    expect(setupSteps(bs, [pending], { chosen: true }).steps.find((x) => x.id === "permissions")!.state).toBe("done");
    const mixed = setupSteps(bs, [pending, withCred("active", "missing")]);
    expect(mixed.steps.find((x) => x.id === "credential")).toEqual({ id: "credential", state: "todo", to: "/connections/con_active" });
    expect(mixed.core).toBe(false);
    expect(setupSteps(bs, [pending, withCred("active", "ok")]).done).toBe(true);
    const needs = healthSummary([pending]);
    expect(needs.counts.attention).toBe(1);
    expect(needs.issues.map((x) => x.i.code)).toEqual(["pending"]);
  });
  it("is done once a broker is approved and a connection has a credential", () => {
    expect(setupSteps(brokerSummary([broker("off", "active", false)]), [withCred("mine", "ok", "attention")]).done).toBe(true);
    // Not checked yet (a token just pasted) is given: the verdict says it wants a check.
    expect(setupSteps(brokerSummary([broker("on", "active", true)]), [withCred("mine", "unknown")]).done).toBe(true);
  });
  it("stays done when the only credential stops working: that is a problem for Health, not a new first run", () => {
    expect(setupSteps(brokerSummary([broker("on", "active", true)]), [withCred("mine", "rejected", "failing")]).done).toBe(true);
  });
});

describe("recentChanges", () => {
  // A busy log whose latest thousands of entries are calls still shows the config and admin changes of the
  // week: the window is the kinds' entries since auditSince, not the log's latest entries of every kind.
  it("reads the week's config and admin entries by kind and time, however many calls came after them", async () => {
    const now = Date.parse("2026-12-09T16:00:00Z");
    const at = (h: number) => new Date(now - h * 3_600_000).toISOString();
    const log: Schemas["AuditEntry"][] = [
      { ...entry(10, "admin", { event: "connection.created", label: "old" }), time: at(24 * 8) }, // before the week
      { ...entry(5_000, "config", { event: "policy.activated", version: 3 }), time: at(4) },
      { ...entry(5_001, "admin", { event: "connection.oauth_completed", label: "work-gmail" }), time: at(4) },
    ];
    // 20,000 calls after them, which the kind filter leaves out.
    const asked: unknown[] = [];
    const list = async (q: { since_seq: number; kind: "config" | "admin"; since: string; limit: number }) => {
      asked.push(q);
      const items = log.filter((e) => e.kind === q.kind && e.seq > q.since_seq && Date.parse(e.time) >= Date.parse(q.since)).slice(0, q.limit);
      return { items, complete: true };
    };
    const got = await recentChanges(list, undefined, now);
    expect(got.events.map((e) => e.title)).toEqual(["Signed in to a service", "Policy activated"]);
    expect(got.more).toBe(false);
    expect(asked).toContainEqual({ since_seq: 0, kind: "config", since: auditSince(now), limit: auditPageSize });
    // The next read asks only after what it read, and keeps what it showed.
    asked.length = 0;
    const again = await recentChanges(list, got, now);
    expect(again.events).toHaveLength(2);
    expect(asked).toContainEqual({ since_seq: 5_000, kind: "config", since: auditSince(now), limit: auditPageSize });
  });

  it("says when a kind had more than one read takes, and reads on at the next", async () => {
    const now = Date.parse("2026-12-09T16:00:00Z");
    let calls = 0;
    const list = async (q: { since_seq: number; kind: "config" | "admin"; since: string; limit: number }) => {
      if (q.kind === "config") return { items: [], complete: true };
      calls++;
      const items = Array.from({ length: 2 }, (_, i) => ({ ...entry(q.since_seq + i + 1, "admin", { event: "connection.checked" }), time: new Date(now).toISOString() }));
      return { items, complete: false };
    };
    const got = await recentChanges(list, undefined, now);
    expect(got.more).toBe(true);
    expect(calls).toBe(auditPages);
    expect(got.seen.admin).toBe(2 * auditPages);
  });
});
