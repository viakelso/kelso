import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { actionChanges, applyShortcut, beyond, categoryChanges, fourOf, fullReach, heldBack, langOf, normalise, ownCategories, ownReach, type Preview, reachOf, resetService, same, sendAsYouOf, setCategory, setOverride, setReach, setReviewer, setSendAsYou, setSteering, setTouch, settingChanges, type Settings, shortcutOf, signedAs, stepUpLines, stillStopped, text } from "./permissions";

const base: Settings = { read: "allow", write: "allow", outward: "ask", high_risk: "ask", high_risk_touch: "each", steering: "off" };

const preview = (perms: Record<string, "allow" | "ask" | "deny" | undefined>): Preview => ({
  summary: "s",
  shortcut: "custom",
  steering: "off",
  send_as_you: { category: "send_as_you", name: "Send as you", description: "", permission: "ask" },
  widening: false,
  widening_reasons: [],
  settings: base,
  categories: [],
  services: [
    {
      connection: "work-github",
      connector: "github",
      own: false,
      shortcut: "custom",
      steering: "off",
      send_as_you: "ask",
      categories: [
        {
          category: "write",
          name: "Write",
          description: "",
          permission: "allow",
          actions: [
            { label: "Label issues", ops: ["github.issue.label.add", "github.issue.label.remove"], categories: ["write"], explicit: false, decided_by: "category", coverage: "covered", ...(perms.label ? { permission: perms.label } : {}) },
            { label: "Comment on issues", ops: ["github.issue.comment.create"], categories: ["outward"], explicit: false, decided_by: "category", coverage: "covered", ...(perms.comment ? { permission: perms.comment } : {}) },
          ],
        },
      ],
    },
  ],
});

describe("shortcuts", () => {
  it("names the shortcut four permissions and who confirms match, or custom", () => {
    expect(shortcutOf(fourOf(base), undefined)).toBe("trusted-writes");
    expect(shortcutOf(fourOf(applyShortcut(base, "approve-writes")), undefined)).toBe("approve-writes");
    const r = applyShortcut(base, "reviewer-assisted");
    expect(r.confirm_by).toEqual({ write: ["person", "reviewer"], outward: ["person", "reviewer"] });
    expect(shortcutOf(fourOf(r), r.confirm_by)).toBe("reviewer-assisted");
    // approve-writes is reviewer-assisted's four without a reviewer.
    expect(shortcutOf(fourOf(setReviewer(r, false)), undefined)).toBe("approve-writes");
    expect(shortcutOf(fourOf(setCategory(base, "write", "deny")), undefined)).toBe("custom");
    expect(fourOf(applyShortcut(base, "full-access"))).toEqual({ read: "allow", write: "allow", outward: "allow", high_risk: "allow" });
  });
  it("applies to one service, which then has its own four", () => {
    const s = applyShortcut(base, "read-only", "work-github");
    expect(fourOf(s, "work-github")).toEqual({ read: "allow", write: "deny", outward: "deny", high_risk: "deny" });
    expect(fourOf(s)).toEqual(fourOf(base));
    expect(resetService(s, "work-github").services).toBeUndefined();
  });
});

describe("how far allow reaches", () => {
  const old: Settings = { read: "allow", write: "allow", outward: "allow", high_risk: "allow" };
  it("is written out by full access and set back by any other shortcut", () => {
    const full = applyShortcut(base, "full-access");
    expect(full).toMatchObject(fullReach);
    expect(heldBack(full)).toEqual([]);
    expect(same(applyShortcut(full, "trusted-writes"), base)).toBe(true);
    // A service's other shortcut says so itself, or it would follow the workspace's.
    expect(reachOf(applyShortcut(full, "trusted-writes", "mail"), "mail")).toEqual({ marked: "own_choice", unknown: "deny", tool_definitions: "pinned", sensitive: "hold" });
  });
  it("names what settings from before hold back, and one step opens it", () => {
    expect(heldBack(old)).toEqual(["marked", "unknown", "tool_definitions", "sensitive"]);
    expect(heldBack({ ...old, unknown: "allow" })).toEqual(["marked", "tool_definitions", "sensitive"]);
    expect(heldBack(base)).toEqual([]);
    expect(heldBack(setReach(old, fullReach))).toEqual([]);
    expect(same(setReach(setReach(old, { marked: "follow" }), { marked: "own_choice" }), old)).toBe(true);
    expect(setReach(setReach(old, { marked: "follow" }, "mail"), { marked: undefined }, "mail").services).toBeUndefined();
  });
  it("is no shortcut's name while the four of one stand with a reach that isn't its own", () => {
    const left: Settings = { ...base, ...fullReach };
    const name = (s: Settings, label?: string) => shortcutOf(fourOf(s, label), s.confirm_by, sendAsYouOf(s, label), reachOf(s, label));
    expect(name(left)).toBe("custom");
    expect(beyond(left)).toEqual({ shortcut: "trusted-writes", fields: ["marked", "unknown", "tool_definitions", "sensitive"] });
    expect(beyond({ ...base, unknown: "reads" })).toEqual({ shortcut: "trusted-writes", fields: ["unknown"] });
    expect(name(old)).toBe("full-access");
    for (const s of [base, old, applyShortcut(base, "full-access"), setCategory(left, "write", "deny")]) expect(beyond(s)).toBeUndefined();
    // A service with the four of its own takes the reach of the workspace, unless a shortcut wrote its own.
    const svc: Settings = { ...left, services: { mail: { read: "allow", write: "ask", outward: "ask", high_risk: "ask" } } };
    expect(beyond(svc, "mail")?.shortcut).toBe("approve-writes");
    expect(beyond(applyShortcut(svc, "approve-writes", "mail"), "mail")).toBeUndefined();
  });
  it("names the services a change of the workspace doesn't reach", () => {
    expect([ownCategories(base), ownReach(base)]).toEqual([[], []]);
    const s = setReach(setSendAsYou(applyShortcut(applyShortcut(base, "full-access", "work-github"), "read-only", "alpha"), "deny", "chat"), { unknown: "reads" }, "mail");
    expect(ownCategories(s)).toEqual(["alpha", "chat", "work-github"]);
    expect(ownReach(s)).toEqual(["alpha", "mail", "work-github"]);
    expect(ownCategories(setSteering(base, "ask", "mail"))).toEqual([]);
    expect(text.en.notReached(["github", "slack"])).toBe("A change here doesn't reach github and slack where they have their own values (see Per service).");
    expect(text.en.notReached(["github"])).toBe("A change here doesn't reach github where it has its own values (see Per service).");
  });
  it("names a service with its own four when the workspace's changes for it too", () => {
    const own: Settings = { ...base, services: { mail: { read: "allow", write: "allow", outward: "ask", high_risk: "deny" }, chat: { outward: "deny" } } };
    const lines = settingChanges(text.en, own, setReach(own, { unknown: "allow" }));
    expect(lines.map((x) => [x.label, x.loosens])).toEqual([["Requests kelso doesn't recognise", true], ["mail · Requests kelso doesn't recognise", true]]);
  });
});

describe("drafts", () => {
  it("compares equal whatever the defaults written out", () => {
    expect(same(base, { read: "allow", write: "allow", outward: "ask", high_risk: "ask" })).toBe(true);
    expect(same(base, setSteering(base, "ask"))).toBe(false);
    expect(same(base, setTouch(base, "group"))).toBe(false);
    expect(same(base, setTouch(setTouch(base, "group"), "each"))).toBe(true);
  });
  it("sets and drops per-action overrides without categories, and empty entries go", () => {
    const s = setOverride(base, "work-github", ["github.issue.label.add", "github.issue.label.remove"], "deny");
    expect(s.services?.["work-github"]?.ops).toEqual({ "github.issue.label.add": { permission: "deny" }, "github.issue.label.remove": { permission: "deny" } });
    expect(setOverride(s, "work-github", ["github.issue.label.add", "github.issue.label.remove"], undefined).services).toBeUndefined();
    expect(normalise(setCategory(setCategory(base, "write", "ask", "x"), "write", undefined, "x")).services).toBeUndefined();
    expect(setSteering(setSteering(base, "ask", "x"), undefined, "x").services).toBeUndefined();
  });
});

describe("what changes", () => {
  it("lists actions whose permission moves, ops of one action together", () => {
    expect(actionChanges(preview({ label: "allow", comment: "ask" }), preview({ label: "allow", comment: "allow" }))).toEqual([
      { service: "github@work-github", connector: "github", label: "Comment on issues", ops: ["github.issue.comment.create"], from: "ask", to: "allow" },
    ]);
    expect(actionChanges(preview({ label: "allow" }), preview({ label: "deny" }))[0]).toMatchObject({ label: "Label issues", ops: ["github.issue.label.add", "github.issue.label.remove"], to: "deny" });
    expect(actionChanges(preview({ comment: "ask" }), preview({ comment: undefined }))[0]).toMatchObject({ from: "ask", to: undefined });
  });
  it("lists an action that becomes stricter only through what it covers", () => {
    const after = preview({ comment: "allow" });
    Object.assign(after.services[0]!.categories[0]!.actions![1]!, { effective: "deny", decided_as: ["github.issue.create"] });
    expect(actionChanges(preview({ comment: "allow" }), after)).toMatchObject([{ label: "Comment on issues", from: "allow", to: "deny" }]);
  });
  it("lists category changes, a service's only where it has its own value", () => {
    const after = setCategory(setCategory(applyShortcut(base, "full-access"), "outward", "deny", "mail"), "write", undefined, "mail");
    expect(categoryChanges(base, after)).toEqual([
      { category: "outward", from: "ask", to: "allow" },
      { category: "high_risk", from: "ask", to: "allow" },
      { service: "mail", category: "outward", from: "ask", to: "deny" },
    ]);
  });
  it("words the step-up: categories, actions, the full-access warning and the summary", () => {
    const t = text.en;
    const after = applyShortcut(base, "full-access");
    const lines = stepUpLines(t, { high_risk: "Risky actions", outward: "Outward" }, base, after, actionChanges(preview({ comment: "ask" }), preview({ comment: "allow" })), "Agents can do anything.");
    expect(lines).toEqual([
      { label: "Outward", value: "Ask me → Allowed", signs: signedAs.outward },
      { label: "Risky actions", value: "Ask me → Allowed", signs: signedAs.high_risk },
      { label: "Will run without asking", value: "Comment on issues (github@work-github)" },
      { label: "Send as you", value: "Ask me → Allowed", signs: signedAs.send_as_you }, // full access means full (30 Send as you)
      { label: "Far-reaching actions", value: "Need your choice → Follow their category", signs: signedAs.marked },
      { label: "Requests kelso doesn't recognise", value: "Refused → Follow the categories", signs: signedAs.unknown },
      { label: "A service's own tools", value: "Only the version you reviewed → Any version, reviewed or not", signs: signedAs.tool_definitions },
      { label: "Sign-in codes, links and keys", value: "Held back → Reach the agent, marked", signs: signedAs.sensitive },
      { label: "Full access", value: t.fullAccess },
      { label: "Still stopped", value: t.fullAccessStill },
    ]);
    // The warning says what the summary does, unless a service has settings of its own, which only the summary mentions.
    const own = setCategory(after, "outward", "deny", "mail");
    expect(stepUpLines(t, {}, base, own, [], "1 service has its own settings.").at(-1)).toEqual({ label: "After the change", value: "1 service has its own settings." });
  });
});

describe("other settings", () => {
  it("lists steering, who confirms and risky actions in a group, each saying whether it loosens", () => {
    const t = text.en;
    const on = setSteering(base, "ask");
    expect(settingChanges(t, on, base)).toEqual([{ label: "Protection against steering", value: "Ask → Off", loosens: true, of: "steering" }]);
    expect(settingChanges(t, base, setTouch(setReviewer(base, true), "group"))).toEqual([
      { label: t.whoConfirms, value: "Only me → Me or a reviewer agent", loosens: true },
      { label: t.touch, value: "One touch each → Can be approved together", loosens: true },
    ]);
    const svc = setSteering(applyShortcut(on, "reviewer-assisted", "mail"), "off", "mail");
    expect(settingChanges(t, on, svc)).toEqual([
      { label: "mail · Protection against steering", value: "Ask → Off", loosens: true },
      { label: `mail · ${t.whoConfirms}`, value: "Only me → Me or a reviewer agent", loosens: true },
    ]);
    expect(stepUpLines(t, {}, on, svc, [], "")).toEqual(expect.arrayContaining([{ label: "mail · Protection against steering", value: "Ask → Off" }]));
  });
});

describe("langOf", () => {
  it("takes the first language kelso ships", () => {
    expect(langOf(["en-GB", "de"])).toBe("en");
    expect(langOf(["fr"])).toBe("en");
    expect(langOf([])).toBe("en");
  });
  it("gives English to a browser asking for a locale kelso doesn't ship", () => {
    expect(langOf(["ru-RU", "ru"])).toBe("en");
    expect(langOf(["de-DE", "ru", "en"])).toBe("en");
  });
});

describe("send as you", () => {
  it("follows the shortcut unless set, and a value equal to it is dropped", () => {
    expect(sendAsYouOf(base)).toBe("ask");
    const full = applyShortcut(base, "full-access");
    expect(sendAsYouOf(full)).toBe("allow");
    expect(sendAsYouOf(applyShortcut(base, "read-only"))).toBe("deny");
    expect(setSendAsYou(full, "allow").send_as_you).toBeUndefined();
    const asked = setSendAsYou(full, "ask");
    expect(asked.send_as_you).toBe("ask");
    expect(shortcutOf(fourOf(asked), asked.confirm_by, sendAsYouOf(asked))).toBe("custom");
    expect(shortcutOf(fourOf(full), full.confirm_by, sendAsYouOf(full))).toBe("full-access");
    // Picking a shortcut sets it again.
    expect(applyShortcut(asked, "full-access").send_as_you).toBeUndefined();
  });
  it("resolves a service's own value, its own four, or the workspace's", () => {
    const s: Settings = { ...base, send_as_you: "deny", services: { slack: { send_as_you: "allow" }, chat: { read: "allow", write: "allow", outward: "allow", high_risk: "allow" }, mail: { outward: "allow" } } };
    expect(sendAsYouOf(s, "slack")).toBe("allow");
    expect(sendAsYouOf(s, "chat")).toBe("allow");
    expect(sendAsYouOf(s, "mail")).toBe("deny");
    expect(setSendAsYou(s, undefined, "slack").services?.slack).toBeUndefined();
  });
  it("lists a change and whether it loosens", () => {
    const t = text.en;
    expect(settingChanges(t, base, setSendAsYou(base, "allow"))).toContainEqual({ label: t.sendAsYou, value: "Ask me → Allowed", loosens: true, of: "send_as_you" });
    expect(settingChanges(t, base, setSendAsYou(base, "deny"))).toContainEqual({ label: t.sendAsYou, value: "Ask me → Forbidden", loosens: false, of: "send_as_you" });
  });
});

it("the confirmation names every changed action instead of counting the ones left out", () => {
  const before = { shortcut: "read-only" } as Settings;
  const after = { shortcut: "full-access" } as Settings;
  const changes = Array.from({ length: 10 }, (_, i) => ({ ops: [`example.action${i}`], label: `Action ${i}`, service: "work", from: "deny", to: "allow" })) as Parameters<typeof stepUpLines>[4];
  const shown = stepUpLines(text.en, {}, before, after, changes, "").map((l) => l.value).join("\n");
  for (const action of changes) expect(shown).toContain(action.label);
});

describe("the confirmation beside the gateway's details", () => {
  it("names a loosening with the words the gateway begins its detail with", () => {
    const go = readFileSync(new URL("../../../../../gateway/internal/policy/looseningtext_test.go", import.meta.url), "utf8");
    for (const words of Object.values(signedAs)) expect(go).toContain(words);
  });
  it("says nothing of the gateway's where a change is stricter or one service's own", () => {
    const stricter = setSendAsYou(setCategory(base, "write", "deny"), "deny");
    expect(stepUpLines(text.en, {}, base, stricter, [], "").some((l) => l.signs)).toBe(false);
    const service = setCategory(base, "high_risk", "allow", "mail");
    expect(stepUpLines(text.en, {}, base, service, [], "").some((l) => l.signs)).toBe(false);
  });
  it("says of new connections only what is so on the brokers", () => {
    const t = text.en;
    const broker = (id: string, access: "read" | "read_write", status: "active" | "revoked" = "active") => ({ id, name: "", status, management_mode: "remote" as const, settings: { creation_cap: { access, ops: ["*"], raw: "deny" as const, mcp: "deny" as const, rate: { rps: 1, burst: 1, concurrency: 1 } }, max_inflight: 1 } });
    const call = (...b: NonNullable<Parameters<typeof stillStopped>[1]>) => stillStopped(t, b);
    expect(stillStopped(t, undefined)).toBe(t.fullAccessStill);
    expect(call()).toBe(t.fullAccessStill);
    expect(call(broker("brk_a", "read_write"), broker("brk_b", "read", "revoked"))).toBe("A broker's own limits still hold.");
    expect(call(broker("brk_a", "read_write"), broker("brk_b", "read"))).toBe("A new connection on brk_b can still only read until changes are allowed there (see Brokers).");
    expect(call({ id: "brk_c", status: "active", management_mode: "confirmed" })).toBe("A broker's own limits still hold.");
    expect(call(broker("brk_a", "read"))).toBe("A new connection can still only read until changes are allowed on its broker (see Brokers).");
    expect(call(broker("brk_a", "read_write"), { ...broker("brk_b", "read"), settings: undefined })).toBe(t.fullAccessStill);
    // An offline broker reports no mode: it may be one whose owner confirms each connection, whatever its old settings say.
    expect(call({ ...broker("brk_a", "read"), management_mode: undefined })).toBe(t.fullAccessStill);
    expect(call(broker("brk_a", "read_write"), { ...broker("brk_b", "read"), management_mode: undefined })).toBe(t.fullAccessStill);
  });
});
