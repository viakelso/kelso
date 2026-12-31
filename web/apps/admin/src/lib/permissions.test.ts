import { describe, expect, it } from "vitest";

import { actionChanges, applyShortcut, categoryChanges, fourOf, langOf, normalise, type Preview, resetService, same, sendAsYouOf, setCategory, setOverride, setReviewer, setSendAsYou, setSteering, setTouch, settingChanges, type Settings, shortcutOf, stepUpLines, text } from "./permissions";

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
      { service: "work-github", connector: "github", label: "Comment on issues", ops: ["github.issue.comment.create"], from: "ask", to: "allow" },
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
      { label: "Outward", value: "Ask me → Allowed" },
      { label: "Risky actions", value: "Ask me → Allowed" },
      { label: "Will run without asking", value: "Comment on issues (work-github)" },
      { label: "Send as you", value: "Ask me → Allowed" }, // full access means full (30 Send as you)
      { label: "Full access", value: t.fullAccess },
      { label: "Still stopped", value: `${t.fullAccessStill} ${t.fullAccessHeld}` },
      { label: "After the change", value: "Agents can do anything." },
    ]);
  });
});

describe("other settings", () => {
  it("lists steering, who confirms and risky actions in a group, each saying whether it loosens", () => {
    const t = text.en;
    const on = setSteering(base, "ask");
    expect(settingChanges(t, on, base)).toEqual([{ label: "Protection against steering", value: "Ask → Off", loosens: true }]);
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
    expect(settingChanges(t, base, setSendAsYou(base, "allow"))).toContainEqual({ label: t.sendAsYou, value: "Ask me → Allowed", loosens: true });
    expect(settingChanges(t, base, setSendAsYou(base, "deny"))).toContainEqual({ label: t.sendAsYou, value: "Ask me → Forbidden", loosens: false });
  });
});
