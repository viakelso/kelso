import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { applyFix, conditionMessage, conditionProbe, coverageRules, diffStat, docLocks, explainPrincipal, isConditionError, lineDiff, lockText, matchText, parseInput, problemsByLine, ruleGroups } from "./policy";

const doc = {
  version: 1,
  rules: [
    { id: "search-everywhere", match: { op: { id: ["github.search.*"] }, connection: { label: ["work-*"] } }, outcome: "allow" },
    { id: "no-search", match: { op: { id: ["github.search.code"] } }, outcome: "deny" },
  ],
  connections: {
    "work-github": { shortcut: "approve-writes", rules: [{ id: "board-labels", match: { op: { id: ["github.issue.label.add"] }, principal: { app: ["app_x"] } }, outcome: "allow" }] },
    "home-github": {},
    "lab-github": {},
  },
  permissions: { services: { "home-github": { shortcut: "read-only" }, "lab-github": { write: "ask" } } },
};

describe("lineDiff", () => {
  it("aligns the unchanged lines and marks the rest", () => {
    expect(lineDiff("a\nb\nc\n", "a\nx\nc\nd\n")).toEqual([
      { kind: "same", text: "a" },
      { kind: "del", text: "b" },
      { kind: "add", text: "x" },
      { kind: "same", text: "c" },
      { kind: "add", text: "d" },
    ]);
    expect(lineDiff("", "")).toEqual([]);
    expect(diffStat(lineDiff("a\nb", "b\nc"))).toEqual({ added: 1, removed: 1 });
  });
  it("rebuilds both sides, for any texts", () => {
    const text = fc.array(fc.constantFrom("a", "b", "c", "rules:", "  - id: x", ""), { maxLength: 30 }).map((l) => l.join("\n"));
    fc.assert(
      fc.property(text, text, (a, b) => {
        const d = lineDiff(a, b);
        const side = (keep: "add" | "del") => d.filter((l) => l.kind !== keep).map((l) => l.text);
        const lines = (s: string) => (s === "" ? [] : s.replace(/\n$/, "").split("\n"));
        expect(side("add")).toEqual(lines(a));
        expect(side("del")).toEqual(lines(b));
      }),
    );
  });
});

describe("ruleGroups", () => {
  it("lists the workspace's rules, then each connection by label", () => {
    const g = ruleGroups(doc);
    expect(g.map((x) => x.connection)).toEqual([undefined, "home-github", "lab-github", "work-github"]);
    expect(g[0]!.rules.map((r) => r.id)).toEqual(["search-everywhere", "no-search"]);
    expect(g[1]).toEqual({ connection: "home-github", shortcut: "read-only", rules: [] });
    expect(g[2]).toEqual({ connection: "lab-github", shortcut: "custom", rules: [] });
    expect(ruleGroups(undefined)).toEqual([]);
  });
  it("reads a match as one line", () => {
    expect(matchText({ op: { id: ["a", "b"] }, principal: { app: ["app_x"] } })).toBe("op.id: [a, b] · principal.app: [app_x]");
    expect(matchText({})).toBe("every call");
  });
});

describe("conditionProbe", () => {
  it("wraps a condition in one rule, quoted", () => {
    expect(conditionProbe('principal.level == "top"', "allow")).toBe('version: 1\nrules:\n  - id: condition\n    match: { tier: [op] }\n    outcome: allow\n    when: "principal.level == \\"top\\""\n');
    expect(conditionProbe("x\ny", "deny", "github.issue.get")).toContain('op: { id: ["github.issue.get"] }');
    expect(conditionProbe("x\ny", "deny")).toContain('when: "x\\ny"');
  });
});

describe("coverageRules", () => {
  it("names each rule, its outcome and what decides per call", () => {
    expect(coverageRules({ op: "o", title: "t", explicit: true, status: "conditional", rules: [{ id: "a", outcome: "allow", conditions: ["principal", "when"] }, { id: "writes", outcome: "ask", preset: true }] })).toBe(
      "a: allow, when who calls and a condition fits; writes (permission settings): ask",
    );
  });
});

describe("applyFix", () => {
  const src = "rules:\n  - { id: triage-bot-deny, match: { principal: { kind: [agent], app: [agent, triage-bot] } } }\n    outcome: allow\n";
  const line = src.split("\n")[1]!;
  it("replaces the token at the finding's position only", () => {
    const col = line.lastIndexOf("triage-bot") + 1;
    expect(applyFix(src, { line: 2, column: col, fix: { value: "triage-bot", replacement: "app_x" } })).toBe(src.replace("triage-bot]", "app_x]"));
    const agent = line.indexOf("[agent,") + 2;
    expect(applyFix(src, { line: 2, column: agent, fix: { value: "agent", replacement: "app_y" } })).toBe(src.replace("[agent,", "[app_y,"));
  });
  it("keeps quotes and handles block items and wide characters", () => {
    expect(applyFix('a: ["n"]\n', { line: 1, column: 5, fix: { value: "n", replacement: "app_x" } })).toBe('a: ["app_x"]\n');
    expect(applyFix("app:\n  - triage-bot # old\n", { line: 2, column: 5, fix: { value: "triage-bot", replacement: "app_x" } })).toBe("app:\n  - app_x # old\n");
    expect(applyFix("é: [n]\n", { line: 1, column: 5, fix: { value: "n", replacement: "app_x" } })).toBe("é: [app_x]\n");
  });
  it("refuses when the token there isn't the value", () => {
    const id = line.indexOf("triage-bot-deny") + 1;
    expect(applyFix(src, { line: 2, column: id, fix: { value: "triage-bot", replacement: "app_x" } })).toBeNull();
    expect(applyFix(src, { line: 2, fix: { value: "triage-bot", replacement: "app_x" } })).toBeNull();
    expect(applyFix(src, { line: 99, column: 1, fix: { value: "triage-bot", replacement: "app_x" } })).toBeNull();
    expect(applyFix(src, { line: 2, column: 3 })).toBeNull();
  });
});

describe("problemsByLine", () => {
  it("groups the error and the findings by line", () => {
    const m = problemsByLine({ valid: false, error: { line: 4, message: "bad" }, lint: [{ code: "never_matches", path: "p", line: 4, message: "never" }, { code: "never_matches", path: "q", message: "x" }] });
    expect(m.get(4)).toEqual(["bad", "never"]);
    expect(m.get(0)).toEqual(["x"]);
  });
});

describe("explain helpers", () => {
  it("explains as the admin unless a what-if field is set", () => {
    expect(explainPrincipal({ kind: "", level: "", app: "" })).toBeUndefined();
    expect(explainPrincipal({ kind: "agent", level: "", app: "app_triage" })).toEqual({ kind: "agent", app: "app_triage" });
    expect(explainPrincipal({ kind: "", level: "top", app: "" })).toEqual({ level: "top" });
    // An agent of the workspace comes from no app: the gateway refuses the two together.
    expect(explainPrincipal({ kind: "workspace", level: "top", app: "app_triage" })).toEqual({ of: "workspace", level: "top" });
  });
  it("reads the input as a JSON object or says why not", () => {
    expect(parseInput("  ")).toEqual({});
    expect(parseInput('{"repo":"acme/web"}')).toEqual({ input: { repo: "acme/web" } });
    expect(parseInput("[1]").error).toContain("JSON object");
    expect(parseInput("null").error).toContain("JSON object");
    expect(parseInput("{repo").error).toMatch(/^Not JSON/);
  });
});

describe("condition helpers", () => {
  it("knows a condition's error by its path", () => {
    expect(isConditionError("rules[2].when")).toBe(true);
    expect(isConditionError("connections.gh.rules[0].when")).toBe(true);
    expect(isConditionError("rules[0].match.when_x")).toBe(false);
    expect(isConditionError(undefined)).toBe(false);
  });
  it("shows a probe's error without the probe's path", () => {
    expect(conditionMessage({ path: "rules[0].when", message: "rules[0].when: does not compile: x" })).toBe("does not compile: x");
    expect(conditionMessage({ message: "does not compile: y" })).toBe("does not compile: y");
  });
  it("probes a condition in a one-rule document of its outcome, scoped to an op when given", () => {
    const p = conditionProbe('principal.level == "top"', "deny", "github.issue.create");
    expect(p).toContain("outcome: deny");
    expect(p).toContain('op: { id: ["github.issue.create"] }');
    expect(p).toContain('when: "principal.level == \\"top\\""');
  });
});

describe("docLocks", () => {
  it("lists a version's locks in plain words", () => {
    const doc = { masking: { locks: [{ connection: "google-2", never_pass: ["auth_link", "auth_mail", "otp"], scope: { mailbox: "*" } }] } };
    const locks = docLocks(doc);
    expect(locks).toEqual([{ connection: "google-2", neverPass: ["auth_link", "auth_mail", "otp"], scope: { mailbox: "*" } }]);
    expect(lockText(locks[0]!)).toBe("sign-in links, sign-in mail and one-time codes that kelso recognises are held back (mailbox: every mailbox)");
    expect(docLocks({})).toEqual([]);
    expect(docLocks({ masking: { locks: "x" } })).toEqual([]);
  });
});
