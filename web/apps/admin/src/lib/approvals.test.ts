import { describe, expect, it } from "vitest";

import type { Schemas } from "@kelso/sdk-ts";

import { batchHref, excludedText, filterOf, groupable, groupsOf, labels, listQuery, maxBatch, merge, noFilter, principalKind, queryOf, riskWhy, targets } from "./approvals";

type Approval = Schemas["Approval"];
const t0 = Date.parse("2026-12-01T10:00:00Z");
const ap = (id: string, over: Partial<Approval> = {}): Approval =>
  ({
    id,
    status: "pending",
    can_decide: true,
    connection: "con_one",
    op: "github.issue.comment@1",
    created_at: new Date(t0).toISOString(),
    expires_at: new Date(t0 + 3600_000).toISOString(),
    effects: [],
    ...over,
  }) as Approval;

describe("groups", () => {
  it("groups only pending, decidable requests without a single_reason", () => {
    expect(groupable(ap("a"))).toBe(true);
    expect(groupable(ap("a", { single_reason: "high_risk" }))).toBe(false);
    expect(groupable(ap("a", { can_decide: false }))).toBe(false);
    expect(groupable(ap("a", { status: "denied" }))).toBe(false);
  });
  it("groups by the gateway's group, largest first, and lists the single ones apart", () => {
    const g = (key: string, action: string) => ({ group: { key, connection: "con_one", connection_label: "work-github", action } });
    const items = [
      ap("label1", g("grp_label", "github.issue.label")),
      ap("c1", g("grp_comment", "github.issue.comment")),
      ap("merge", { ...g("grp_merge", "github.pull.merge"), single_reason: "high_risk" }),
      ap("c2", g("grp_comment", "github.issue.comment")),
      ap("other", { can_decide: false }),
      ap("nogroup", { op: "github.issue.lock@2" }),
    ];
    const { groups, single } = groupsOf(items);
    expect(groups.map((x) => [x.key, x.items.map((a) => a.id)])).toEqual([
      ["grp_comment", ["c1", "c2"]],
      ["grp_label", ["label1"]],
      ["con_one\u0000github.issue.lock", ["nogroup"]],
    ]);
    expect(groups[0]!.account).toBe("work-github");
    expect(groups[0]!.action).toBe("github.issue.comment");
    expect(single.map((a) => a.id)).toEqual(["merge"]);
  });
  it("links at most maxBatch requests and says how many there were", () => {
    expect(batchHref(["a", "b"])).toBe("/approvals/batch?ids=a,b");
    const many = Array.from({ length: maxBatch + 40 }, (_, i) => `apr_${i}`);
    const q = new URLSearchParams(batchHref(many).split("?")[1]);
    expect(q.get("ids")!.split(",")).toHaveLength(maxBatch);
    expect(q.get("of")).toBe(String(maxBatch + 40));
  });
});

describe("merge", () => {
  it("keeps shown approvals in place, drops decided ones and holds arrivals", () => {
    const shown = [ap("a"), ap("b"), ap("c")];
    const fresh = [ap("new"), ap("c", { summary: "changed" }), ap("a"), ap("b", { status: "approved" })];
    const m = merge(shown, fresh);
    expect(m.list.map((a) => a.id)).toEqual(["a", "c"]);
    expect(m.list[1]!.summary).toBe("changed");
    expect(m.gone.map((a) => a.id)).toEqual(["b"]);
    expect(m.arrived.map((a) => a.id)).toEqual(["new"]);
    expect(merge(shown, []).gone).toHaveLength(3);
  });
});

describe("history filters", () => {
  it("reads only well-formed filters from the query", () => {
    const f = filterOf(new URLSearchParams("tab=history&status=denied&connection=con_abc&op=%20github.pull.merge%20&requester=agt_x&since=2026-12-01&until=12/02/2026"));
    expect(f).toEqual({ status: "denied", connection: "con_abc", op: "github.pull.merge", requester: "agt_x", since: "2026-12-01", until: "" });
    expect(filterOf(new URLSearchParams("status=pending&connection=x"))).toEqual(noFilter);
    expect(filterOf(new URLSearchParams(queryOf(f)))).toEqual(f);
    expect(queryOf(noFilter)).toBe("tab=history");
  });
  it("turns local days into a half-open range and status into decided ones", () => {
    const q = listQuery({ ...noFilter, since: "2026-12-01", until: "2026-12-01" });
    expect(Date.parse(q.until!) - Date.parse(q.since!)).toBe(24 * 3600_000);
    expect(new Date(q.since!).getHours()).toBe(0);
    expect(q.status).not.toContain("pending");
    expect(listQuery({ ...noFilter, status: "expired" }).status).toEqual(["expired"]);
    expect("op" in listQuery(noFilter)).toBe(false);
  });
});

describe("card facts", () => {
  it("labels the floor, taint, confidentiality, hidden characters and effects, riskiest first", () => {
    const a = ap("a", { critical: true, effects: ["irreversible", "outward"], context: { taint: "high", conf_max: "private", escapes: [{ kind: "bidi", count: 1 }] } as unknown as Approval["context"] });
    expect(labels(a).map((l) => l.text)).toEqual(["a person decides", "read suspicious content", "read private data", "hidden characters", "can't be undone", "others see it"]);
    expect(labels(a)[0]!.tone).toBe("destructive");
    expect(labels(ap("b", { context: { taint: "none", conf_max: "public" } as unknown as Approval["context"] }))).toEqual([]);
  });
  it("says why a risky request needs care, and nothing for an ordinary one", () => {
    expect(riskWhy(ap("a", { effects: ["outward", "irreversible"], critical: true }))).toBe("It can't be undone.");
    expect(riskWhy(ap("a", { effects: ["destructive"], context: { taint: "base" } as unknown as Approval["context"] }))).toBe(
      "It deletes or overwrites data. The agent read content from outside just before asking: check that the targets are what you expect.",
    );
    expect(riskWhy(ap("a", { critical: true }))).toBe("Only a person can approve it.");
    expect(riskWhy(ap("a", { effects: ["security"] }))).toBe("It changes who can access what.");
    // Opening a browser changes nobody's access.
    const browser = ap("a", { op: "kelso.browser.open@1", effects: ["security"] });
    expect(riskWhy(browser)).toBe("The agent can act as whoever is signed in to websites in this browser.");
    expect(labels(browser).map((l) => l.text)).toEqual(["uses signed-in accounts"]);
    expect(riskWhy(ap("a", { effects: ["outward"] }))).toBe("");
  });
  it("says which requests approve-all leaves out and why", () => {
    expect(excludedText([])).toBe("");
    expect(excludedText([ap("m", { single_reason: "high_risk" })])).toBe("Not included: 1 risky action. It needs its own approval, below.");
    expect(excludedText([ap("m", { single_reason: "high_risk" }), ap("d", { single_reason: "taint" }), ap("x", { single_reason: "high_risk" }), ap("o", { single_reason: "not_own" })])).toBe(
      "Not included: 2 risky actions, 1 asked after the agent read outside content and 1 request of another member. Each needs its own approval, below.",
    );
  });
  it("orders targets and names principal kinds", () => {
    expect(targets(ap("a", { bind: { repo: "o/r", number: "7" } }))).toEqual([
      ["number", "7"],
      ["repo", "o/r"],
    ]);
    expect(["usr_a", "agt_a", "dev_a", "svc_a", "xyz"].map(principalKind)).toEqual(["user", "agent", "device", "service", "caller"]);
  });
});
