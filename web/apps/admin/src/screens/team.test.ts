// The web admin's team and content helpers: who may act on a member, what a held change answered, what
// leaving revokes, the invite page's token and ways, quorum progress, a personal connection's policy access, the
// members change that widens, the data rules view and the audit's scope.
import fc from "fast-check";
import { describe, expect, it } from "vitest";

import type { Api, Schemas } from "@kelso/sdk-ts";

import { askedAs, quorumOf, pendingText } from "./approvals";
import { auditScope, isRedacted } from "./audit";
import { internalTitle, isRelease } from "./content";
import { dataRulesOf, locksOf } from "./data-rules";
import { customTtl, durationText, inviteState, lifetimeChoices } from "./invites";
import { tokenFromFragment, waysFor, webAddress } from "./invite-accept";
import { policyAccess } from "./connection-policy";
import { droppedOnSave, membersWiden } from "./members";
import { bodyOf, rulesLine } from "./workspace-agents";
import { allConnections } from "../lib/connection-names";
import { allUsers, heldOf, isManager, leaveConsequences, restWhileDisabled, roleActions } from "./users";
import { confirmWords, methodOf } from "../lib/confirm-words";

type User = Schemas["TeamUser"];
type Approval = Schemas["Approval"];

const owner = { principal: "usr_owner", roles: ["owner"] };
const admin = { principal: "usr_admin", roles: ["admin"] };
const member = { principal: "usr_member", roles: ["member"] };
const user = (u: Partial<User> & Pick<User, "id">): User => ({ display_name: "X", status: "active", roles: ["member"], created_at: "2026-12-01T00:00:00Z", ...u });

describe("who may act on a member", () => {
  it("a member's session gets no admin action on anyone", () => {
    expect(isManager(member)).toBe(false);
    for (const t of [user({ id: "usr_a" }), user({ id: "usr_b", roles: ["owner"] }), user({ id: "usr_member" })]) {
      const a = roleActions(member, t);
      expect(a.grant).toEqual([]);
      expect(a.revoke).toEqual([]);
      expect(a.disable || a.enable || a.remove || a.takeOwner).toBe(false);
    }
  });

  it("an admin can't change an owner, and offers owner only as an owner", () => {
    const o = user({ id: "usr_o", roles: ["owner"] });
    const a = roleActions(admin, o);
    expect(a.grant).toEqual([]);
    expect(a.revoke).toEqual([]);
    expect(a.disable || a.remove).toBe(false);
    const target = user({ id: "usr_t", roles: ["admin"] });
    expect(roleActions(admin, target).grant).not.toContain("owner");
    expect(roleActions(owner, target).grant).toContain("owner");
    // Owner is offered to admins only.
    expect(roleActions(owner, user({ id: "usr_m" })).grant).not.toContain("owner");
  });

  it("a manager's own row: self-grants below owner, no disable or remove (that is leaving), taking an offered owner", () => {
    const self = user({ id: "usr_admin", roles: ["admin"] });
    const a = roleActions(admin, self);
    expect(a.grant.sort()).toEqual(["approver", "auditor"]);
    expect(a.disable || a.remove).toBe(false);
    expect(a.takeOwner).toBe(true);
    expect(roleActions(owner, user({ id: "usr_owner", roles: ["owner"] })).takeOwner).toBe(false);
  });

  it("a left member has no actions; a disabled one can be enabled", () => {
    const left = roleActions(owner, user({ id: "usr_l", status: "left" }));
    expect([...left.grant, ...left.revoke]).toEqual([]);
    expect(left.enable || left.disable || left.remove).toBe(false);
    const off = roleActions(owner, user({ id: "usr_d", status: "disabled" }));
    expect(off.enable).toBe(true);
    expect(off.disable).toBe(false);
  });

  it("never offers a role the member holds, or takes one they don't", () => {
    fc.assert(
      fc.property(fc.subarray(["owner", "admin", "approver", "member", "auditor"]), fc.subarray(["owner", "admin", "approver", "member", "auditor"], { minLength: 1 }), (mine, theirs) => {
        const a = roleActions({ principal: "usr_v", roles: mine }, user({ id: "usr_t", roles: theirs }));
        expect(a.grant.some((r) => theirs.includes(r))).toBe(false);
        expect(a.revoke.every((r) => theirs.includes(r))).toBe(true);
        if (!mine.includes("owner") && !mine.includes("admin")) expect([...a.grant, ...a.revoke]).toEqual([]);
      }),
    );
  });
});

describe("a held change", () => {
  it("a 202 answers the approval; a 204 answers nothing", () => {
    const apr = { id: "apr_x", op: "kelso.team.member@1", status: "pending" } as Approval;
    expect(heldOf(apr)?.id).toBe("apr_x");
    expect(heldOf(undefined)).toBeUndefined();
    expect(heldOf({ two_person: "on" })).toBeUndefined();
    expect(heldOf(user({ id: "usr_x" }))).toBeUndefined();
  });
});

describe("the leave dialog", () => {
  const personal = [{ id: "con_p", label: "my-mail", connector: "google" }];
  it("names the personal connections, their services, the tokens, watches and approvals", () => {
    const lines = leaveConsequences({ who: "you", personal, devices: 2, watches: 3 });
    const all = lines.join("\n");
    expect(all).toMatch(/my-mail/);
    expect(all).toMatch(/Google/);
    expect(all).toMatch(/2 signed-in CLIs and agents/);
    expect(all).toMatch(/3 watches/);
    expect(all).toMatch(/pending approvals/i);
    expect(all).toMatch(/revoke/i);
  });
  const leaving = (agents: number) => ({ shared_theirs: [], shared_unknown: [], agents: Array.from({ length: agents }, (_, i) => ({ id: `agt_${i}`, name: `bot-${i}` })), apps: [], personal: [], watches: 4, watches_active: 0, drafts: 0, requests: 0, invites: 0 });
  it("says nothing of what there is none of, and counts the agents after the tenth", () => {
    const all = leaveConsequences({ who: "Bob", personal, leaving: leaving(12) }).join("\n");
    expect(all).toMatch(/bot-9 \(never used\) and 2 more/);
    expect(all).toMatch(/4 watches/);
    expect(all).not.toMatch(/Apps they let in|Drafts kelso keeps|Requests of theirs|Open invites/);
    // Paused watches go with a removal, and disabling changes nothing for them.
    expect(restWhileDisabled(leaving(0))).not.toMatch(/watch/i);
    expect(leaveConsequences({ who: "Bob", personal, leaving: { ...leaving(0), watches: 0 } }).join("\n")).not.toMatch(/0 watches/);
  });
  it("names the workspace's agents that go on without their person to ask, and who can name another", () => {
    const l = { ...leaving(0), asked_about: [{ id: "agt_w", name: "nightly" }] };
    expect(leaveConsequences({ who: "Bob", personal, leaving: l }).join("\n")).toMatch(/ask about nightly, which belongs to the workspace and goes on\. Name somebody else/);
    expect(leaveConsequences({ who: "you", personal, leaving: l }).join("\n")).toMatch(/An owner or admin can name somebody else/);
    expect(restWhileDisabled(l)).toMatch(/nightly, which belongs to the workspace and goes on/);
  });
  it("without personal connections says so", () => {
    expect(leaveConsequences({ who: "Bob", personal: [] }).join("\n")).toMatch(/no personal connections/);
    // Not known yet (loading, or the list failed): never "no personal connections".
    const unknown = leaveConsequences({ who: "Bob", personal: undefined }).join("\n");
    expect(unknown).not.toMatch(/no personal connections/);
    expect(unknown).toMatch(/personal connections, if any, are disabled/);
  });
});

describe("the invite page", () => {
  const tok = "kelso_inv_inv_abcdefghijklmnopqrstuvwxyz_" + "s9Z".repeat(14) + "q";
  it("reads the token from the fragment only, in its shape", () => {
    expect(tokenFromFragment("#" + tok)).toBe(tok);
    expect(tokenFromFragment("")).toBeUndefined();
    expect(tokenFromFragment("#")).toBeUndefined();
    expect(tokenFromFragment("#kelso_inv_")).toBeUndefined();
    expect(tokenFromFragment("#" + tok + "<script>")).toBeUndefined();
    expect(tokenFromFragment("#" + "kelso_inv_" + "a".repeat(200))).toBeUndefined();
    // The secret is 43 base62 characters; the id is inv_ and 26 base32 characters.
    expect(tokenFromFragment("#" + tok.slice(0, -1))).toBeUndefined();
    expect(tokenFromFragment("#" + tok.replace("inv_abc", "inv_ABC"))).toBeUndefined();
  });
  it("never throws on any fragment", () => {
    fc.assert(fc.property(fc.string(), (s) => void tokenFromFragment(s)));
  });
  it("a workspace that confirms at its provider offers only the provider way", () => {
    expect(waysFor({ workspace: "Acme", role: "member", expires_at: "x", idp_required: true })).toEqual(["provider"]);
    expect(waysFor({ workspace: "Acme", role: "member", expires_at: "x" })).toEqual(["account", "register", "provider"]);
  });
});

describe("invites", () => {
  const base = { id: "inv_a", role: "member", created_by: "usr_o", created_at: "2026-12-01T00:00:00Z", expires_at: "2026-12-08T00:00:00Z" };
  it("open, accepted, revoked or expired", () => {
    const now = Date.parse("2026-12-02T00:00:00Z");
    expect(inviteState(base, now)).toBe("open");
    expect(inviteState({ ...base, accepted_at: "2026-12-01T01:00:00Z" }, now)).toBe("accepted");
    expect(inviteState({ ...base, revoked_at: "2026-12-01T01:00:00Z" }, now)).toBe("revoked");
    expect(inviteState(base, Date.parse("2026-12-09T00:00:00Z"))).toBe("expired");
  });
});

describe("why a request asks", () => {
  it("names the covered action and the rule", () => {
    expect(askedAs({ rules: ["ask-messages"], decided_as: ["slack.message.list"] })).toBe("This counts as slack.message.list too. Asked by: ask-messages");
  });
});

describe("quorum progress", () => {
  const a = (x: Partial<Approval>): Approval => ({ id: "apr_q", call: "c", requester: { root: "usr_r", leaf: "usr_r", chain: ["usr_r"] }, connection: "con_x", target: "con_x", op: "x@1", tier: "op", effects: [], critical: false, summary: "s", status: "pending", created_at: "t", expires_at: "t", ...x });
  it("counts distinct approving users against the quorum", () => {
    expect(quorumOf(a({ quorum: 2, decisions: [{ by: "usr_a", verdict: "approve", at: "t" }] }))).toEqual({ have: 1, need: 2, text: "1 of 2" });
    // The same user twice counts once.
    expect(quorumOf(a({ quorum: 2, decisions: [{ by: "usr_a", verdict: "approve", at: "t" }, { by: "usr_a", verdict: "approve", at: "t" }] }))?.text).toBe("1 of 2");
    expect(quorumOf(a({ quorum: 3 }))?.text).toBe("0 of 3");
    expect(quorumOf(a({ quorum: 1 }))).toBeNull();
    expect(quorumOf(a({}))).toBeNull();
  });
  it("says why a request still waits", () => {
    expect(pendingText("second_person_required")).toMatch(/second owner or admin/);
    expect(pendingText("quorum_incomplete")).toMatch(/more approvals/);
    // ADR-0027 §7: a floor action in upstream mode needs the passkey half, and nobody who may decide has a passkey.
    expect(pendingText("floor_passkey_required")).toMatch(/identity provider and a passkey/);
    expect(pendingText("passkey_required")).toMatch(/needs a passkey/);
    expect(pendingText("floor_passkey_required")).toMatch(/nobody who may decide it has a passkey yet/);
    expect(pendingText("floor_passkey_required")).not.toMatch(/agent/);
    expect(pendingText(undefined)).toBeUndefined();
  });
});

describe("content", () => {
  it("names the internal ops", () => {
    expect(internalTitle("kelso.content.release@1")).toBe("Release a withheld value");
    expect(internalTitle("kelso.team.member@1")).toBe("Change a member");
    expect(internalTitle("kelso.settings.team@1")).toBe("Change the team settings");
    expect(internalTitle("kelso.settings.limits@1")).toBe("Raise the workspace's approval limits");
    expect(internalTitle("kelso.settings.access@1")).toBe("Change how long agents, apps and devices keep their access");
    expect(internalTitle("kelso.policy.activate@1")).toBe("Activate a policy version");
    expect(internalTitle("github.issue.comment@1")).toBeUndefined();
    expect(isRelease({ op: "kelso.content.release@1" })).toBe(true);
    expect(isRelease({ op: "github.issue.comment@1", action: "release" })).toBe(true);
    expect(isRelease({ op: "github.issue.comment@1", action: "call" })).toBe(false);
  });

  it("lists the active data rules and locks, without regexes' matches", () => {
    const doc = {
      masking: {
        rules: [
          { name: "drop-newsletters", match: { connection: "inbox", from: ["*@news.example"] }, action: "drop", unit: "item" },
          { name: "withhold-iban", match: { detector: { name: "iban" } }, action: "withhold", ttl: "720h" },
        ],
        locks: [{ connection: "inbox", never_pass: ["otp", "auth_link"] }],
      },
    };
    const rules = dataRulesOf(doc);
    expect(rules.map((r) => r.name)).toEqual(["drop-newsletters", "withhold-iban"]);
    expect(rules[0]).toMatchObject({ where: "inbox", action: "drop", unit: "item" });
    expect(rules[0]!.match).toContain("from *@news.example");
    expect(rules[1]).toMatchObject({ where: "every connection", action: "withhold" });
    expect(rules[1]!.match).toContain("detector iban");
    expect(locksOf(doc)).toEqual([{ connection: "inbox", scope: "", never: ["otp", "auth_link"] }]);
    expect(dataRulesOf({})).toEqual([]);
    expect(dataRulesOf({ masking: { rules: "x" } })).toEqual([]);
  });
});

describe("a personal connection's policy page", () => {
  const con = { scope: "personal", owner: "usr_member" } as const;
  it("the owner edits; an admin sees metadata only; a shared connection follows the workspace", () => {
    expect(policyAccess(member, con)).toBe("owner");
    expect(policyAccess(admin, con)).toBe("metadata");
    expect(policyAccess(owner, con)).toBe("metadata");
    expect(policyAccess(admin, { scope: "shared" })).toBe("shared");
  });
});

describe("connection members", () => {
  it("widens when it adds a user or opens to everyone", () => {
    expect(membersWiden({ everyone: true, users: [] }, { everyone: false, users: ["usr_a"] })).toBe(false);
    expect(membersWiden({ everyone: false, users: ["usr_a"] }, { everyone: true, users: [] })).toBe(true);
    expect(membersWiden({ everyone: false, users: ["usr_a"] }, { everyone: false, users: ["usr_a", "usr_b"] })).toBe(true);
    expect(membersWiden({ everyone: false, users: ["usr_a", "usr_b"] }, { everyone: false, users: ["usr_b"] })).toBe(false);
    // An agent of the workspace counts as a person does.
    expect(membersWiden({ everyone: false, users: ["usr_a"] }, { everyone: false, users: ["usr_a"], agents: ["agt_a"] })).toBe(true);
    expect(membersWiden({ everyone: false, users: ["usr_a"], agents: ["agt_a"] }, { everyone: false, users: ["usr_a"], agents: [] })).toBe(false);
  });
});

describe("the audit's scope", () => {
  it("members see their own calls; admins and auditors see every entry, personal ones as metadata", () => {
    expect(auditScope(member)).toBe("own");
    expect(auditScope(admin)).toBe("all");
    expect(auditScope({ principal: "usr_x", roles: ["auditor"] })).toBe("all");
    expect(isRedacted({ redacted: true })).toBe(true);
    expect(isRedacted({ redacted: "yes" })).toBe(false);
    expect(isRedacted(undefined)).toBe(false);
  });
});

describe("the confirmation method's words", () => {
  it("say passkey in passkey mode, and the identity provider in upstream mode", () => {
    expect(methodOf(null)).toBe("passkey");
    expect(methodOf({ confirmation_method: "passkey" })).toBe("passkey");
    expect(methodOf({ confirmation_method: "upstream" })).toBe("upstream");
    expect(methodOf(undefined)).toBe("passkey");
    const p = confirmWords.passkey;
    const u = confirmWords.upstream;
    expect(p.button("Remove")).toBe("Remove with passkey");
    expect(u.button("Remove")).not.toMatch(/passkey/i);
    expect(u.button("Remove")).toMatch(/identity provider/);
    for (const w of [u.asks, u.waiting, u.decider, u.own, u.signs, u.once]) expect(w).not.toMatch(/passkey/i);
    for (const w of [p.asks, p.waiting, p.decider, p.own, p.signs, p.once]) expect(w).toMatch(/passkey/);
  });
});

describe("lists read whole", () => {
  // Three pages: the dialogs list every personal connection, not the first page's.
  const pages = <T,>(items: T[][]) => {
    const asked: (string | undefined)[] = [];
    const list = (q: { cursor?: string } = {}) => {
      asked.push(q.cursor);
      const i = q.cursor ? Number(q.cursor) : 0;
      return Promise.resolve({ items: items[i]!, complete: i === items.length - 1, ...(i < items.length - 1 ? { next: String(i + 1) } : {}) });
    };
    return { list, asked };
  };
  it("reads every page of the connections", async () => {
    const p = pages([[{ id: "con_a" }], [{ id: "con_b" }], [{ id: "con_c" }]]);
    const got = await allConnections({ listConnections: p.list } as unknown as Api);
    expect(got.map((c) => c.id)).toEqual(["con_a", "con_b", "con_c"]);
    expect(p.asked).toEqual([undefined, "1", "2"]);
  });
  it("reads every page of the members", async () => {
    const p = pages([[user({ id: "usr_a" })], [user({ id: "usr_b" })]]);
    const got = await allUsers({ listUsers: p.list } as unknown as Api);
    expect(got.map((u) => u.id)).toEqual(["usr_a", "usr_b"]);
  });
});

describe("invite lifetimes", () => {
  it("says a lifetime in words", () => {
    expect(durationText(7 * 86400)).toBe("7 days");
    expect(durationText(86400)).toBe("1 day");
    expect(durationText(3 * 3600)).toBe("3 hours");
    expect(durationText(90 * 60)).toBe("90 minutes");
    expect(durationText(36 * 3600)).toBe("36 hours");
  });
  it("offers the presets shorter than the workspace's lifetime, and a custom value", () => {
    expect(lifetimeChoices(7 * 86400).map((c) => c.label)).toEqual(["Workspace lifetime (7 days)", "1 day", "1 hour", "Custom…"]);
    expect(lifetimeChoices(2 * 3600).map((c) => c.label)).toEqual(["Workspace lifetime (2 hours)", "1 hour", "Custom…"]);
    expect(lifetimeChoices(3600).map((c) => c.label)).toEqual(["Workspace lifetime (1 hour)", "Custom…"]);
  });
  it("checks a custom lifetime against the workspace's", () => {
    expect(customTtl("3", "days", 7 * 86400)).toEqual({ ttl: 3 * 86400 });
    expect(customTtl("90", "minutes", 7 * 86400)).toEqual({ ttl: 5400 });
    expect(customTtl("8", "days", 7 * 86400)).toEqual({ error: "At most the workspace's invite lifetime, 7 days." });
    expect(customTtl("0", "minutes", 7 * 86400)).toEqual({ error: "At least 1 minute." });
    expect(customTtl("1.5", "hours", 7 * 86400)).toEqual({ error: "A whole number." });
    expect(customTtl("", "hours", 7 * 86400)).toEqual({ error: "A whole number." });
    // Without a maximum (the settings unread), only the minimum.
    expect(customTtl("30", "days", undefined)).toEqual({ ttl: 30 * 86400 });
  });
});

describe("the invite page's provider address", () => {
  it("is https, or http on this machine only", () => {
    expect(webAddress("https://idp.example/authorize?x=1")).toBe("https://idp.example/authorize?x=1");
    expect(webAddress("http://localhost:8080/a")).toBe("http://localhost:8080/a");
    expect(webAddress("http://127.0.0.1/a")).toBe("http://127.0.0.1/a");
    expect(webAddress("http://[::1]:9/a")).toBe("http://[::1]:9/a");
    expect(webAddress("http://idp.example/authorize")).toBeUndefined();
    expect(webAddress("javascript:alert(1)")).toBeUndefined();
    expect(webAddress("not a url")).toBeUndefined();
  });
});

describe("agents of the workspace", () => {
  it("sends a limit only for a connection that is chosen, and none with every shared one", () => {
    expect(bodyOf({ every: false, ids: ["con_a", "con_b"], readOnly: ["con_b", "con_c"] })).toEqual({ connections: ["con_a", "con_b"], may: { con_b: ["read"] } });
    expect(bodyOf({ every: false, ids: ["con_a"], readOnly: [] })).toEqual({ connections: ["con_a"] });
    expect(bodyOf({ every: true, ids: ["con_a"], readOnly: ["con_a"] })).toEqual({ every_shared: true });
  });
  it("says what a rule about roles does to them", () => {
    expect(rulesLine({ rule: "no-merge", outcome: "deny", data: false, connections: ["a", "b"], agents: ["nightly"] })).toBe("no-merge (refuses) on a, b, for nightly");
    expect(rulesLine({ rule: "hide", outcome: "mask", data: true, connections: ["a"], agents: [] })).toBe("hide (a rule about data: mask) on a");
  });
});

describe("the members form", () => {
  it("names the chosen people a save takes off because they aren't active", () => {
    const all = [user({ id: "usr_a", display_name: "Ann" }), user({ id: "usr_b", display_name: "Ben", status: "disabled" }), user({ id: "usr_c", display_name: "Cy", status: "left" })];
    expect(droppedOnSave({ everyone: false, users: ["usr_a", "usr_b", "usr_c", "usr_gone"] }, all).map((u) => u.name)).toEqual(["Ben", "Cy", "usr_gone"]);
    expect(droppedOnSave({ everyone: true, users: [] }, all)).toEqual([]);
  });
});
