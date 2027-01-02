// The mock gateway's team part: users and roles, invites and the three ways to join by one, connection
// members, a personal connection's owner entry, the two-person rule's held answers, and the team approvals the
// inbox shows (a content release, a quorum of two, a held member change). It follows the gateway where the web
// admin's safety depends on it: member routes need a step-up bound to the request, an admin can't change an owner,
// the last owner can't leave, while the two-person rule holds a change that gives a role above member or takes an
// owner's or admin's standing answers 202 with the held approval, an admin reads no member's personal policy entry, and
// the invite token travels in bodies only. Not shipped: the build includes only src/.

import { b64url, type Schemas } from "@kelso/sdk-ts";

import { stepUpCheck, type StepUpWorld } from "./apps";
import { MockError, mockWorkspace, verifyDPoP } from "./verify";

type S = Schemas;

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const b32 = (n: number) => Array.from(rnd(n), (x) => "abcdefghijklmnopqrstuvwxyz234567"[x & 31]).join("");
const b62 = (n: number) => Array.from(rnd(n), (x) => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[x % 62]).join("");
const iso = (ms: number) => new Date(ms).toISOString();
const invalid = (d: string) => new MockError(400, "invalid_input", d);

export const ownerID = "usr_dddddddddddddddddddddddddd";
export const adaID = "usr_adaadaadaadaadaadaadaadaaa";
export const bobID = "usr_eeeeeeeeeeeeeeeeeeeeeeeeee";
/** Bob's agent, which he can offer to the workspace (teamControl, `offer`). */
export const bobsAgent = "agt_bobsdeploybobsdeploybobsde";
export const bobMailID = "con_bobmailbobmailbobmailbobma";
export const releaseID = "apr_releasereleasereleaserelea";
export const quorumID = "apr_quorumquorumquorumquorumqu";
export const workspaceName = "Mock workspace";

/** The scopes a role gives a web session: the gateway's (authn.ScopesFor over store.BuiltinRoles). */
const adminScopes = ["admin:apps", "admin:brokers", "admin:connections", "admin:policy", "admin:propose", "admin:users", "catalog:read", "events:read"];
const approverScopes = ["approvals:decide", "approvals:wait", "events:read"];
const memberScopes = ["admin:personal_connections", "approvals:decide", "catalog:read", "content:release", "events:read", "ops:read", "ops:write"];
const scopesOf: Record<string, string[]> = {
  owner: ["admin:audit", "audit:read", ...adminScopes, ...approverScopes, ...memberScopes],
  admin: adminScopes,
  auditor: ["audit:read", "events:read"],
  approver: approverScopes,
  member: memberScopes,
};
const managers = new Set(["owner", "admin"]);
/** The invite lifetime when the workspace sets none (team.DefaultInviteTTL: 7 days). */
const defaultInviteTtl = 7 * 86400;
const shortcutRank: Record<string, number> = { "read-only": 0, "approve-writes": 1, "reviewer-assisted": 2, "trusted-writes": 3, "full-access": 4 };

interface Session {
  user: string;
  jkt: string;
  created: number;
}
/** What the team part needs of the world (mock/world.ts's World). */
export interface TeamDeps extends StepUpWorld {
  origin: string;
  sessions: Map<string, Session>;
  jtis: Set<string>;
  challenges: Map<string, { kind: "create" | "get" | "stepup" | "approval" | "connection"; challenge: string }>;
  connections: Map<string, S["Connection"]>;
  approvals: Map<string, S["Approval"]>;
  creationOptions(user: { id: string; name: string; displayName: string }): { challenge_id: string; public_key: Record<string, unknown>; challenge: string };
  requestOptions(challenge: string): Record<string, unknown>;
  register(cred: Record<string, unknown>, ch: { kind: "create"; challenge: string }, name: string | undefined): Promise<unknown>;
  take(challengeID: string | undefined, kind: "create" | "get" | "stepup" | "approval" | "connection"): { kind: string; challenge: string };
  policy: { active(): S["PolicyVersion"] };
  signedIn: S["SignedInDevice"][];
  appsWorld: { watches: Map<string, S["Watch"]>; subscriptions: Map<string, S["Subscription"]> };
}

interface Ctx {
  req: Request;
  url: URL;
  params: Record<string, string>;
  body: unknown;
  session: string | null;
}
type Handler = (c: Ctx) => Promise<Response | unknown> | Response | unknown;
type Route = (method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", template: string, opts: { auth?: boolean; stepUp?: boolean; status?: number }, fn: Handler) => void;

interface StoredInvite {
  inv: S["Invite"];
  token: string;
}

export class TeamWorld {
  users = new Map<string, S["TeamUser"]>();
  invites = new Map<string, StoredInvite>();
  members = new Map<string, S["ConnectionMembers"]>();
  /** The workspace's own agents, and the rules about roles that also hold for them. */
  agents = new Map<string, S["WorkspaceAgent"]>();
  roleRules: S["AgentRule"][] = [];
  handoverWarnings: string[] = [];
  /** Agents that their persons offer to the workspace, by the agent. */
  agentOffers = new Map<string, S["AgentOffer"]>();
  policies = new Map<string, { entry: S["PersonalPolicy"]; version: number }>();
  offers = new Set<string>();
  /** The two-person rule as stored; unset means off, and undecided from two active owners or admins. */
  twoPerson: "on" | "off" | undefined;
  /** The workspace's invite lifetime in seconds, undefined for the default. */
  inviteTtl: number | undefined;
  /** Joining needs a link to the workspace's provider (its confirmation method is upstream). */
  idpRequired = false;
  /** An admin set tool_definitions: pinned for the member's connection. */
  pinned = false;
  /** What a removal does to others can't be read. */
  leavingFails = false;
  /** asked has who was asked before about each agent whose person to ask changed. */
  asked = new Map<string, string | undefined>();
  askedAbout(user: string): S["AskedAbout"][] {
    return [...this.agents.values()].flatMap((a) => {
      const recent = this.asked.has(a.id) ? { changed_at: iso(Date.now()) } : {};
      if (a.responsible === user) return [{ agent: a.id, name: a.name, ...recent }];
      return this.asked.get(a.id) === user ? [{ agent: a.id, name: a.name, ...recent, instead: this.users.get(a.responsible!)!.display_name }] : [];
    });
  }
  /** Registrations and provider round trips begun from an invite, by challenge id or state. */
  registering = new Map<string, { token: string; name: string }>();
  linking = new Map<string, { token: string; name: string; jkt: string; returnTo: string }>();

  seed(now: number) {
    const u = (x: Partial<S["TeamUser"]> & Pick<S["TeamUser"], "id" | "display_name">): [string, S["TeamUser"]] => [x.id, { status: "active", roles: ["member"], created_at: iso(now - 30 * 86400e3), account: "acc_" + x.id.slice(4), ...x }];
    this.users = new Map([
      u({ id: ownerID, display_name: "Owner", roles: ["owner"] }),
      u({ id: adaID, display_name: "Ada Admin", roles: ["admin"], created_at: iso(now - 20 * 86400e3) }),
      u({ id: bobID, display_name: "Bob Member", roles: ["member"], created_at: iso(now - 10 * 86400e3) }),
      u({ id: "usr_cycycycycycycycycycycycycy", display_name: "Cy Auditor", roles: ["auditor"], created_at: iso(now - 5 * 86400e3) }),
      u({ id: "usr_oldoldoldoldoldoldoldoldol", display_name: "Old Member", roles: ["member"], status: "left", left_at: iso(now - 2 * 86400e3), created_at: iso(now - 60 * 86400e3) }),
    ]);
    this.invites = new Map();
    const done = this.newInvite("member", ownerID, now - 3 * 86400e3);
    done.inv.accepted_at = iso(now - 2 * 86400e3);
    done.inv.accepted_by = bobID;
    this.members = new Map();
    this.agents = new Map();
    this.roleRules = [];
    this.policies = new Map([[bobMailID, { entry: { shortcut: "approve-writes", rules: [] }, version: 1 }]]);
    this.offers = new Set();
    this.twoPerson = "on";
    this.inviteTtl = undefined;
    this.idpRequired = false;
    this.registering = new Map();
    this.linking = new Map();
  }

  newInvite(role: string, by: string, at = Date.now(), ttlS = 7 * 86400): StoredInvite {
    const id = "inv_" + b32(26);
    const token = `kelso_inv_${id}_${b62(43)}`;
    const s = { inv: { id, role, created_by: by, created_at: iso(at), expires_at: iso(at + ttlS * 1000) }, token };
    this.invites.set(id, s);
    return s;
  }

  /** The personal connections for which something loosened as for every other, until their owner has seen it. */
  loosened = new Set<string>();

  /** manyManagers: there are two active owners or admins, so somebody could approve what another one asks. */
  private manyManagers(): boolean {
    return [...this.users.values()].filter((u) => u.status === "active" && u.roles.some((r) => managers.has(r))).length >= 2;
  }

  /** holds: the two-person rule holds: somebody turned it on, and there is a second owner or admin. */
  holds(): boolean {
    return this.twoPerson === "on" && this.manyManagers();
  }

  /** undecided: there are two active owners or admins and nobody has chosen whether the rule holds. */
  undecided(): boolean {
    return !this.twoPerson && this.manyManagers();
  }

  /** The scope a create gets that names none (admin.defaultScope): personal in a workspace of one. */
  defaultScope(): "shared" | "personal" {
    return [...this.users.values()].filter((u) => u.status === "active").length === 1 ? "personal" : "shared";
  }

  /** others: somebody else is active in the workspace (Me.with_others). */
  others(user: string): boolean {
    return [...this.users.values()].some((u) => u.id !== user && u.status === "active");
  }

  scopes(user: string): string[] {
    const roles = this.users.get(user)?.roles ?? ["owner"];
    return [...new Set(roles.flatMap((r) => scopesOf[r] ?? []))].sort();
  }
}

/** teamRoutes registers the team routes on the mock gateway. */
export function teamRoutes(tw: TeamWorld, d: TeamDeps, route: Route) {
  const B = <T>(c: Ctx) => (c.body ?? {}) as T;
  const viewer = (c: Ctx) => {
    const s = c.session ? d.sessions.get(c.session) : undefined;
    const u = s ? tw.users.get(s.user) : undefined;
    if (!u || u.status !== "active") throw new MockError(401, "unauthenticated");
    return u;
  };
  const manager = (c: Ctx) => {
    const v = viewer(c);
    if (!v.roles.some((r) => managers.has(r))) throw new MockError(403, "insufficient_scope", "admin:users");
    return v;
  };
  const target = (c: Ctx) => {
    const u = tw.users.get(c.params.user ?? "");
    if (!u) throw new MockError(404, "not_found");
    return u;
  };
  const activeOwners = () => [...tw.users.values()].filter((u) => u.status === "active" && u.roles.includes("owner"));
  const isManager = (u: S["TeamUser"]) => u.roles.some((r) => managers.has(r));
  /** hold answers a held change: an approval of an internal op for another owner or admin (202). */
  const hold = (by: S["TeamUser"], op: string, summary: string, bind: Record<string, string>, reason: string) => {
    const now = Date.now();
    const a: S["Approval"] = {
      id: "apr_" + b32(26),
      call: "call_" + b32(26),
      requester: { root: by.id, leaf: by.id, chain: [by.id] },
      connection: "",
      target: mockWorkspace,
      op,
      tier: "op",
      action: "call",
      effects: [],
      critical: false,
      summary,
      bind,
      preview: { risk_notes: [reason] },
      quorum: 1,
      pending_reason: "second_person_required",
      status: "pending",
      can_decide: false,
      single_reason: "internal",
      created_at: iso(now),
      expires_at: iso(now + 86400e3),
    };
    d.approvals.set(a.id, a);
    return new Response(JSON.stringify(a), { status: 202, headers: { "Content-Type": "application/json" } });
  };
  const noOwnerChangeByAdmin = (v: S["TeamUser"], t: S["TeamUser"]) => {
    if (t.roles.includes("owner") && !v.roles.includes("owner")) throw new MockError(403, "forbidden", "an admin can't change an owner");
  };
  const leave = (u: S["TeamUser"]): S["MembershipEnded"] => {
    if (u.roles.includes("owner") && activeOwners().length <= 1) throw new MockError(409, "last_owner");
    u.status = "left";
    u.left_at = iso(Date.now());
    const drafts = endDrafts([...d.connections.values()].filter((c) => c.scope === "personal" && c.owner === u.id && c.status !== "removed"));
    for (const c of d.connections.values()) if (c.scope === "personal" && c.owner === u.id && c.status !== "removed") c.status = "disabled";
    for (const [id, w] of d.appsWorld.watches) if (w.owner === u.id) d.appsWorld.watches.delete(id);
    for (const [id, s] of d.appsWorld.subscriptions) if (s.owner === u.id) d.appsWorld.subscriptions.delete(id);
    for (const [sid, s] of d.sessions) if (s.user === u.id) d.sessions.delete(sid);
    return drafts ? { drafts } : {};
  };

  // Users and roles.
  route("GET", "/v1/admin/users", {}, (c) => {
    manager(c);
    return { items: [...tw.users.values()], complete: true };
  });
  route("GET", "/v1/admin/users/{user}", {}, (c) => (manager(c), target(c)));
  // With the personal connection (teamControl), GitHub is signed in with Bob's account and nobody knows whose Slack's is.
  route("GET", "/v1/admin/users/{user}/leaving", {}, (c) => {
    manager(c);
    const t = target(c);
    if (tw.leavingFails) throw new MockError(429, "rate_limited");
    const of = (x: S["Connection"]): S["LeavingConnection"] => ({ id: x.id, label: x.label, connector: x.connector, ...(x.account_label ? { account_label: x.account_label } : {}) });
    const all = [...d.connections.values()].filter((x) => x.status === "active" || x.status === "pending");
    const known = t.id === bobID && d.connections.has(bobMailID);
    const asked = [...tw.agents.values()].filter((a) => a.responsible === t.id);
    const shared = (connector: string) => (known ? all.filter((x) => x.scope === "shared" && x.connector === connector).map(of) : []);
    return {
      shared_theirs: [...shared("github").map((x) => ({ ...x, reason: "signed_in" as const })), ...shared("linear").map((x) => ({ ...x, reason: "same_account" as const }))],
      shared_unknown: shared("slack"),
      ...(asked.length ? { asked_about: asked.map((a) => ({ id: a.id, name: a.name })) } : {}),
      agents: known ? [{ id: bobsAgent, name: "deploy-bot", ...(tw.agentOffers.has(bobsAgent) ? { offered: true } : {}), last_used_at: iso(Date.now() - 2 * 3600e3) }, { id: "agt_bobsunusedbobsunusedbobsun", name: "draft-bot" }] : [],
      apps: known ? [{ id: "app_boardboardboardboardboardb", name: "Board" }] : [],
      personal: all.filter((x) => x.scope === "personal" && x.owner === t.id).map(of),
      watches: known ? 3 : 0,
      watches_active: known ? 1 : 0,
      drafts: 0,
      requests: known ? 2 : 0,
      invites: known ? 1 : 0,
    } satisfies S["MemberLeaving"];
  });
  route("PATCH", "/v1/admin/users/{user}", { stepUp: true }, (c) => {
    const v = manager(c);
    const t = target(c);
    noOwnerChangeByAdmin(v, t);
    const p = B<S["TeamUserPatch"]>(c);
    if (p.status && t.id === v.id) throw invalid("status: leave instead");
    if (p.status && p.status !== t.status && (p.status === "disabled" ? isManager(t) : t.roles.some((r) => r !== "member")) && t.id !== v.id && tw.holds()) {
      return p.status === "disabled" ? hold(v, "kelso.team.member@1", `Disable ${t.id}`, { change: "disable", user: t.id }, "one owner or admin fewer to hold the two-person rule") : hold(v, "kelso.team.member@1", `Re-enable ${t.id}`, { change: "enable", user: t.id }, "their roles would count again");
    }
    if (p.status === "disabled" && t.roles.includes("owner") && activeOwners().length <= 1) throw new MockError(409, "last_owner");
    if (p.status) t.status = p.status;
    if (p.display_name !== undefined) t.display_name = p.display_name;
    return t;
  });
  route("DELETE", "/v1/admin/users/{user}", { stepUp: true }, (c) => {
    const v = manager(c);
    const t = target(c);
    noOwnerChangeByAdmin(v, t);
    if (t.id === v.id) throw invalid("leave instead");
    if (t.status === "left") throw new MockError(404, "not_found");
    if (isManager(t) && tw.holds()) return hold(v, "kelso.team.member@1", `Remove ${t.id}`, { change: "remove", user: t.id }, "one owner or admin fewer to hold the two-person rule");
    return leave(t);
  });
  route("PUT", "/v1/admin/users/{user}/roles/{role}", { stepUp: true }, (c) => {
    const v = manager(c);
    const t = target(c);
    const role = c.params.role ?? "";
    if (!(role in scopesOf)) throw invalid("role");
    if (t.status !== "active") throw new MockError(409, "conflict", "the member isn't active");
    if (t.roles.includes(role)) return new Response(null, { status: 204 });
    if (role === "owner") {
      if (t.id === v.id) {
        // Taking an owner offer.
        if (!tw.offers.delete(t.id)) throw new MockError(409, "conflict", "no owner offer for you");
        t.roles = [...t.roles, "owner"];
        return new Response(null, { status: 204 });
      }
      if (!v.roles.includes("owner")) throw new MockError(403, "forbidden", "only an owner offers owner");
      if (!t.roles.includes("admin")) throw new MockError(409, "conflict", "owner is offered to admins");
      if (tw.holds()) return hold(v, "kelso.team.member@1", `Give ${t.id} the role owner`, { change: "grant", user: t.id, role }, "another person could approve the two-person rule's changes");
      tw.offers.add(t.id);
      return new Response(null, { status: 204 });
    }
    noOwnerChangeByAdmin(v, t);
    if (t.id === v.id && managers.has(role)) throw new MockError(403, "forbidden");
    if ((role !== "member" || t.id === v.id) && tw.holds()) {
      const reason = role === "admin" ? "another person could approve the two-person rule's changes" : role === "auditor" ? "another person could read the whole audit log" : "another person could decide approvals";
      return hold(v, "kelso.team.member@1", t.id === v.id ? `Give themselves (${t.id}) the role ${role}` : `Give ${t.id} the role ${role}`, { change: "grant", user: t.id, role }, reason);
    }
    t.roles = [...t.roles, role];
    return new Response(null, { status: 204 });
  });
  route("DELETE", "/v1/admin/users/{user}/roles/{role}", { stepUp: true }, (c) => {
    const v = manager(c);
    const t = target(c);
    const role = c.params.role ?? "";
    noOwnerChangeByAdmin(v, t);
    if (!t.roles.includes(role)) return new Response(null, { status: 204 });
    if (role === "owner" && activeOwners().length <= 1) throw new MockError(409, "last_owner");
    if (managers.has(role) && t.id !== v.id && tw.holds()) return hold(v, "kelso.team.member@1", `Take the role ${role} from ${t.id}`, { change: "revoke", user: t.id, role }, "one owner or admin fewer to hold the two-person rule");
    t.roles = t.roles.filter((r) => r !== role);
    return new Response(null, { status: 204 });
  });
  route("POST", "/v1/me/memberships/{workspace}/leave", { stepUp: true }, (c) => {
    const v = viewer(c);
    if (c.params.workspace !== mockWorkspace) throw new MockError(403, "not_a_member");
    return leave(v);
  });

  // The team settings: the two-person rule and the invite lifetime. A PUT changes one; turning the rule off or
  // lengthening the lifetime widens (step-up), and is held while the rule holds.
  const settings = (): S["TeamSettings"] => ({ two_person: tw.twoPerson ?? "off", two_person_undecided: tw.undecided(), invite_ttl: tw.inviteTtl ?? defaultInviteTtl, invite_ttl_default: defaultInviteTtl });
  route("GET", "/v1/admin/settings/team", {}, (c) => (manager(c), settings()));
  route("PUT", "/v1/admin/settings/team", {}, async (c) => {
    const v = manager(c);
    const b = B<S["TeamSettings"]>(c);
    if ((b.two_person === undefined) === (b.invite_ttl === undefined)) throw invalid("one of two_person and invite_ttl per request");
    if (b.two_person !== undefined && b.two_person !== "on" && b.two_person !== "off") throw invalid("two_person");
    if (b.invite_ttl !== undefined && (!Number.isInteger(b.invite_ttl) || b.invite_ttl < 60)) throw invalid("invite_ttl: at least 60 seconds");
    const widens = b.two_person === "off" || (b.invite_ttl !== undefined && b.invite_ttl > (tw.inviteTtl ?? defaultInviteTtl));
    const stepped = await stepUpCheck(d, c, "PUT", "/v1/admin/settings/team");
    if (widens && !stepped) throw new MockError(401, "step_up_required");
    if (widens && tw.holds()) {
      return b.two_person === "off"
        ? hold(v, "kelso.settings.team@1", "Turn the two-person rule off", { two_person: "off" }, "widening changes would need one person only")
        : hold(v, "kelso.settings.team@1", `Let invites stay open for ${b.invite_ttl}s`, { invite_ttl: String(b.invite_ttl) }, "a new invite link would stay usable longer");
    }
    if (b.two_person) tw.twoPerson = b.two_person;
    if (b.invite_ttl !== undefined) tw.inviteTtl = b.invite_ttl;
    return settings();
  });

  // Invites. The token travels in bodies; the page's link carries it in its fragment.
  route("GET", "/v1/admin/invites", {}, (c) => (manager(c), { items: [...tw.invites.values()].map((s) => s.inv).sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)) }));
  route("POST", "/v1/admin/invites", { stepUp: true, status: 201 }, (c) => {
    const v = manager(c);
    const b = B<S["InviteCreate"]>(c);
    if (!["admin", "approver", "member", "auditor"].includes(b.role)) throw invalid("role: a built-in role of at most admin");
    if (b.role !== "member" && tw.holds()) throw new MockError(409, "conflict", "a new user joins as a member while the two-person rule holds");
    const max = tw.inviteTtl ?? defaultInviteTtl;
    if (b.ttl !== undefined && (b.ttl < 60 || b.ttl > max)) throw invalid("ttl: at most the workspace's invite lifetime");
    const s = tw.newInvite(b.role, v.id, Date.now(), b.ttl ?? max);
    return { ...s.inv, token: s.token, url: `${d.origin}/invite#${s.token}` };
  });
  route("DELETE", "/v1/admin/invites/{invite}", {}, (c) => {
    manager(c);
    const s = tw.invites.get(c.params.invite ?? "");
    if (!s || s.inv.accepted_at || s.inv.revoked_at) throw new MockError(404, "not_found");
    s.inv.revoked_at = iso(Date.now());
    return new Response(null, { status: 204 });
  });
  const open = (token: unknown): StoredInvite => {
    const m = typeof token === "string" ? /^kelso_inv_(inv_[a-z2-7]{26})_[A-Za-z0-9]{43}$/.exec(token) : null;
    const s = m ? tw.invites.get(m[1]!) : undefined;
    if (!s || s.token !== token || s.inv.accepted_at || s.inv.revoked_at || Date.parse(s.inv.expires_at) <= Date.now()) throw new MockError(410, "invite_invalid");
    return s;
  };
  route("POST", "/v1/invites/lookup", { auth: false }, (c) => {
    const s = open(B<S["InviteToken"]>(c).token);
    return { workspace: workspaceName, role: s.inv.role, expires_at: s.inv.expires_at, idp_required: tw.idpRequired } satisfies S["InviteOffer"];
  });
  /** join accepts s for a new membership and starts its web session, bound to the request's DPoP key. */
  const join = async (s: StoredInvite, name: string, jkt: string, how: "registration" | "account" | "provider") => {
    const id = "usr_" + b32(26);
    tw.users.set(id, { id, account: "acc_" + b32(26), display_name: name, status: "active", roles: [s.inv.role], created_at: iso(Date.now()) });
    s.inv.accepted_at = iso(Date.now());
    s.inv.accepted_by = id;
    void how;
    const sid = b64url.encode(rnd(24));
    d.sessions.set(sid, { user: id, jkt, created: Date.now() });
    return { id, sid };
  };
  const meOf = (id: string, sid: string): S["Me"] => {
    const u = tw.users.get(id)!;
    return { workspace: mockWorkspace, principal: id, kind: "user", display_name: u.display_name, level: "top", scopes: tw.scopes(id), roles: u.roles, use: "without_agent", session: "wss_" + sid.slice(0, 26), session_expires_at: iso(Date.now() + 12 * 3600e3), session_idle_timeout: 7200, session_idle_expires_at: iso(Date.now() + 7200e3) };
  };
  const signedIn = (id: string, sid: string) =>
    new Response(JSON.stringify(meOf(id, sid)), { status: 200, headers: { "Content-Type": "application/json", "Set-Cookie": `__Host-kelso_session=${sid}; Path=/; Secure; HttpOnly; SameSite=Strict` } });
  route("POST", "/v1/invites/accept", { auth: false }, async (c) => {
    const b = B<S["InviteAccept"]>(c);
    const s = open(b.token);
    if (tw.idpRequired) throw new MockError(409, "confirmation_method_mismatch");
    const ch = d.take(b.challenge_id, "get");
    const r = b.credential.response as { clientDataJSON: string; authenticatorData: string; signature: string };
    await d.assertion(b.credential.rawId as string, r.clientDataJSON, r.authenticatorData, r.signature, ch.challenge);
    const jkt = await verifyDPoP(c.req.headers.get("DPoP"), "POST", c.req.url, d.jtis, null);
    const { id, sid } = await join(s, "Owner", jkt, "account");
    return signedIn(id, sid);
  });
  route("POST", "/v1/invites/register/options", { auth: false }, (c) => {
    const b = B<S["InviteRegisterStart"]>(c);
    open(b.token);
    if (tw.idpRequired) throw new MockError(409, "confirmation_method_mismatch");
    if (typeof b.display_name !== "string" || !b.display_name.trim() || b.display_name.length > 64) throw invalid("display_name");
    const o = d.creationOptions({ id: "usr_" + b32(26), name: b.display_name, displayName: b.display_name });
    d.challenges.set(o.challenge_id, { kind: "create", challenge: o.challenge });
    tw.registering.set(o.challenge_id, { token: b.token, name: b.display_name });
    return { challenge_id: o.challenge_id, public_key: o.public_key };
  });
  route("POST", "/v1/invites/register", { auth: false }, async (c) => {
    const b = B<S["InviteRegister"]>(c);
    const reg = tw.registering.get(b.challenge_id);
    if (!reg || reg.token !== b.token) throw new MockError(410, "invite_invalid");
    const s = open(b.token);
    const ch = d.take(b.challenge_id, "create") as { kind: "create"; challenge: string };
    await d.register(b.credential, ch, b.name);
    tw.registering.delete(b.challenge_id);
    const jkt = await verifyDPoP(c.req.headers.get("DPoP"), "POST", c.req.url, d.jtis, null);
    const { id, sid } = await join(s, reg.name, jkt, "registration");
    return signedIn(id, sid);
  });
  // The provider way: begin with the invite and the new account's name; the mock's provider page then answers as
  // a new identity, and its callback joins and signs in, bound to the DPoP key of the page that began it. Only the
  // invite's branch of the begin route is here: the identity part's route (mock/identity.ts) hands it over.
  const beginInvite = async (c: Ctx) => {
    const b = B<S["UpstreamBeginRequest"]>(c);
    if (b.purpose !== "link" || !b.invite) throw invalid("invite");
    open(b.invite);
    if (typeof b.display_name !== "string" || !b.display_name.trim()) throw invalid("display_name");
    const ret = b.return_to ?? "/";
    if (!ret.startsWith("/") || ret.startsWith("//") || ret.includes("\\")) throw invalid("return_to");
    const jkt = await verifyDPoP(c.req.headers.get("DPoP"), "POST", c.req.url, d.jtis, null);
    const state = b64url.encode(rnd(24));
    tw.linking.set(state, { token: b.invite, name: b.display_name, jkt, returnTo: ret });
    return { url: `${d.origin}/__mock/provider/authorize?state=${state}`, expires_at: iso(Date.now() + 600e3) } satisfies S["UpstreamBeginResponse"];
  };
  route("GET", "/__mock/provider/authorize", { auth: false }, async (c) => {
    const f = tw.linking.get(c.url.searchParams.get("state") ?? "");
    if (!f) throw new MockError(400, "invalid_input", "state");
    tw.linking.delete(c.url.searchParams.get("state")!);
    const { sid } = await join(open(f.token), f.name, f.jkt, "provider");
    return new Response(null, { status: 303, headers: { Location: f.returnTo, "Set-Cookie": `__Host-kelso_session=${sid}; Path=/; Secure; HttpOnly; SameSite=Strict` } });
  });

  // Connection members and a personal connection's owner entry.
  const conn = (c: Ctx) => {
    const x = d.connections.get(c.params.connection ?? "") ?? [...d.connections.values()].find((y) => y.label === c.params.connection);
    if (!x || x.status === "removed") throw new MockError(404, "not_found");
    return x;
  };
  route("GET", "/v1/admin/connections/{connection}/members", {}, (c) => {
    manager(c);
    const x = conn(c);
    if (x.scope === "personal") return { everyone: false, users: [x.owner ?? ""] };
    return tw.members.get(x.id) ?? { everyone: true, users: [] };
  });
  route("PUT", "/v1/admin/connections/{connection}/members", {}, async (c) => {
    manager(c);
    const x = conn(c);
    if (x.scope === "personal") throw new MockError(403, "personal_connection");
    const b = B<S["ConnectionMembers"]>(c);
    if (typeof b.everyone !== "boolean" || !Array.isArray(b.users)) throw invalid("body");
    if (!b.everyone && !b.users.length && !b.agents?.length) throw invalid("users: at least one, or everyone");
    if (b.users.some((u) => tw.users.get(u)?.status !== "active")) throw invalid("users: active members only");
    const old: S["ConnectionMembers"] = tw.members.get(x.id) ?? { everyone: true, users: [] };
    const agents = b.everyone ? [] : (b.agents ?? old.agents ?? []);
    const widens = (b.everyone && !old.everyone) || (!old.everyone && (b.users.some((u) => !old.users.includes(u)) || agents.some((a) => !old.agents?.includes(a))));
    const stepped = await stepUpCheck(d, c, "PUT", "/v1/admin/connections/{connection}/members");
    if (widens && !stepped) throw new MockError(401, "step_up_required");
    const next = { everyone: b.everyone, users: b.everyone ? [] : [...b.users], ...(agents.length ? { agents } : {}) };
    tw.members.set(x.id, next);
    return next;
  });

  // Agents of the workspace: an owner's or admin's, shared connections only; what gives one more is confirmed.
  const agent = (c: Ctx) => {
    manager(c);
    const a = tw.agents.get(c.params.agent ?? "");
    if (!a) throw new MockError(404, "not_found", "agent");
    return a;
  };
  const given = (b: S["WorkspaceAgentChoice"], agentID: string): Pick<S["WorkspaceAgent"], "every_shared" | "connections"> => {
    if (b.every_shared ? b.connections || b.may : !b.connections?.length) throw invalid("connections or every_shared");
    return {
      every_shared: !!b.every_shared,
      connections: (b.connections ?? []).map((ref) => {
        const x = d.connections.get(ref); // by its id only
        if (!x || x.scope !== "shared" || x.status === "removed") throw invalid("connections: shared ones only");
        const list = tw.members.get(x.id);
        const may = b.may?.[ref];
        return { id: x.id, label: x.label, connector: x.connector, usable: x.status === "active" && (!list || list.everyone || !!list.agents?.includes(agentID)), ...(may ? { may } : {}) };
      }),
    };
  };
  /** seen adds what a list of members keeps from an agent that was given every shared connection. */
  const seen = (a: S["WorkspaceAgent"]): S["WorkspaceAgent"] => {
    const out = [...d.connections.values()].filter((x) => {
      const list = tw.members.get(x.id);
      return x.scope === "shared" && x.status !== "removed" && list && !list.everyone && !list.agents?.includes(a.id);
    });
    const who = tw.users.get(a.responsible ?? "");
    const named = { ...a, ...(who ? { responsible_name: who.display_name } : {}), ...(a.responsible && who?.status !== "active" ? { responsible_inactive: true } : {}) };
    return a.every_shared && out.length ? { ...named, left_out: out.map((x) => ({ id: x.id, label: x.label, connector: x.connector, usable: false })) } : named;
  };
  route("GET", "/v1/admin/agents", {}, (c) => {
    manager(c);
    return { items: [...tw.agents.values()].map(seen) } satisfies S["WorkspaceAgentList"];
  });
  route("POST", "/v1/admin/agents", { stepUp: true, status: 201 }, (c) => {
    const v = manager(c);
    const b = B<S["WorkspaceAgentCreate"]>(c);
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(b.name) || !/^[A-Za-z0-9_-]{43}$/.test(b.jkt)) throw invalid("name or jkt");
    const scopes = b.scopes ?? ["approvals:wait", "catalog:read", "ops:read", "ops:write"];
    if (scopes.some((x) => x.startsWith("admin:") || x === "approvals:decide")) throw invalid("scopes");
    const id = "agt_" + b32(26);
    const at = iso(Date.now());
    const access: S["AccessEnd"] = b.until_ended ? { unless_used: false, soon: false, until_ended: true } : { ends_at: iso(Date.now() + 30 * 86400e3), unless_used: !b.ttl, soon: false, until_ended: false };
    tw.agents.set(id, { id, name: b.name, created_at: at, responsible: v.id, ...given(b, id), scopes, access });
    return { agent: { id, name: b.name, parent: mockWorkspace, jkt: b.jkt, created_at: at }, scopes, reach: "all", session: "wss_" + b32(26), until_ended: !!b.until_ended, refresh_tokens: { "/v1": "kelso_rt_" + b64url.encode(rnd(24)), "/mcp": "kelso_rt_" + b64url.encode(rnd(24)) } } satisfies S["AgentLogin"];
  });
  route("PUT", "/v1/admin/agents/{agent}/connections", {}, async (c) => {
    const a = agent(c);
    const next = given(B<S["WorkspaceAgentChoice"]>(c), a.id);
    const every = ["read", "write", "outward", "high_risk"];
    const more =
      !a.every_shared &&
      (next.every_shared ||
        next.connections.some((x) => {
          const had = a.connections.find((y) => y.id === x.id);
          return (x.may ?? every).some((k) => !(had ? (had.may ?? every) : []).includes(k));
        }));
    if (!(await stepUpCheck(d, c, "PUT", "/v1/admin/agents/{agent}/connections")) && more) throw new MockError(401, "step_up_required");
    return Object.assign(a, next);
  });
  route("POST", "/v1/admin/agents/{agent}/reset", { stepUp: true, status: 201 }, (c) => {
    const a = agent(c);
    a.awaits_key = true;
    for (const w of d.appsWorld.watches.values()) if (w.owner === a.id) Object.assign(w, { status: "paused", paused_reason: "reset" });
    a.access ??= { ends_at: iso(Date.now() + 30 * 86400e3), unless_used: true, soon: false, until_ended: false };
    return { code: "BCDF-GHJK", expires_at: iso(Date.now() + 10 * 60e3) } satisfies S["AgentKeyCode"];
  });
  route("DELETE", "/v1/admin/agents/{agent}", { status: 204 }, (c) => {
    const { id } = agent(c);
    tw.agents.delete(id);
    for (const w of [...d.appsWorld.watches.values()]) if (w.owner === id) d.appsWorld.watches.delete(w.id);
    return new Response(null, { status: 204 });
  });
  // Handing over: the person offers, an owner or admin accepts; the code answers, and the agent leaves its person's list.
  const code = () => ({ code: "BCDF-GHJK", expires_at: iso(Date.now() + 10 * 60e3) }) satisfies S["AgentKeyCode"];
  const handOver = (o: S["AgentOffer"], name: string | undefined, by: string) => {
    if ([...tw.agents.values()].some((a) => a.name === (name ?? o.name))) throw new MockError(409, "conflict", "the workspace has an agent with this name already; accept it under another one");
    const connections = o.connections.map((x) => ({ ...x, usable: true }));
    tw.agents.set(o.agent, { id: o.agent, name: name ?? o.name, created_at: o.created_at, responsible: by, every_shared: o.every_shared, connections, scopes: o.scopes, awaits_key: true, access: { ends_at: iso(Date.now() + 30 * 86400e3), unless_used: true, soon: false, until_ended: false } });
    tw.agentOffers.delete(o.agent);
    d.signedIn = d.signedIn.filter((x) => x.id !== o.agent);
    return code();
  };
  const openOffer = (c: Ctx) => {
    manager(c);
    const o = tw.agentOffers.get(c.params.agent ?? "");
    if (!o || o.id !== B<S["AgentOfferAnswer"]>(c).offer) throw new MockError(409, "conflict", "this offer is no longer there");
    return o;
  };
  route("POST", "/v1/agents/{agent}/offer", { stepUp: true, status: 201 }, (c) => {
    const v = viewer(c);
    const x = d.signedIn.find((y) => y.id === c.params.agent && y.kind === "agent");
    if (!x) throw new MockError(404, "not_found", "agent");
    if (!x.access) throw new MockError(409, "conflict", "the agent has no login of its own");
    const b = B<S["AgentOfferCreate"]>(c);
    if (b.name && !b.accept) throw invalid("name");
    if (b.every_shared && x.handover_named_connections) throw new MockError(409, "conflict", "name shared connections to retain existing action limits");
    if (b.accept) manager(c);
    const g = given(b, x.id);
    const o: S["AgentOffer"] = { id: "aof_" + b32(26), agent: x.id, name: x.name, by: v.id, requires_named_connections: !!x.handover_named_connections, policy_warnings: v.roles.some((r) => managers.has(r)) ? tw.handoverWarnings : ["Workspace rules about you no longer hold for the agent after handover; whoever accepts sees which rules change."], every_shared: g.every_shared, connections: g.connections.map((y) => ({ id: y.id, label: y.label, connector: y.connector, ...(y.may ? { may: y.may } : {}) })), scopes: x.scopes, created_at: iso(Date.now()), expires_at: iso(Date.now() + 7 * 86400e3) };
    if (b.accept) return { key: handOver(o, b.name, v.id) } satisfies S["AgentOffered"];
    tw.agentOffers.set(x.id, o);
    x.offer = o;
    return { offer: o } satisfies S["AgentOffered"];
  });
  route("DELETE", "/v1/agents/{agent}/offer", { status: 204 }, (c) => {
    const x = d.signedIn.find((y) => y.id === c.params.agent);
    if (!x?.offer) throw new MockError(409, "conflict", "this offer is no longer there");
    delete x.offer;
    tw.agentOffers.delete(x.id);
    return new Response(null, { status: 204 });
  });
  route("GET", "/v1/admin/agent-offers", {}, (c) => {
    manager(c);
    return { items: [...tw.agentOffers.values()] } satisfies S["AgentOfferList"];
  });
  route("POST", "/v1/admin/agent-offers/{agent}/accept", { stepUp: true, status: 201 }, (c) => handOver(openOffer(c), B<S["AgentOfferAnswer"]>(c).name, viewer(c).id));
  route("POST", "/v1/admin/agent-offers/{agent}/decline", { status: 204 }, (c) => {
    const o = openOffer(c);
    tw.agentOffers.delete(o.agent);
    for (const x of d.signedIn) if (x.id === o.agent) delete x.offer;
    return new Response(null, { status: 204 });
  });
  route("PUT", "/v1/admin/agents/{agent}/responsible", {}, (c) => {
    const a = agent(c);
    const { user } = B<{ user: string }>(c);
    if (tw.users.get(user)?.status !== "active") throw invalid("user: no active member of this workspace");
    if (a.responsible !== user) tw.asked.set(a.id, a.responsible === viewer(c).id ? undefined : a.responsible);
    a.responsible = user;
    return seen(a);
  });
  // A draft has the rule when its text speaks of roles; otherwise the rules are those that the test set.
  route("POST", "/v1/admin/agents/rules", {}, (c) => {
    manager(c);
    const b = B<S["AgentRulesQuery"]>(c);
    const names = [...tw.agents.values()].map((a) => a.name);
    const rules = tw.roleRules.filter((r) => b.source === undefined || b.source.includes(r.rule));
    return { ...(b.handover_agent ? { handover_warnings: tw.handoverWarnings } : {}), rules: rules.map((r) => ({ ...r, agents: b.connections || b.every_shared ? [] : names })).filter((r) => b.connections || b.every_shared || r.agents.length) } satisfies S["AgentRules"];
  });
  const personal = (c: Ctx) => {
    const v = viewer(c);
    const x = conn(c);
    if (x.scope !== "personal") {
      if (isManager(v)) throw new MockError(409, "conflict", "a shared connection follows the workspace's policy");
      throw new MockError(404, "not_found");
    }
    if (x.owner !== v.id) {
      if (isManager(v)) throw new MockError(403, "personal_connection");
      throw new MockError(404, "not_found");
    }
    const p = tw.policies.get(x.id) ?? { entry: {}, version: 0 };
    tw.policies.set(x.id, p);
    return p;
  };
  const policyView = (p: { entry: S["PersonalPolicy"]; version: number }, x?: S["Connection"]) =>
    new Response(JSON.stringify({ ...p.entry, reach: { marked: p.entry.marked ?? "own_choice", unknown: p.entry.unknown ?? "deny", tool_definitions: tw.pinned ? "pinned" : (p.entry.tool_definitions ?? "pinned"), sensitive: p.entry.sensitive ?? "hold" }, ...(x && (x.keeps_settings_since || tw.loosened.has(x.id)) ? { kept: { since: x.keeps_settings_since ?? iso(Date.now()), kept: x.keeps_settings_since ? keptNotice.kept : [], loosened: tw.loosened.has(x.id) ? keptNotice.loosened : [] } } : {}), etag: `"${p.version}"` }), { status: 200, headers: { "Content-Type": "application/json", ETag: `"${p.version}"` } });
  route("GET", "/v1/connections/{connection}/policy", {}, (c) => policyView(personal(c), conn(c)));
  route("POST", "/v1/connections/{connection}/policy/follow", {}, async (c) => {
    const p = personal(c);
    const x = conn(c);
    const stepped = await stepUpCheck(d, c, "POST", "/v1/connections/{connection}/policy/follow");
    if (x.keeps_settings_since && !stepped) throw new MockError(401, "step_up_required");
    delete x.keeps_settings_since;
    tw.loosened.delete(x.id);
    return policyView(p);
  });
  route("PUT", "/v1/connections/{connection}/policy", {}, async (c) => {
    const p = personal(c);
    const m = c.req.headers.get("If-Match");
    if (m !== null && m !== `"${p.version}"`) throw new MockError(412, "conflict");
    const b = B<S["PersonalPolicy"]>(c);
    if (b.shortcut !== undefined && !(b.shortcut in shortcutRank)) throw invalid("shortcut");
    const was = p.entry.shortcut;
    const widens = was === undefined || b.shortcut === undefined ? was !== b.shortcut : shortcutRank[b.shortcut]! > shortcutRank[was]!;
    const reach = (e: S["PersonalPolicy"]) => ({ ...(e.marked ? { marked: e.marked } : {}), ...(e.unknown ? { unknown: e.unknown } : {}), ...(e.tool_definitions ? { tool_definitions: e.tool_definitions } : {}), ...(e.sensitive ? { sensitive: e.sensitive } : {}) });
    if (b.shortcut === undefined && Object.keys(reach(b)).length) throw invalid("shortcut");
    const wider = b.shortcut === "full-access" && JSON.stringify(reach(b)) !== JSON.stringify(reach(p.entry));
    const rulesChanged = JSON.stringify(b.rules ?? []) !== JSON.stringify(p.entry.rules ?? []);
    const stepped = await stepUpCheck(d, c, "PUT", "/v1/connections/{connection}/policy");
    if ((widens || wider || rulesChanged) && !stepped) throw new MockError(401, "step_up_required");
    p.entry = { ...(b.shortcut !== undefined ? { shortcut: b.shortcut } : {}), ...reach(b), rules: b.rules ?? [] };
    p.version++;
    return policyView(p);
  });
  return { beginInvite };
}

/** endDrafts ends the drafts of connections (set with /__mock/connection): the first can't be deleted, the rest are. With
 * tried, the code of what stopped it, kelso deletes that one later. */
export function endDrafts(cs: S["Connection"][], tried = ""): S["ConnectionDrafts"] | undefined {
  const c = cs.find((x) => x.drafts?.waiting);
  if (!c?.drafts) return undefined;
  const at = c.drafts.first_posts_at;
  const left = [{ connection: c.id, id: "Q0KELSOLEFT", channel: "C0KELSOCHAN", code: tried || "credential_refused", retrying: tried !== "", ...(at ? { posts_at: at } : {}) }];
  const deleted = c.drafts.waiting - 1;
  delete c.drafts;
  return { waiting: 1, deleted, left, ...(at ? { first_posts_at: at } : {}) };
}

/** handOverDetails are the lines that the gateway shows before the passkey when an agent is handed over (tokens/handover.go). */
export function handOverDetails(tw: TeamWorld, d: TeamDeps, target: { route: string; params: Record<string, string>; body: unknown }): string[] {
  const agent = target.params.agent ?? "";
  const nameOf = (id: string) => tw.users.get(id)?.display_name ?? id;
  const renamed = (now: string, next?: string) => (next && next !== now ? `, from now on ${next}` : "");
  const conns = (ids: string[] = [], may: Record<string, string[]> = {}) => ids.map((id) => `Connection: ${d.connections.get(id)?.label ?? id} (${id})${may[id]?.join() === "read" ? ", where it may only read" : ""}`);
  if (target.route === "/v1/agents/{agent}/offer") {
    const x = d.signedIn.find((y) => y.id === agent);
    const b = target.body as S["AgentOfferCreate"];
    if (!x) return [];
    return [`Agent: ${x.name} (${agent}), yours until ${b.accept ? "now" : "an owner or admin accepts it"}${renamed(x.name ?? "", b.name)}`, ...conns(b.connections, b.may), `Rights: ${x.scopes.join(", ")}`, ...tw.handoverWarnings, "From then on it isn't yours: you can't take it back, and it goes on when you leave"];
  }
  const o = tw.agentOffers.get(agent);
  const b = target.body as S["AgentOfferAnswer"];
  if (!o || o.id !== b.offer) return [];
  return [`Agent: ${o.name} (${agent}), offered by ${nameOf(o.by)}${renamed(o.name, b.name)}`, ...conns(o.connections.map((c) => c.id), Object.fromEntries(o.connections.flatMap((c) => (c.may ? [[c.id, c.may]] : [])))), `Rights: ${o.scopes.join(", ")}`, ...(o.policy_warnings ?? []), "It belongs to the workspace from then on, and you are who to ask about it"];
}

/** keptNotice is what a loosening by somebody else left with a personal connection. */
export const keptNotice = { kept: ["Other changes was Ask first"], loosened: ["rule ask-mails (ask) is gone or less restrictive"] };

/** teamControl is the tests' /__mock/team: who the sessions are, the personal connection, the team approvals and
 * data rules, the two-person rule, the provider requirement, and a fresh invite (its token in the answer). */
export function teamControl(tw: TeamWorld, d: TeamDeps, b: { alone?: boolean; offer?: boolean; agent?: string; agentEnded?: boolean; responsibleGone?: boolean; asksBob?: boolean; keyIn?: boolean; handoverWarning?: string; roleRule?: string; roleOutcome?: string; onlyBobs?: string; onlyOwners?: string; allPersonal?: boolean; viewer?: "owner" | "member"; personal?: boolean; kept?: boolean; loosened?: boolean; fullBefore?: boolean; pinned?: boolean; approvals?: boolean; dataRules?: boolean; twoPerson?: "on" | "off" | "undecided"; idpRequired?: boolean; leavingFails?: boolean; invite?: string }) {
  const now = Date.now();
  if (b.viewer) for (const s of d.sessions.values()) s.user = b.viewer === "member" ? bobID : ownerID;
  if (b.alone) for (const u of [...tw.users.values()]) if (u.id !== ownerID) tw.users.delete(u.id);
  if (b.agent) {
    const x = [...d.connections.values()].find((c) => c.scope === "shared" && c.status === "active")!;
    const id = "agt_" + "nightly".repeat(4).slice(0, 26);
    tw.agents.set(id, { id, name: b.agent, created_at: iso(now - 86400e3), responsible: b.asksBob ? bobID : adaID, every_shared: false, connections: [{ id: x.id, label: x.label, connector: x.connector, usable: true }], scopes: ["ops:read", "catalog:read", "events:read", "events:watch"], drafts: 2, access: { ends_at: iso(now + 30 * 86400e3), unless_used: true, soon: false, until_ended: false } });
    if (b.responsibleGone) tw.users.get(adaID)!.status = "left";
    if (b.agentEnded) delete tw.agents.get(id)!.access;
  }
  if (b.handoverWarning) tw.handoverWarnings = [b.handoverWarning];
  if (b.offer) {
    const x = [...d.connections.values()].find((c) => c.scope === "shared" && c.status === "active")!;
    tw.agentOffers.set(bobsAgent, { id: "aof_" + b32(26), agent: bobsAgent, name: "deploy-bot", by: bobID, policy_warnings: tw.handoverWarnings, requires_named_connections: true, every_shared: false, connections: [{ id: x.id, label: x.label, connector: x.connector, may: ["read"] }], scopes: ["ops:read", "catalog:read"], created_at: iso(now - 3600e3), expires_at: iso(now + 6 * 86400e3) });
  }
  if (b.keyIn) for (const a of tw.agents.values()) delete a.awaits_key; // the machine has entered the code
  if (b.roleRule) tw.roleRules = [{ rule: b.roleRule, outcome: b.roleOutcome ?? "deny", data: false, connections: ["work-github"], agents: [] }];
  if (b.onlyBobs) tw.members.set(b.onlyBobs, { everyone: false, users: [bobID] });
  if (b.onlyOwners) tw.members.set(b.onlyOwners, { everyone: false, users: [ownerID] });
  if (b.allPersonal) for (const c of d.connections.values()) Object.assign(c, { scope: "personal", owner: ownerID });
  if (b.twoPerson) tw.twoPerson = b.twoPerson === "undecided" ? undefined : b.twoPerson;
  if (b.idpRequired !== undefined) tw.idpRequired = b.idpRequired;
  if (b.loosened) tw.loosened.add(bobMailID);
  tw.pinned = !!b.pinned;
  tw.leavingFails = !!b.leavingFails;
  if (b.fullBefore) tw.policies.set(bobMailID, { entry: { shortcut: "full-access", rules: [] }, version: 1 });
  if (b.personal) {
    const gmail = [...d.connections.values()].find((c) => c.connector === "google");
    d.connections.set(bobMailID, { ...(gmail ?? ({} as S["Connection"])), id: bobMailID, label: "bob-mail", connector: "google", connector_major: 1, scope: "personal", owner: bobID, owner_name: "Bob Member", status: "active", health: "ok", created_at: iso(now - 86400e3), ...(b.kept ? { keeps_settings_since: iso(now - 3600e3) } : {}) });
  }
  if (b.dataRules) {
    const doc = d.policy.active().document as { masking?: Record<string, unknown> } | undefined;
    if (doc) {
      doc.masking = {
        ...(doc.masking ?? {}),
        rules: [
          { name: "drop-newsletters", match: { connection: "inbox", from: ["*@news.example"] }, action: "drop", unit: "item" },
          { name: "withhold-iban", match: { detector: { name: "iban" } }, action: "withhold", ttl: "720h" },
        ],
        locks: [{ connection: "inbox", never_pass: ["otp", "auth_link"] }],
      };
    }
  }
  if (b.approvals) {
    const base = (a: Partial<S["Approval"]> & Pick<S["Approval"], "id" | "op" | "summary">): S["Approval"] => ({
      call: "call_" + b32(26),
      requester: { root: ownerID, leaf: "agt_codingagentcodingagentco", chain: [ownerID, "agt_codingagentcodingagentco"] },
      session: "ws_sessionsessionsessionsess",
      connection: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb",
      target: a.connection === "" ? mockWorkspace : (a.connection ?? "con_bbbbbbbbbbbbbbbbbbbbbbbbbb"),
      connection_label: "work-github",
      tier: "op",
      action: "call",
      effects: [],
      critical: false,
      status: "pending",
      can_decide: true,
      created_at: iso(now - 20e3),
      expires_at: iso(now + 86400e3),
      ...a,
    });
    d.approvals.set(
      releaseID,
      base({
        id: releaseID,
        op: "kelso.content.release@1",
        action: "release",
        summary: "Release a value withheld (iban) from work-github to the agent that asked",
        bind: { withheld_id: "w_ibanibanibanibanib" },
        single_reason: "internal",
        context: { taint: "base" },
        preview: { text: "IBAN DE89 •••• •••• •••• •••• 00", risk_notes: ["Approving gives this value to the agent that asked, once. Its session stays tainted."] },
      }),
    );
    d.approvals.set(
      quorumID,
      base({
        id: quorumID,
        op: "github.pull.merge@1",
        summary: "Merge PR acme/api#415 into main",
        effects: ["outward", "irreversible"],
        categories: ["high_risk"],
        single_reason: "high_risk",
        critical: true,
        quorum: 2,
        pending_reason: "quorum_incomplete",
        bind: { owner: "acme", repo: "api", number: "415" },
        decisions: [{ by: adaID, level: "top", verdict: "approve", at: iso(now - 10e3) }],
        preview: { before: "main @ 3f2a9c1", after: "main @ 3f2a9c1 + 2 commits from fix/cache" },
      }),
    );
  }
  if (b.invite) {
    const s = tw.newInvite(b.invite, ownerID);
    return { token: s.token, url: `${d.origin}/invite#${s.token}` };
  }
  return { ok: true };
}
