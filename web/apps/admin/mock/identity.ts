// The mock gateway's identity part: the confirmation method and its settings (ADR-0027), the workspace's
// upstream provider (ADR-0026), confirmation challenges in either method (/v1/confirm), the round trip to the
// provider and its callback, and the user's linked identities. It follows the gateway where the web admin's safety
// depends on it: an upstream step-up is spent once and only for the request it was created for, a floor action needs
// its passkey half after the provider's, the callback needs the browser's binder cookie, a change of the settings or
// a weakening of the provider is held for a second owner or admin (202) and refused with one (host_only), and the
// provider's discovery naming new hosts is refused until they are accepted. The provider itself is a page on a second
// origin (mock/server.ts), so the popup loses its opener as it does at a real provider. Not shipped: the build
// includes only src/.

import { b64url, type Schemas, stepup } from "@kelso/sdk-ts";

import { MockError } from "./verify";

type S = Schemas;
type Method = S["ConfirmMethod"];

/** The routes' handler context, as world.ts's route() gives it. */
export interface Ctx {
  req: Request;
  url: URL;
  params: Record<string, string>;
  body: unknown;
  session: string | null;
}
type Handler = (c: Ctx) => Promise<Response | unknown> | Response | unknown;
export type Route = (method: "GET" | "POST" | "PUT" | "DELETE", template: string, opts: { auth?: boolean; stepUp?: boolean; status?: number }, fn: Handler) => void;

/** What the identity part needs of the rest of the world. */
export interface IdentityDeps {
  origin: string;
  user: () => string;
  requestOptions(challenge: string): Record<string, unknown>;
  assertion(credentialID: string, clientDataJSON: string, authenticatorData: string, signature: string, challenge: string): Promise<unknown>;
  passkeys(): number;
  /** caller checks a request's DPoP proof once: the key's thumbprint, and the session its cookie names when that
   * session is bound to the same key. */
  caller(req: Request): Promise<{ jkt: string; session: string | null }>;
  /** startSession starts a session bound to jkt and answers its Set-Cookie value. */
  startSession(jkt: string): string;
  spendEnrolCode(code: string): boolean;
  hold(op: string, summary: string, reasons: string[], bind: Record<string, string>): S["Approval"];
  decide(ids: string[]): Promise<void>;
  /** floorApprovals reports whether any of the approvals is a floor action's (a critical op). */
  floorApprovals(ids: string[]): boolean;
  /** inviteLink begins the round trip that joins by an invite (purpose link with invite; mock/team.ts). */
  inviteLink(c: Ctx): Promise<unknown>;
}

const iso = (ms: number) => new Date(ms).toISOString();
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const b32 = "abcdefghijklmnopqrstuvwxyz234567";
const newID = (prefix: string) => prefix + Array.from(rnd(26), (x) => b32[x % 32]).join("");

export const binderCookie = "__Host-kelso_upstream";
const challengeTTL = 5 * 60_000;

/** The routes whose step-up is a floor action (gateway/internal/confirm/floor.go floorAlways, the mock's part). */
const floorRoutes = new Set(["PUT /v1/admin/settings/confirmations", "POST /v1/admin/identity-providers", "PUT /v1/admin/identity-providers/{idp}", "DELETE /v1/admin/identity-providers/{idp}", "DELETE /v1/me/passkeys/{passkey}", "POST /v1/me/passkeys"]);

interface Challenge {
  id: string;
  purpose: S["ConfirmRequest"]["purpose"];
  reference: string;
  method: Method;
  floor: boolean;
  status: S["ConfirmStatus"]["status"];
  user: string;
  /** The WebAuthn challenge a passkey (or a floor action's passkey half) signs. */
  passkey?: string;
  approvals?: string[];
  details?: string[];
  expires: number;
  spent?: boolean;
}

interface Flow {
  purpose: S["UpstreamBeginRequest"]["purpose"];
  binder: string;
  returnTo: string;
  challenge?: string;
  jkt?: string;
  /** The member an enrol code names, or the signed-in user linking. */
  user?: string;
  code?: string;
  expires: number;
}

interface StoredIdp {
  p: S["IdentityProvider"];
  version: number;
}

/** The provider's hosts, as its discovery document names them. */
const providerHosts = ["idp.example"];

export class IdentityWorld {
  /** The gateway's origin, where the provider sends the browser back. */
  origin: string;
  constructor(origin: string) {
    this.origin = origin;
  }
  settings: S["ConfirmationSettings"] = { method: "passkey", floor_passkey: false, allow_password_only: false };
  /** The workspace's owners and admins: with one, a held change has nobody to ask (host_only). */
  admins = 1;
  idp: StoredIdp | null = null;
  identities: S["LinkedIdentity"][] = [];
  challenges = new Map<string, Challenge>();
  flows = new Map<string, Flow>();
  /** The provider's origin (the second loopback server), set by mock/server.ts. */
  providerOrigin = "http://127.0.0.1:9";
  /** The hosts the provider's discovery names now (a test changes them to see upstream_hosts_changed). */
  discoveryHosts = providerHosts;
  /** Spent upstream step-ups, oldest first, for the tests: each request the gateway let through. */
  spent: { id: string; reference: string }[] = [];
  /** The provider's account the next sign-in there answers as (a test sets it). */
  subject = "owner-1";
  /** A failure kind the gateway's next callback answers with after the provider signed in (a test sets it). */
  failNext = "";

  seed(now: number) {
    this.settings = { method: "passkey", floor_passkey: false, allow_password_only: false };
    this.admins = 1;
    this.idp = {
      version: 1,
      p: {
        id: "idp_acmeacmeacmeacmeacmeacmeac",
        display_name: "Acme SSO",
        issuer: "https://idp.example",
        client_id: "kelso-acme",
        client_auth: "client_secret_basic",
        client_secret_set: true,
        acr_any: [],
        amr_any: ["mfa"],
        skew_seconds: 60,
        allow_private_network: false,
        signin_prompt_login: true,
        recheck_interval_seconds: 3600,
        offline_access: false,
        reauth_interval_seconds: 604800,
        allowed_hosts: [...providerHosts],
        created_at: iso(now - 86400e3),
      },
    };
    this.identities = [];
    this.challenges.clear();
    this.flows.clear();
    this.discoveryHosts = providerHosts;
    this.spent = [];
    this.subject = "owner-1";
    this.failNext = "";
  }

  /** setMethod writes the settings as the host command does: at once, recording when the method changed. */
  setSettings(next: S["ConfirmationSettings"], now = Date.now()) {
    const changed = next.method !== this.settings.method;
    const at = changed ? iso(now) : this.settings.method_changed_at;
    this.settings = { method: next.method, floor_passkey: next.floor_passkey ?? false, allow_password_only: next.allow_password_only ?? false, ...(at ? { method_changed_at: at } : {}) };
    // Every change ends the open challenges (ADR-0027 §4).
    for (const ch of this.challenges.values()) if (ch.status === "pending" || ch.status === "upstream_ok") ch.status = "expired";
  }

  /** method is everyone's: the mock keeps no sign-in strength per person, so per_person confirms with a passkey. */
  method(): Method {
    return this.settings.method === "upstream" ? "upstream" : "passkey";
  }

  floorOn(): boolean {
    return this.settings.method !== "passkey" && this.settings.floor_passkey === true;
  }

  /** create makes a challenge in the workspace's method. */
  create(purpose: Challenge["purpose"], reference: string, user: string, opts: { floor?: boolean; approvals?: string[]; passkey?: string; details?: string[] } = {}): Challenge {
    const method = this.method();
    const floor = method === "upstream" && this.floorOn() && opts.floor === true;
    const ch: Challenge = {
      id: newID("cch_"),
      purpose,
      reference,
      method,
      floor,
      status: "pending",
      user,
      expires: Date.now() + challengeTTL,
      ...(method === "passkey" || floor ? { passkey: opts.passkey ?? b64url.encode(rnd(32)) } : {}),
      ...(opts.approvals ? { approvals: opts.approvals } : {}),
      ...(opts.details?.length ? { details: opts.details } : {}),
    };
    this.challenges.set(ch.id, ch);
    return ch;
  }

  get(id: string, user: string): Challenge {
    const ch = this.challenges.get(id);
    if (!ch || ch.user !== user) throw new MockError(404, "not_found");
    if (ch.expires < Date.now() && (ch.status === "pending" || ch.status === "upstream_ok")) ch.status = "expired";
    return ch;
  }

  /** spendStepUp checks an upstream step-up for the request whose hash is reference, once, as the gateway does. */
  spendStepUp(id: string, reference: string, user: string) {
    if (this.method() !== "upstream") throw new MockError(409, "confirmation_method_mismatch", "this workspace confirms with a passkey");
    const ch = this.challenges.get(id);
    if (!ch || ch.user !== user || ch.purpose !== "step_up" || ch.spent) throw new MockError(401, "step_up_required", "challenge unknown or used");
    if (ch.reference !== reference) throw new MockError(401, "step_up_required", "request hash mismatch");
    if (ch.status === "upstream_ok") throw new MockError(403, "floor_passkey_required");
    if (ch.status !== "confirmed") throw new MockError(401, "step_up_required", "not confirmed");
    ch.spent = true;
    this.spent.push({ id, reference });
  }

  status(ch: Challenge): S["ConfirmStatus"] {
    return { challenge_id: ch.id, status: ch.status, method: ch.method, expires_at: iso(ch.expires) };
  }
}

/** isFloorStepUp says whether a step-up request is a floor action (the mock's part of FloorRoutes). */
export function isFloorStepUp(r: stepup.StepUpTarget, passkeys: number): boolean {
  const key = `${r.method} ${r.route}`;
  if (key === "POST /v1/me/passkeys") return passkeys > 0; // a first passkey can't be
  return floorRoutes.has(key);
}

const cookieOf = (req: Request, name: string) => {
  for (const part of (req.headers.get("Cookie") ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
};

/** acceptsMore is the gateway's: a claim list that required something accepts more when emptied or widened. */
const acceptsMore = (cur: string[] | undefined, next: string[] | undefined) => {
  const c = cur ?? [];
  const n = next ?? [];
  return c.length !== 0 && (n.length === 0 || n.some((x) => !c.includes(x)));
};

/** heldOf lists why an update waits for a second owner or admin (gateway upstream.widens and heldOf). */
function heldOf(cur: S["IdentityProvider"], b: S["IdentityProviderInput"], hostsAdded: boolean): string[] {
  const held: string[] = [];
  if (b.issuer !== cur.issuer) held.push("issuer");
  if (b.client_id !== cur.client_id) held.push("client_id");
  if (b.client_auth !== cur.client_auth) held.push("client_auth");
  if (acceptsMore(cur.acr_any, b.acr_any)) held.push("acr_any");
  if (acceptsMore(cur.amr_any, b.amr_any)) held.push("amr_any");
  if (b.skew_seconds > (cur.skew_seconds ?? 0)) held.push("skew_seconds");
  if (hostsAdded) held.push("accept_hosts");
  return held;
}

export function identityRoutes(iw: IdentityWorld, d: IdentityDeps, route: Route) {
  const B = <T>(c: Ctx) => (c.body ?? {}) as T;
  const invalid = (detail: string) => new MockError(400, "invalid_input", detail);

  // Confirmations in the workspace's method (ADR-0027; gateway httpapi/confirm.go).
  route("POST", "/v1/confirm", {}, async (c) => {
    const b = B<S["ConfirmRequest"]>(c);
    if (!["step_up", "approval", "connection", "link"].includes(b.purpose) || typeof b.reference !== "string") throw invalid("purpose, reference");
    let floor = false;
    let details: string[] | undefined;
    if (b.purpose === "step_up") {
      const r = b.request as unknown as stepup.StepUpTarget | undefined;
      if (!r || typeof r.method !== "string" || typeof r.route !== "string") throw invalid("request");
      const target = { workspace: r.workspace, method: r.method, route: r.route, params: r.params ?? {}, body: r.body ?? null, expected_version: r.expected_version ?? null };
      if ((await stepup.requestHash(target)) !== b.reference) throw invalid("reference does not match the request");
      floor = isFloorStepUp(target, d.passkeys());
      if (target.method === "PUT" && target.route === "/v1/admin/settings/confirmations") {
        const body = target.body as S["ConfirmationSettings"] | null;
        details = [`Confirmations: ${iw.settings.method} → ${body?.method ?? "?"}`, `Floor passkey: ${body?.floor_passkey ? "on" : "off"}`];
      }
    } else if (b.purpose === "link") {
      if (iw.method() !== "passkey") throw new MockError(409, "confirmation_method_mismatch", "a new link needs an enrol code or an invite while confirmations use the provider");
    } else throw invalid("purpose: approvals and connections are confirmed from their statements");
    if (floor && iw.floorOn() && d.passkeys() === 0) throw new MockError(403, "floor_passkey_required", "a floor action needs a passkey as well: register one first");
    const ch = iw.create(b.purpose, b.reference, d.user(), { floor, ...(details ? { details } : {}) });
    const options = ch.passkey ? { challenge_id: ch.id, public_key: d.requestOptions(ch.passkey), ...(ch.details ? { details: ch.details } : {}) } : ch.details ? { challenge_id: ch.id, public_key: {}, details: ch.details } : undefined;
    return { challenge_id: ch.id, method: ch.method, ...(ch.floor ? { floor: true } : {}), ...(options ? { options } : {}), expires_at: iso(ch.expires) } satisfies S["ConfirmChallenge"];
  });
  route("GET", "/v1/confirm/{challenge_id}", {}, (c) => iw.status(iw.get(c.params.challenge_id!, d.user())));
  route("POST", "/v1/confirm/{challenge_id}/passkey", {}, async (c) => {
    const ch = iw.get(c.params.challenge_id!, d.user());
    const b = B<{ challenge_id: string; credential: { rawId: string; response: { clientDataJSON: string; authenticatorData: string; signature: string } } }>(c);
    if (b.challenge_id !== ch.id) throw invalid("challenge_id");
    if (!ch.passkey) throw new MockError(409, "confirmation_method_mismatch", "this challenge is confirmed at the provider");
    if (ch.method === "upstream" && ch.status !== "upstream_ok") throw new MockError(409, "conflict", "confirm at the provider first");
    if (ch.method === "passkey" && ch.status !== "pending") throw new MockError(409, "conflict", ch.status);
    const r = b.credential.response;
    await d.assertion(b.credential.rawId, r.clientDataJSON, r.authenticatorData, r.signature, ch.passkey);
    ch.status = "confirmed";
    if (ch.purpose === "approval" && ch.approvals) await d.decide(ch.approvals);
    return iw.status(ch);
  });

  // The round trip to the provider (gateway httpapi/upstream.go BeginUpstream, UpstreamCallback).
  route("POST", "/v1/auth/upstream/begin", { auth: false }, async (c) => {
    const b = B<S["UpstreamBeginRequest"]>(c);
    if (b.purpose === "link" && b.invite) return d.inviteLink(c);
    if (!iw.idp) throw new MockError(404, "not_found", "the workspace has no identity provider");
    const ret = b.return_to ?? "/";
    if (!ret.startsWith("/") || ret.startsWith("//") || ret.includes("\\") || ret.length > 512) throw invalid("return_to must be a path on this origin");
    const flow: Flow = { purpose: b.purpose, binder: cookieOf(c.req, binderCookie) ?? b64url.encode(rnd(24)), returnTo: ret, expires: Date.now() + challengeTTL };
    const enrol = !!b.enrol_code;
    const { jkt, session } = await d.caller(c.req);
    if (b.purpose === "sign_in") {
      if (enrol || b.challenge_id) throw invalid("sign_in takes neither enrol_code nor challenge_id");
      flow.jkt = jkt;
    } else if (b.purpose === "link" && enrol && !b.challenge_id) {
      flow.jkt = jkt;
      if (!d.spendEnrolCode(b.enrol_code!)) throw new MockError(401, "unauthenticated", "enrol code");
      flow.user = d.user();
    } else if (b.purpose === "link" && !enrol && b.challenge_id && session) {
      const ch = iw.get(b.challenge_id, d.user());
      if (ch.purpose !== "link" || ch.status !== "confirmed" || ch.spent) throw invalid("challenge_id: confirm the link with your passkey first");
      ch.spent = true;
      flow.user = d.user();
    } else if (b.purpose === "confirm" && !enrol && b.challenge_id && session) {
      const ch = iw.get(b.challenge_id, d.user());
      if (ch.method !== "upstream") throw new MockError(409, "confirmation_method_mismatch");
      if (ch.status !== "pending") throw new MockError(409, "conflict", `the confirmation is ${ch.status}`);
      flow.challenge = ch.id;
    } else throw invalid(b.purpose === "confirm" ? "confirm takes a session and its challenge_id" : "link takes an enrol_code, or a session and its link confirmation (challenge_id)");
    const state = b64url.encode(rnd(24));
    iw.flows.set(state, flow);
    const u = new URL("/authorize", iw.providerOrigin);
    u.searchParams.set("client_id", iw.idp.p.client_id);
    u.searchParams.set("redirect_uri", `${d.origin}/auth/upstream/callback`);
    u.searchParams.set("state", state);
    u.searchParams.set("prompt", "login");
    const res = Response.json({ url: u.href, expires_at: iso(flow.expires) } satisfies S["UpstreamBeginResponse"]);
    res.headers.append("Set-Cookie", `${binderCookie}=${flow.binder}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${challengeTTL / 1000}`);
    return res;
  });
  route("GET", "/auth/upstream/callback", { auth: false }, async (c) => {
    const q = c.url.searchParams;
    const state = q.get("state") ?? "";
    const flow = iw.flows.get(state);
    iw.flows.delete(state);
    // A failure sends a browser's navigation to the failure page with its kind and the path the round trip would have
    // returned to (gateway httpapi/upstream.go callbackFailed); any other client reads the problem. A refused
    // confirmation stays pending at the gateway: the failure page tells the waiting page.
    const nav = (c.req.headers.get("Sec-Fetch-Mode") ?? (c.req.headers.get("Accept")?.includes("text/html") ? "navigate" : "")) === "navigate";
    const fail = (status: number, code: string, detail: string, kind: string): Response => {
      if (!nav) throw new MockError(status, code, detail);
      const u = new URL("/upstream/failed", d.origin);
      u.searchParams.set("reason", kind);
      if (flow) u.searchParams.set("to", flow.returnTo);
      return new Response(null, { status: 303, headers: { Location: u.href } });
    };
    if (!flow || flow.expires < Date.now()) return fail(400, "upstream_auth_failed", "unknown or expired state", "expired");
    // The binder (ADR-0027 §2): the browser that began is the one that comes back.
    if (cookieOf(c.req, binderCookie) !== flow.binder) return fail(400, "upstream_auth_failed", "binder", "other_browser");
    if (q.get("error")) return fail(401, "upstream_auth_failed", q.get("error")!, "provider");
    if (!flow.code || q.get("code") !== flow.code) return fail(401, "upstream_auth_failed", "code", "refused");
    if (q.get("iss") !== iw.idp?.p.issuer) return fail(401, "upstream_auth_failed", "iss", "refused");
    if (iw.failNext) {
      const kind = iw.failNext;
      iw.failNext = "";
      return fail(401, kind === "stale" ? "confirmation_stale" : "upstream_auth_failed", kind, kind);
    }
    const headers: Record<string, string> = { Location: d.origin + flow.returnTo };
    const res = new Response(null, { status: 303, headers });
    if (flow.purpose === "confirm") {
      const ch = iw.challenges.get(flow.challenge!);
      if (!ch || ch.status !== "pending") return fail(409, "conflict", "the confirmation ended", "refused");
      ch.status = ch.floor ? "upstream_ok" : "confirmed";
      if (ch.status === "confirmed" && ch.purpose === "approval" && ch.approvals) await d.decide(ch.approvals);
      return res;
    }
    const linked = iw.identities.find((x) => x.subject === iw.subject);
    if (flow.purpose === "sign_in") {
      if (!linked) return fail(401, "unauthenticated", "this account at the provider isn't linked to a member", "not_accepted");
      linked.last_auth_at = iso(Date.now());
      res.headers.append("Set-Cookie", d.startSession(flow.jkt!));
      return res;
    }
    if (linked) return fail(409, "conflict", "this account at the provider is linked already", "not_accepted");
    iw.identities.push({ id: newID("uid_"), idp: iw.idp!.p.id, issuer: iw.idp!.p.issuer, subject: iw.subject, email: `${iw.subject}@idp.example`, created_at: iso(Date.now()), last_auth_at: iso(Date.now()) });
    if (flow.jkt) res.headers.append("Set-Cookie", d.startSession(flow.jkt));
    return res;
  });

  route("GET", "/v1/me/identities", {}, () => ({ items: iw.identities }) satisfies S["LinkedIdentityPage"]);
  route("DELETE", "/v1/me/identities/{identity}", { stepUp: true, status: 204 }, (c) => {
    const i = iw.identities.findIndex((x) => x.id === c.params.identity);
    if (i < 0) throw new MockError(404, "not_found");
    if (iw.method() === "upstream" && iw.identities.length === 1) throw new MockError(409, "conflict", "the last link confirms everything you do while confirmations use the provider");
    iw.identities.splice(i, 1);
    return new Response(null, { status: 204 });
  });

  // The confirmation settings (gateway confirm/settings.go Change).
  route("GET", "/v1/admin/settings/confirmations", {}, () => iw.settings);
  route("PUT", "/v1/admin/settings/confirmations", { stepUp: true }, (c) => {
    const b = B<S["ConfirmationSettings"]>(c);
    if (b.method !== "passkey" && b.method !== "upstream") throw invalid("method must be passkey or upstream");
    const next = { method: b.method, floor_passkey: b.floor_passkey ?? false, allow_password_only: b.allow_password_only ?? false };
    const cur = iw.settings;
    if (next.allow_password_only && !cur.allow_password_only && !b.acknowledged) throw invalid("allow_password_only needs the acknowledgement that a password alone at the provider would confirm (acknowledged)");
    if (next.method === cur.method && next.floor_passkey === (cur.floor_passkey ?? false) && next.allow_password_only === (cur.allow_password_only ?? false)) return cur;
    if (next.method === "upstream" && !iw.idp) throw new MockError(409, "conflict", "add the workspace's upstream provider first (kelso-gateway admin upstream set)");
    if (iw.admins < 2) throw new MockError(403, "host_only", "with one owner or admin the confirmation settings change only with kelso-gateway admin confirmations set");
    const why: string[] = [];
    if (cur.method !== next.method) why.push(`every confirmation moves from ${cur.method} to ${next.method}`);
    if (cur.floor_passkey && !next.floor_passkey) why.push("floor actions would no longer need a passkey as well");
    if (!cur.allow_password_only && next.allow_password_only) why.push("a password alone at the provider would confirm");
    const a = d.hold("kelso.settings.confirmations@1", "Change how confirmations work", why.length ? why : ["floor actions would need a passkey as well"], { method: next.method, floor_passkey: next.floor_passkey ? "on" : "off", allow_password_only: String(next.allow_password_only) });
    return Response.json(a, { status: 202 });
  });

  // The workspace's provider (gateway upstream/provider.go).
  const etag = (x: StoredIdp) => `"idp-${x.version}"`;
  const idpOf = (c: Ctx) => {
    if (!iw.idp || iw.idp.p.id !== c.params.idp) throw new MockError(404, "not_found");
    return iw.idp;
  };
  const check = (b: S["IdentityProviderInput"]) => {
    if (!/^https:\/\/[^/?#]+/.test(b.issuer ?? "")) throw invalid("issuer: an https URL");
    if (!b.client_id) throw invalid("client_id");
    if (b.client_auth !== "client_secret_basic" && b.client_auth !== "private_key_jwt") throw invalid("client_auth");
    if (!(b.skew_seconds >= 0 && b.skew_seconds <= 120)) throw invalid("skew_seconds must be 0 to 120");
  };
  const settingsOf = (b: S["IdentityProviderInput"]) => ({
    ...(b.display_name ? { display_name: b.display_name } : {}),
    issuer: b.issuer,
    client_id: b.client_id,
    client_auth: b.client_auth,
    acr_values: b.acr_values ?? [],
    acr_any: b.acr_any ?? [],
    amr_any: b.amr_any ?? [],
    skew_seconds: b.skew_seconds,
    allow_private_network: b.allow_private_network,
    signin_prompt_login: b.signin_prompt_login,
    recheck_interval_seconds: b.recheck_interval_seconds,
    offline_access: b.offline_access,
    reauth_interval_seconds: b.reauth_interval_seconds,
  });
  route("GET", "/v1/admin/identity-providers", {}, () => ({ items: iw.idp ? [iw.idp.p] : [] }) satisfies S["IdentityProviderPage"]);
  route("GET", "/v1/admin/identity-providers/{idp}", {}, (c) => {
    const x = idpOf(c);
    return Response.json(x.p, { headers: { ETag: etag(x) } });
  });
  // A change held for a second owner or admin carries no secret (gateway upstream.holdChange); with one, host_only.
  const holdIdp = (summary: string, why: string[], bind: Record<string, string>, b: S["IdentityProviderInput"]) => {
    if (b.client_secret) throw invalid("this change waits for a second owner or admin and carries no secret: set client_secret once it ran");
    if (iw.admins < 2) throw new MockError(403, "host_only", "with one owner or admin this change is made with kelso-gateway admin upstream set");
    return Response.json(d.hold("kelso.settings.idp@1", summary, why, bind), { status: 202 });
  };
  // Adding a provider through the API is held in either method: removing one and adding a weaker one would
  // otherwise make the changes PUT holds.
  route("POST", "/v1/admin/identity-providers", { stepUp: true, status: 201 }, (c) => {
    const b = B<S["IdentityProviderInput"]>(c);
    check(b);
    if (iw.idp) throw new MockError(409, "conflict", "the workspace has a provider");
    return holdIdp(`Add identity provider ${b.display_name ?? b.issuer}`, ["create"], { change: "create", issuer: b.issuer }, b);
  });
  route("PUT", "/v1/admin/identity-providers/{idp}", { stepUp: true }, (c) => {
    const cur = idpOf(c);
    if (c.req.headers.get("If-Match") && c.req.headers.get("If-Match") !== etag(cur)) throw new MockError(409, "conflict", "the provider changed; reload it");
    const b = B<S["IdentityProviderInput"]>(c);
    check(b);
    const newIssuer = b.issuer !== cur.p.issuer;
    if ((newIssuer || b.client_id !== cur.p.client_id || b.client_auth !== cur.p.client_auth) && iw.method() !== "passkey") throw new MockError(403, "host_only", "issuer and client change only with kelso-gateway admin upstream set while confirmations use the provider");
    const hostsAdded = !newIssuer && iw.discoveryHosts.some((h) => !cur.p.allowed_hosts.includes(h));
    const sameSet = (a: string[] | undefined, x: string[]) => !!a && a.length === x.length && a.every((h) => x.includes(h));
    if (hostsAdded && !sameSet(b.accept_hosts, iw.discoveryHosts)) throw new MockError(409, "upstream_hosts_changed", "the discovery document names hosts that aren't pinned; accept them with accept_hosts: " + iw.discoveryHosts.join(", "));
    const held = heldOf(cur.p, b, hostsAdded);
    if (held.length) return holdIdp(`Change identity provider ${cur.p.display_name ?? cur.p.issuer}`, held, { change: "update", idp: cur.p.id, held: held.join(",") }, b);
    cur.version++;
    cur.p = { ...cur.p, ...settingsOf(b), client_secret_set: b.client_secret ? true : cur.p.client_secret_set, allowed_hosts: [...iw.discoveryHosts] };
    return Response.json(cur.p, { headers: { ETag: etag(cur) } });
  });
  route("DELETE", "/v1/admin/identity-providers/{idp}", { stepUp: true, status: 204 }, (c) => {
    idpOf(c);
    if (iw.method() === "upstream") throw new MockError(409, "conflict", "confirmations use this provider: switch them to passkey first");
    iw.idp = null;
    iw.identities = [];
    return new Response(null, { status: 204 });
  });
}

/** The fake provider's pages, on the second origin: a sign-in page and its answers. */
export function providerPage(iw: IdentityWorld, url: URL): { status: number; headers: Record<string, string>; body: string } {
  const state = url.searchParams.get("state") ?? "";
  const flow = iw.flows.get(state);
  const back = (q: Record<string, string>) => {
    const u = new URL("/auth/upstream/callback", iw.origin);
    for (const [k, v] of Object.entries(q)) u.searchParams.set(k, v);
    return { status: 303, headers: { Location: u.href }, body: "" };
  };
  if (url.pathname === "/authorize") {
    if (!flow) return { status: 400, headers: { "Content-Type": "text/plain" }, body: "unknown state" };
    const esc = (s: string) => s.replace(/[&<>"]/g, (ch) => `&#${ch.charCodeAt(0)};`);
    const body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Acme SSO</title><meta name="viewport" content="width=device-width"></head><body><main><h1>Acme SSO</h1><p>Sign in to continue to kelso.</p><form method="post" action="/approve"><input type="hidden" name="state" value="${esc(state)}"><button type="submit">Sign in as ${esc(iw.subject)}</button></form><form method="post" action="/deny"><input type="hidden" name="state" value="${esc(state)}"><button type="submit">Cancel</button></form></main></body></html>`;
    return { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" }, body };
  }
  if (url.pathname === "/approve" || url.pathname === "/deny") {
    if (!flow) return { status: 400, headers: { "Content-Type": "text/plain" }, body: "unknown state" };
    if (url.pathname === "/deny") return back({ state, error: "access_denied" });
    flow.code = b64url.encode(rnd(24));
    return back({ state, code: flow.code, iss: iw.idp?.p.issuer ?? "" });
  }
  return { status: 404, headers: { "Content-Type": "text/plain" }, body: "not found" };
}
