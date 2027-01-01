// The mock gateway's apps part: registered apps (ADR-0031), the consent's connections, the user's connected
// apps, and the watches and subscriptions an admin sees (23 Events and watches). It follows the gateway where the
// web admin's safety depends on it: registration always needs a step-up bound to the request, a change needs one
// exactly when it widens (the gateway's list in gateway/internal/apps/admin.go), a consent for an app must name the
// connections the user left ticked and only offered ones, and revoking or disabling an app pauses its watches and
// deletes its subscriptions. Not shipped: the build includes only src/.

import { b64url, type Schemas, stepup } from "@kelso/sdk-ts";

import { MockError, mockWorkspace } from "./verify";

type S = Schemas;

/** The routes' handler signature, as world.ts's route() takes it. */
export interface Ctx {
  req: Request;
  url: URL;
  params: Record<string, string>;
  body: unknown;
}
type Handler = (c: Ctx) => Promise<Response | unknown> | Response | unknown;
export type Route = (method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", template: string, opts: { stepUp?: boolean; status?: number }, fn: Handler) => void;

/** What appRoutes needs of the world: the step-up challenge store and the passkey check. */
export interface StepUpWorld {
  take(challengeID: string | undefined, kind: "stepup"): { challenge: string; requestHash?: string };
  assertion(credentialID: string, clientDataJSON: string, authenticatorData: string, signature: string, challenge: string): Promise<unknown>;
}

const iso = (ms: number) => new Date(ms).toISOString();

export const boardApp = "app_boardboardboardboardboard";
export const digestApp = "app_digestdigestdigestdigest";
const githubCon = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";
const slackCon = "con_slackslackslackslackslacks";
const gmailCon = "con_gmailgmailgmailgmailgmailg";
const user = "usr_dddddddddddddddddddddddddd";
const otherUser = "usr_eeeeeeeeeeeeeeeeeeeeeeeeee";

/** The scopes an app may hold (gateway/internal/apps registry.go appScopes). */
const appScopes = ["catalog:read", "ops:read", "ops:write", "approvals:read", "approvals:wait", "approvals:decide", "approvals:read_all", "events:read", "events:watch", "agents:mint"];
/** The approval_max_age in force when none is set (35 Client approvals). */
const defaultApprovalMaxAge = 300;
const ageOf = (a: S["App"]) => a.approval_max_age || defaultApprovalMaxAge;
const appGrants: S["AppGrant"][] = ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"];
const taintRank: Record<string, number> = { none: 0, base: 1, high: 2 };

interface StoredApp {
  app: S["App"];
  jwks?: Record<string, unknown>;
  version: number;
}

/** wideningOf mirrors the gateway's widening(old, new): each reason is a code, never a value. */
export function wideningOf(old: StoredApp, next: StoredApp): string[] {
  const out: string[] = [];
  const sub = (a: readonly string[], b: readonly string[]) => a.every((x) => b.includes(x));
  if (old.app.automation === "automated" && next.app.automation === "interactive") out.push("automation: automated to interactive");
  if ((taintRank[next.app.mint_taint_floor ?? "none"] ?? 0) < (taintRank[old.app.mint_taint_floor ?? "none"] ?? 0)) out.push("mint_taint_floor lowered");
  if (!sub(next.app.scopes, old.app.scopes)) out.push("scopes added");
  if (!sub(next.app.grants, old.app.grants)) out.push("grants added");
  if (!sub(next.app.redirect_uris, old.app.redirect_uris)) out.push("redirect_uris added");
  if (JSON.stringify(next.jwks ?? null) !== JSON.stringify(old.jwks ?? null) || (next.app.jwks_url ?? "") !== (old.app.jwks_url ?? "")) out.push("keys changed");
  if (old.app.status === "disabled" && next.app.status === "active") out.push("re-enabled");
  if (next.app.signed_approval_decisions && !old.app.signed_approval_decisions) out.push("signed_approval_decisions turned on");
  if (ageOf(next.app) > ageOf(old.app)) out.push("approval_max_age raised");
  if (next.app.without_agent && !old.app.without_agent) out.push("without_agent turned on");
  return out;
}

const invalid = (detail: string) => new MockError(400, "invalid_input", detail);

function checkRedirect(u: string): boolean {
  try {
    const x = new URL(u);
    return x.protocol === "https:" && x.hostname !== "" && x.username === "" && x.password === "" && !u.includes("#");
  } catch {
    return false;
  }
}

/** check validates an app as the gateway's spec.check does. */
function check(a: StoredApp): void {
  const s = a.app;
  if (!/^[\x20-\x7e]{1,64}$/.test(s.name)) throw invalid("name: 1–64 printable characters");
  if (s.redirect_uris.length < 1 || s.redirect_uris.length > 10) throw invalid("redirect_uris: 1–10");
  if (!s.grants.length) throw invalid("grants: at least one");
  if (!s.scopes.length) throw invalid("scopes: at least one");
  if (s.automation !== "interactive" && s.automation !== "automated") throw invalid("automation is required: interactive or automated");
  if (s.without_agent && s.automation !== "interactive") throw invalid("without_agent needs automation interactive: automated says that a model may read under the app's token");
  if (s.level !== undefined && s.level !== "standard") throw invalid("level: an app's ceiling is standard");
  if (!((a.jwks === undefined) !== (s.jwks_url === undefined))) throw invalid("exactly one of jwks and jwks_url");
  if (s.redirect_uris.some((u, i) => !checkRedirect(u) || s.redirect_uris.indexOf(u) !== i)) throw invalid("redirect_uris: distinct absolute https URIs without fragment or userinfo");
  if (s.grants.some((g) => !appGrants.includes(g))) throw invalid("grants: authorization_code, refresh_token or token-exchange (device_code is not open to apps yet)");
  if (s.scopes.some((x) => !appScopes.includes(x))) throw invalid(`scopes: ${appScopes.join(", ")} (never http:raw or graphql:raw)`);
  if (!s.grants.includes("authorization_code")) throw invalid("grants: authorization_code, through which a user connects the app");
  if (s.jwks_url !== undefined && !checkRedirect(s.jwks_url)) throw invalid("jwks_url: an https URL");
  const age = s.approval_max_age ?? 0;
  if (!Number.isInteger(age) || age < 0 || age > 2147483647) throw invalid("approval_max_age: a positive number of seconds (0 for the default)");
  if (s.scopes.includes("approvals:decide") && !s.signed_approval_decisions) throw invalid("scopes: approvals:decide needs signed_approval_decisions on");
  if (s.scopes.includes("approvals:read_all") && (!s.signed_approval_decisions || !s.scopes.includes("approvals:decide"))) throw invalid("scopes: approvals:read_all needs signed_approval_decisions on and approvals:decide");
  if (a.jwks !== undefined && !Array.isArray((a.jwks as { keys?: unknown }).keys)) throw invalid("jwks: public EC P-256 or Ed25519 keys, each with a distinct kid; no symmetric or private keys");
}

const kinds: Record<string, S["WatchKind"][]> = {
  github: [
    { kind: "github.issue.changed", op: "github.issue.list@1", events: { "issue.updated": { class: "activity", cap_s: 300 }, "issue.commented": { class: "comment", cap_s: 60 } }, cadence: { min_s: 15, max_s: 60 } },
    { kind: "github.notification.received", op: "github.notification.list@1", events: { "notification.received": { class: "activity", cap_s: 300 } }, cadence: { min_s: 60, max_s: 300 } },
  ],
  slack: [{ kind: "slack.message.created", op: "slack.message.list@1", events: { "message.created": { class: "chat", cap_s: 30 } }, cadence: { min_s: 15, max_s: 30 }, streamed: true }],
  google: [{ kind: "google.message.received", op: "google.message.list@1", events: { "message.received": { class: "mail", cap_s: 60 } }, cadence: { min_s: 30, max_s: 60 } }],
};

export class AppsWorld {
  apps = new Map<string, StoredApp>();
  /** The user's consents by app. */
  consents = new Map<string, S["ConnectedApp"]>();
  watches = new Map<string, S["Watch"]>();
  subscriptions = new Map<string, S["Subscription"]>();
  /** The last consent decision's body, for tests: what the page sent. */
  lastConsent: { app: string; connections: string[]; rules: string[] } | undefined;

  seed(now: number) {
    const app = (a: Partial<S["App"]> & Pick<S["App"], "id" | "name">, jwks?: Record<string, unknown>): [string, StoredApp] => [
      a.id,
      { app: { client_id: a.id, redirect_uris: ["https://board.example/callback"], grants: ["authorization_code", "refresh_token"], scopes: ["catalog:read", "ops:read"], automation: "automated", status: "active", created_at: iso(now - 7 * 86400e3), level: "standard", mint_taint_floor: "none", changed_by: user, ...a }, ...(jwks ? { jwks } : {}), version: 1 },
    ];
    this.apps = new Map([
      app(
        {
          id: boardApp,
          name: "Example app",
          grants: [...appGrants],
          scopes: ["catalog:read", "ops:read", "ops:write", "approvals:read", "events:read", "events:watch", "agents:mint"],
          automation: "interactive",
          mint_taint_floor: "base",
        },
        { keys: [{ kty: "OKP", crv: "Ed25519", kid: "board-1", x: b64url.encode(new Uint8Array(32)) }] },
      ),
      app({ id: digestApp, name: "Nightly digest", redirect_uris: ["https://digest.example/cb"], jwks_url: "https://digest.example/jwks.json", scopes: ["catalog:read", "ops:read", "events:read", "events:watch"] }),
    ]);
    this.consents = new Map([
      [boardApp, { app: boardApp, name: "Example app", scopes: ["catalog:read", "ops:read", "ops:write", "events:read", "events:watch", "agents:mint"], connections: [githubCon, slackCon], rules: [], consented_at: iso(now - 2 * 86400e3), access: { ends_at: iso(now + 5 * 86400e3), unless_used: true, soon: true, until_ended: false } }],
      [digestApp, { app: digestApp, name: "Nightly digest", scopes: ["catalog:read", "ops:read", "events:read", "events:watch"], connections: [githubCon], rules: ["slack"], consented_at: iso(now - 86400e3) }],
    ]);
    const sub = (s: Partial<S["Subscription"]> & Pick<S["Subscription"], "id">): [string, S["Subscription"]] => [s.id, { content: "full", system_types: [], ttl_s: 259200, watches: 0, unacked: 0, dead_letters: 0, streaming: false, created_at: iso(now - 2 * 86400e3), owner: user, ...s }];
    this.subscriptions = new Map([
      sub({ id: "sub_boardboardboardboardboard", name: "board", app: boardApp, watches: 2, unacked: 3, streaming: true, system_types: ["approval.requested", "approval.executed"] }),
      sub({ id: "sub_digestdigestdigestdigest", name: "digest", app: digestApp, watches: 1, unacked: 0, dead_letters: 2 }),
      sub({ id: "sub_otherotherotherotherothe", name: "laptop", owner: otherUser, watches: 1 }),
    ]);
    const watch = (w: Partial<S["Watch"]> & Pick<S["Watch"], "id" | "connection" | "kind" | "subscription">): [string, S["Watch"]] => [
      w.id,
      { events: [], status: "active", owner: user, use: "agent", created_at: iso(now - 2 * 86400e3), source_status: "active", ...w },
    ];
    this.watches = new Map([
      watch({ id: "wat_boardgithubboardgithubboa", app: boardApp, connection: githubCon, kind: "github.issue.changed", args: { repo: "acme/api" }, events: ["issue.updated", "issue.commented"], subscription: "sub_boardboardboardboardboard", cap_s: 60, cadence: { min_s: 15, max_s: 60 }, last_batch_at: iso(now - 40e3), last_gap_at: iso(now - 26 * 3600e3) }),
      watch({ id: "wat_boardslackboardslackboar", app: boardApp, connection: slackCon, kind: "slack.message.created", args: { channel: "C024BE91L" }, events: ["message.created"], subscription: "sub_boardboardboardboardboard", cap_s: 30, cadence: { min_s: 15, max_s: 30 }, source_status: "degraded", source_reason: "retry_after", expected_latency_s: 120, last_batch_at: iso(now - 95e3) }),
      watch({ id: "wat_digestgithubdigestgithub", app: digestApp, connection: githubCon, kind: "github.notification.received", events: ["notification.received"], subscription: "sub_digestdigestdigestdigest", cap_s: 300, cadence: { min_s: 60, max_s: 300 }, source_status: "failing", source_reason: "unauthorized", last_batch_at: iso(now - 5 * 3600e3) }),
      watch({ id: "wat_laptopgmaillaptopgmaillap", connection: gmailCon, kind: "google.message.received", events: ["message.received"], subscription: "sub_otherotherotherotherothe", owner: otherUser, status: "paused", paused_reason: "connection", source_status: undefined }),
    ]);
    for (const w of this.watches.values()) if (w.source_status === undefined) delete w.source_status;
    this.lastConsent = undefined;
  }

  /** describe answers the consent page for a registered app's request, or undefined for another client. */
  describe(b: S["AuthorizeParams"], connections: S["Connection"][]): S["AuthorizationConsent"] | undefined {
    const a = this.apps.get(b.client_id);
    if (!a) return undefined;
    if (!a.app.redirect_uris.includes(b.redirect_uri)) throw invalid("invalid_request: redirect_uri is not registered");
    const base = { client_id: a.app.client_id, client_name: a.app.name, redirect_uri: b.redirect_uri, resource: b.resource, level: "standard" as const };
    if (a.app.status !== "active") return { ...base, scopes: [], error: "unauthorized_client" };
    const asked = (b.scope ?? "").split(" ").filter(Boolean);
    const prev = this.consents.get(a.app.id)?.connections;
    const offered = connections.filter((c) => c.status === "active" || c.status === "pending");
    return {
      ...base,
      scopes: asked.filter((s) => a.app.scopes.includes(s)),
      connections: offered.map((c) => ({ id: c.id, label: c.label, service: c.connector, selected: prev ? prev.includes(c.id) : true })),
      rules: this.consents.get(a.app.id)?.rules ?? [],
    };
  }

  /** consent records an allowed app consent; connections must be named and each one offered. */
  consent(clientID: string, scopes: string[], connections: unknown, offered: string[], rules?: string[]): void {
    const a = this.apps.get(clientID);
    if (!a) return;
    if (!Array.isArray(connections)) throw invalid("connections: an app's consent names the connections the user left ticked");
    if (connections.some((c) => typeof c !== "string" || !offered.includes(c))) throw invalid("connections: one the consent page didn't offer");
    const list = connections as string[];
    const prev = this.consents.get(clientID);
    this.consents.set(clientID, { app: clientID, name: a.app.name, scopes: [...new Set([...(prev?.scopes ?? []), ...scopes.filter((s) => a.app.scopes.includes(s))])], connections: list, rules: rules ?? prev?.rules ?? [], consented_at: new Date().toISOString() });
    this.pauseUnconsented(this.consents.get(clientID)!);
    this.lastConsent = { app: clientID, connections: list, rules: this.consents.get(clientID)!.rules };
  }

  /** pauseUnconsented pauses the app's active watches on connections its consent doesn't hold (any more). */
  pauseUnconsented(a: S["ConnectedApp"]) {
    for (const w of this.watches.values()) if (w.app === a.app && w.status === "active" && !a.connections.includes(w.connection)) pause(w, "consent");
  }
  /** connectionAdded joins a connection the user created to the apps whose rules name its connector. */
  connectionAdded(c: S["Connection"]) {
    for (const a of this.consents.values()) if (a.rules.includes(c.connector)) a.connections = [...a.connections, c.id];
  }

  /** endApp deletes an app's subscriptions with their watches and queued events. */
  endApp(app: string) {
    for (const [id, w] of this.watches) if (w.app === app) this.watches.delete(id);
    for (const [id, s] of this.subscriptions) if (s.app === app) this.subscriptions.delete(id);
  }
}

function pause(w: S["Watch"], reason: NonNullable<S["Watch"]["paused_reason"]>) {
  w.status = "paused";
  w.paused_reason = reason;
  delete w.source_status;
  delete w.source_reason;
  delete w.expected_latency_s;
  delete w.cadence;
  delete w.last_batch_at;
  delete w.last_gap_at;
}

const etagOf = (a: StoredApp) => `"${a.version}"`;
const viewOf = (a: StoredApp): S["App"] => ({ ...a.app });

/** stepUpCheck verifies a step-up bound to this exact request, as the gateway does; false when none was sent. */
export async function stepUpCheck(sw: StepUpWorld, c: Ctx, method: string, template: string): Promise<boolean> {
  const h = c.req.headers.get(stepup.stepUpHeader);
  if (!h) return false;
  const a = JSON.parse(new TextDecoder().decode(b64url.decode(h))) as stepup.StepUpAssertion;
  const ch = sw.take(a.challenge_id, "stepup");
  const params = Object.fromEntries([...template.matchAll(/\{([a-z_]+)\}/g)].map((m) => [m[1]!, c.params[m[1]!] ?? ""]));
  const target: stepup.StepUpTarget = { workspace: mockWorkspace, method, route: template, params, body: (c.body ?? null) as never, expected_version: c.req.headers.get("If-Match") };
  if ((await stepup.requestHash(target)) !== ch.requestHash) throw new MockError(401, "step_up_required", "request hash mismatch");
  await sw.assertion(a.credential_id, a.client_data_json, a.authenticator_data, a.signature, ch.challenge);
  return true;
}

/** appRoutes registers the app, watch and subscription routes on the mock gateway. */
export function appRoutes(appsWorld: AppsWorld, sw: StepUpWorld, connections: () => S["Connection"][], route: Route, agentWaits: (agent: string) => boolean) {
  const B = <T>(c: Ctx) => (c.body ?? {}) as T;
  const app = (c: Ctx) => {
    const a = appsWorld.apps.get(c.params.app ?? "");
    if (!a) throw new MockError(404, "not_found");
    return a;
  };

  // Watch kinds, watches and subscriptions (an admin's view: every chain's metadata).
  route("GET", "/v1/connections/{connection}/watch-kinds", {}, (c) => {
    const con = connections().find((x) => x.id === c.params.connection || x.label === c.params.connection);
    if (!con) throw new MockError(404, "not_found");
    return { items: kinds[con.connector] ?? [] };
  });
  route("GET", "/v1/watches", {}, (c) => {
    const sub = c.url.searchParams.get("subscription");
    return { items: [...appsWorld.watches.values()].filter((w) => !sub || w.subscription === sub), complete: true };
  });
  const watch = (c: Ctx) => {
    const w = appsWorld.watches.get(c.params.watch ?? "");
    if (!w) throw new MockError(404, "not_found", "watch");
    return w;
  };
  route("GET", "/v1/watches/{watch}", {}, (c) => watch(c));
  route("POST", "/v1/watches/{watch}/pause", {}, (c) => {
    const w = watch(c);
    if (w.status === "active") pause(w, "user");
    return w;
  });
  // Only the owning chain resumes, and the web session owns none of the watches; one from before an agent's new key its person lets
  // go on, once the agent has that key.
  route("POST", "/v1/watches/{watch}/resume", {}, (c) => {
    const w = watch(c);
    if (w.paused_reason === "reset") {
      if (agentWaits(w.owner)) throw new MockError(409, "conflict", "the agent waits for its new key: enter its code on its machine first");
      w.status = "active";
      delete w.paused_reason;
      return w;
    }
    throw new MockError(404, "not_found", "watch");
  });
  route("DELETE", "/v1/watches/{watch}", { status: 204 }, (c) => {
    appsWorld.watches.delete(watch(c).id);
    return new Response(null, { status: 204 });
  });
  route("GET", "/v1/subscriptions", {}, () => ({ items: [...appsWorld.subscriptions.values()], complete: true }));
  const subscription = (c: Ctx) => {
    const s = appsWorld.subscriptions.get(c.params.subscription ?? "");
    if (!s) throw new MockError(404, "not_found", "subscription");
    return s;
  };
  route("GET", "/v1/subscriptions/{subscription}", {}, (c) => subscription(c));
  route("GET", "/v1/subscriptions/{subscription}/dead-letters", {}, (c) => {
    const s = subscription(c);
    return { items: Array.from({ length: s.dead_letters ?? 0 }, (_, i) => ({ event: `evt_dead${i}`, type: "notification.received", source: "src_x", deliveries: 50, dead_at: s.created_at })), complete: true };
  });
  route("DELETE", "/v1/subscriptions/{subscription}", { status: 204 }, (c) => {
    const s = subscription(c);
    appsWorld.subscriptions.delete(s.id);
    for (const [id, w] of appsWorld.watches) if (w.subscription === s.id) appsWorld.watches.delete(id);
    return new Response(null, { status: 204 });
  });

  const stated = (on: boolean) => (on ? { without_agent: true, without_agent_at: new Date().toISOString(), without_agent_by: user } : { without_agent: false });
  // Registered apps (admin:apps).
  route("GET", "/v1/admin/apps", {}, () => ({ items: [...appsWorld.apps.values()].map(viewOf), complete: true }));
  route("POST", "/v1/admin/apps", { stepUp: true, status: 201 }, (c) => {
    const b = B<S["AppRegistration"]>(c);
    if (b.scopes?.includes("agents:mint") && !b.mint_taint_floor) throw invalid("mint_taint_floor is required when agents:mint is granted");
    const id = "app_" + Array.from(crypto.getRandomValues(new Uint8Array(26)), (x) => "abcdefghijklmnopqrstuvwxyz234567"[x & 31]).join("");
    const a: StoredApp = {
      app: { id, client_id: id, name: b.name, redirect_uris: b.redirect_uris ?? [], grants: b.grants ?? [], scopes: b.scopes ?? [], automation: b.automation, mint_taint_floor: b.mint_taint_floor ?? "none", signed_approval_decisions: b.signed_approval_decisions ?? false, approval_max_age: b.approval_max_age || defaultApprovalMaxAge, level: "standard", status: "active", created_at: new Date().toISOString(), changed_by: user, ...stated(b.without_agent ?? false), ...(b.jwks_url !== undefined ? { jwks_url: b.jwks_url } : {}) },
      ...(b.jwks !== undefined ? { jwks: b.jwks } : {}),
      version: 1,
    };
    check(a);
    appsWorld.apps.set(id, a);
    return viewOf(a);
  });
  route("GET", "/v1/admin/apps/{app}", {}, (c) => {
    const a = app(c);
    return new Response(JSON.stringify(viewOf(a)), { status: 200, headers: { "Content-Type": "application/json", ETag: etagOf(a) } });
  });
  route("PATCH", "/v1/admin/apps/{app}", {}, async (c) => {
    const a = app(c);
    const m = c.req.headers.get("If-Match");
    if (m !== null && m !== etagOf(a)) throw new MockError(412, "conflict");
    const p = B<S["AppPatch"]>(c);
    const next: StoredApp = { app: { ...a.app }, version: a.version + 1, ...(a.jwks ? { jwks: a.jwks } : {}) };
    for (const k of ["name", "redirect_uris", "grants", "scopes", "automation", "mint_taint_floor", "status", "level", "signed_approval_decisions", "approval_max_age"] as const) if (p[k] !== undefined) (next.app as Record<string, unknown>)[k] = p[k];
    if (p.without_agent !== undefined && p.without_agent !== (a.app.without_agent ?? false)) {
      delete next.app.without_agent_at;
      delete next.app.without_agent_by;
      Object.assign(next.app, stated(p.without_agent));
    }
    if (p.jwks !== undefined) {
      next.jwks = p.jwks;
      delete next.app.jwks_url;
    } else if (p.jwks_url !== undefined) {
      next.app.jwks_url = p.jwks_url;
      delete next.jwks;
    }
    if (next.app.scopes.includes("agents:mint") && !a.app.scopes.includes("agents:mint") && p.mint_taint_floor === undefined) throw invalid("mint_taint_floor is required when agents:mint is granted");
    check(next);
    next.app.approval_max_age = ageOf(next.app);
    const stepped = await stepUpCheck(sw, c, "PATCH", "/v1/admin/apps/{app}");
    if (wideningOf(a, next).length && !stepped) throw new MockError(401, "step_up_required");
    next.app.changed_by = user;
    appsWorld.apps.set(a.app.id, next);
    if (next.app.status === "disabled" && a.app.status === "active") appsWorld.endApp(a.app.id);
    return viewOf(next);
  });
  route("DELETE", "/v1/admin/apps/{app}", { status: 204 }, (c) => {
    const a = app(c);
    a.app.status = "disabled";
    a.version++;
    appsWorld.endApp(a.app.id);
    return new Response(null, { status: 204 });
  });

  // The user's connected apps.
  route("GET", "/v1/me/apps", {}, () => ({ items: [...appsWorld.consents.values()] }));
  route("DELETE", "/v1/me/apps/{app}", { status: 204 }, (c) => {
    if (!appsWorld.consents.delete(c.params.app ?? "")) throw new MockError(404, "not_found");
    appsWorld.endApp(c.params.app!);
    return new Response(null, { status: 204 });
  });
  const mine = (c: Ctx) => {
    const a = appsWorld.consents.get(c.params.app ?? "");
    if (!a) throw new MockError(404, "not_found");
    return a;
  };
  // One connection or rule of a consent: adding takes a step-up, taking away doesn't.
  for (const [key, param] of [["connections", "connection"], ["rules", "connector"]] as const) {
    const path = `/v1/me/apps/{app}/${key}/{${param}}`;
    route("PUT", path, { stepUp: true }, (c) => {
      const a = mine(c);
      const x = c.params[param]!;
      if (key === "connections" && !connections().some((o) => o.id === x)) throw new MockError(404, "not_found", "connection");
      a[key] = [...new Set([...a[key], x])].sort();
      return a;
    });
    route("DELETE", path, {}, (c) => {
      const a = mine(c);
      a[key] = a[key].filter((x) => x !== c.params[param]);
      if (key === "connections") appsWorld.pauseUnconsented(a);
      return a;
    });
  }
  route("GET", "/v1/me/apps/{app}/return", {}, (c) => {
    const a = appsWorld.apps.get(mine(c).app)!.app;
    const to = c.url.searchParams.get("to") ?? "";
    const origin = URL.canParse(to) ? new URL(to).origin : "";
    if (!a.redirect_uris.some((r) => new URL(r).origin === origin)) throw invalid("to: not on the origin of a redirect URI registered for the app");
    return { url: to, origin, app: a.id, app_name: a.name };
  });
}
