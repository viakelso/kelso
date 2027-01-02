// The smallest product built on managed workspaces (docs/design/37-managed-workspaces.md): one workspace per customer,
// accounts connected on kelso's page, calls in a user's name.
//
// It runs on the product's server. The act key, the user tokens and the DPoP keys stay here: an agent must not be able to
// read them, and gets no tool that sends requests of its choice with them, because kelso can't tell its calls from the
// product's own.

import type { components } from "../src";
import { encode as b64encode, encodeText } from "../src/b64url";
import { type ClientKey, assertionType, clientAssertion, constantTimeEqual, readCapped } from "../src/app";
import { type DPoPKey, proof } from "../src/dpop";

type Schemas = components["schemas"];
type Workspace = Schemas["ManagedWorkspaceAnswer"];
type Session = Schemas["ConnectSession"];

const maxAnswer = 16 << 20;

/** Refused is any answer that isn't a success. Without a code nothing is known but the status. */
export class Refused extends Error {
  constructor(
    readonly status: number,
    readonly code: string | undefined,
    readonly detail: string | undefined,
    readonly canPass: boolean | undefined,
    /** The store has ended the access, in Store.end. Nothing is left to decide. Anything else is "not now". */
    readonly ended: boolean,
  ) {
    super(`kelso: ${code ?? `HTTP ${status}`}`);
    this.name = "Refused";
  }
}

/** NotActive is a workspace of this customer that exists and can't be used now, or not any more: its state says which. */
export class NotActive extends Error {
  constructor(readonly workspace: Workspace) {
    super(`kelso: the workspace is ${workspace.state}`);
    this.name = "NotActive";
  }
}

/** ReconciliationRequired keeps customer work stopped until the product has repeated its own removals. */
export class ReconciliationRequired extends Error {
  readonly ended = false;
  constructor() {
    super("kelso: reconcile the new history before serving customers");
    this.name = "ReconciliationRequired";
  }
}

/** BrowserSession is the product's own session of one browser, kept on the server: who is signed in, and what they began. */
export interface BrowserSession {
  /** The product's id of the person signed in to the product, which is their external_id at kelso. */
  user: string;
  workspace: string;
  connecting?: { session: string; state: string } | undefined;
}

/** Access is a user in a workspace. id is kelso's (usr_…): a user made again under the same external_id has another one. */
export interface Access {
  workspace: string;
  user: string;
  id: string;
}

/** Known is what the product knows about kelso's past: one record, the same for all processes. A new product starts with reconciled. */
export interface Known {
  /** A new random value with every change of the other two. Not a counter: the product's own backup would set that back. */
  readonly generation: string;
  readonly history?: string | undefined;
  readonly reconciled: boolean;
}

/**
 * Store is the product's database. It decides alone whether an access ends (37 When the history changes): a process may
 * hold an old picture, and a late refusal would then end an access that is alive. In SQL both conditions need the row
 * locked, `SELECT … WHERE generation = $1 FOR UPDATE`, in the transaction that writes.
 */
export interface Store {
  known(): Promise<Known>;
  /** change replaces the record if its generation is still this one, and says whether it did. It returns once that is durable. */
  change(generation: string, to: Known): Promise<boolean>;
  /**
   * end ends an access if the record still has this generation and is reconciled, in one transaction, and says whether it
   * did. The ids are kelso's; without a user it ends the workspace with everybody in it.
   */
  end(generation: string, access: { workspace: string; id?: string | undefined }): Promise<boolean>;
}

export interface ProductOptions {
  /** kelso's origin. */
  issuer: string;
  clientId: string;
  /** Opens the management routes. */
  manageKey: ClientKey;
  /** Signs assertions and gets tokens for users. */
  actKey: ClientKey;
  manageDPoP: DPoPKey;
  actDPoP: DPoPKey;
  returnUrl: string;
  store: Store;
  fetch?: typeof fetch;
  now?: () => Date;
  /** How long to wait before asking for a workspace again, in ms. */
  poll?: number;
  /** How long openWorkspace waits for a new workspace in all, in ms. Without an end a pool that is missing would hang a request. */
  wait?: number;
}

interface Token {
  value: string;
  expires: number;
}

const random = () => b64encode(crypto.getRandomValues(new Uint8Array(32)));
const seg = encodeURIComponent;

export class Product {
  private readonly nonces = new Map<string, string>();
  private readonly tokens = new Map<string, Token>();
  constructor(private readonly o: ProductOptions) {}

  // --- A customer and their users -----------------------------------------------------------------------------------

  /**
   * openWorkspace makes the customer's workspace, or finds the one it has, and waits until it is active. One in any other
   * state is thrown as NotActive: one still creating may only need longer, a suspended one comes back, and one in deletion
   * may be restored, so none is a reason to forget it.
   */
  async openWorkspace(customer: string): Promise<Workspace> {
    let ws = await this.manage<Workspace>("POST", "/v1/managed-workspaces", { external_id: customer });
    const end = Date.now() + (this.o.wait ?? 60_000);
    while (ws.state === "creating" && Date.now() < end) {
      await new Promise((r) => setTimeout(r, this.o.poll ?? 1000));
      ws = await this.manage<Workspace>("GET", `/v1/managed-workspaces/${seg(ws.id)}`);
    }
    if (ws.state !== "active") throw new NotActive(ws);
    return ws;
  }

  /** workspace reads one, in every state. */
  workspace(ws: string): Promise<Workspace> {
    return this.manage("GET", `/v1/managed-workspaces/${seg(ws)}`);
  }

  /** closeWorkspace deletes one and its credentials. Record the order first: after a restore it has to be repeated. */
  closeWorkspace(ws: string): Promise<Workspace> {
    return this.manage("DELETE", `/v1/managed-workspaces/${seg(ws)}`);
  }

  /** addUser returns the user. Keep its id: outcome needs it, also after the user is removed. */
  addUser(ws: string, user: string): Promise<Schemas["ManagedUser"]> {
    return this.manage("PUT", `/v1/managed-workspaces/${seg(ws)}/users/${seg(user)}`);
  }

  /** workspaces lists every state. Follow next until complete; an absent id is never proof of deletion. */
  workspaces(cursor?: string): Promise<Schemas["ManagedWorkspacePage"]> {
    return this.manage("GET", `/v1/managed-workspaces${cursor ? `?cursor=${seg(cursor)}` : ""}`);
  }

  /** user reads the current kelso id, so replaying an older removal never deletes a newer user of the same name. */
  user(ws: string, user: string): Promise<Schemas["ManagedUser"]> {
    return this.manage("GET", `/v1/managed-workspaces/${seg(ws)}/users/${seg(user)}`);
  }

  /** removeUser repeats the product's durable removal order, including one confirmed before a restore. */
  removeUser(ws: string, user: string): Promise<Schemas["ManagedUser"]> {
    return this.manage("DELETE", `/v1/managed-workspaces/${seg(ws)}/users/${seg(user)}`);
  }

  /** connectors says what can be connected in this workspace, in which ways, and why something can't. */
  async connectors(ws: string): Promise<Schemas["ManagedConnector"][]> {
    return (await this.manage<{ items: Schemas["ManagedConnector"][] }>("GET", `/v1/managed-workspaces/connectors?workspace=${seg(ws)}`)).items;
  }

  // --- Connecting an account: three duties (37 What each side must do) ----------------------------------------------

  /**
   * connect starts a session for the person signed in (duty 1). Redirect this browser to the returned address at once.
   * signIn is the id of one of the connector's sign_ins; without it the default counts.
   */
  async connect(browser: BrowserSession, connector: string, signIn?: string): Promise<string> {
    await this.ready();
    const state = random();
    const s = await this.manage<Schemas["ConnectSessionNew"]>("POST", `/v1/managed-workspaces/${seg(browser.workspace)}/connect-sessions`, {
      user: browser.user,
      connector,
      ...(signIn === undefined ? {} : { sign_in: signIn }),
      return_url: this.o.returnUrl,
      state,
    }, {}, true);
    browser.connecting = { session: s.id, state };
    return s.url;
  }

  /**
   * connected is the handler of the return address. It completes only what this browser began (duty 2), for the person
   * signed in now (duty 3): the address says neither who this is nor what became of the session.
   */
  async connected(browser: BrowserSession, address: URL): Promise<Session> {
    const began = browser.connecting;
    const q = address.searchParams;
    if (!began || q.get("session") !== began.session || !constantTimeEqual(q.get("state") ?? "", began.state)) {
      throw new Error("this browser didn't begin the session");
    }
    const path = `/v1/managed-workspaces/${seg(browser.workspace)}/connect-sessions/${seg(began.session)}`;
    const code = q.get("code");
    // Only a success brings a code; without one the session says why.
    let s = code ? await this.manage<Session>("POST", `${path}/complete`, { code, user: browser.user }, {}, true) : await this.manage<Session>("GET", path, undefined, {}, true);
    while (s.state === "completing") {
      await new Promise((r) => setTimeout(r, this.o.poll ?? 1000));
      s = await this.manage<Session>("GET", path, undefined, {}, true);
    }
    // Only now: after an error above, loading the address again repeats the completion, which is safe.
    browser.connecting = undefined;
    return s;
  }

  // --- Calls in a user's name ---------------------------------------------------------------------------------------

  /**
   * call runs an op as a user. Store key before calling. When the answer is lost, ask outcome with the same key; a retry
   * with it is safe too, and never runs the call twice.
   */
  async call(access: Access, connection: string, op: string, input: Schemas["JSONObject"], key: string): Promise<Schemas["CallResult"] | Schemas["ApprovalRequired"]> {
    await this.ready();
    const scope = "ops:read ops:write";
    const path = `/v1/connections/${seg(connection)}/ops/${seg(op)}`;
    const cached = JSON.stringify([access.workspace, access.id, scope]);
    const send = async (t: string) => {
      // A token answer can be the first word of the restore. Do not use its fresh authority before reconciliation.
      await this.ready();
      return this.api<Schemas["CallResult"] | Schemas["ApprovalRequired"]>(t, this.o.actDPoP, "POST", path, input, { "Idempotency-Key": key }, access);
    };
    try {
      return await send(await this.userToken(cached, access, scope));
    } catch (e) {
      if (!(e instanceof Refused && e.code === "unauthenticated")) throw e;
      // It names no cause. A new assertion may name one; if its token is refused too, the fault is in this product's
      // proofs, and asking again can't help.
      this.tokens.delete(cached);
      return await send(await this.userToken(cached, access, scope));
    }
  }

  /**
   * work gets a token of the user for one piece of work, from which the product derives its agents' tokens (kelso_session=child).
   * What its agents read then stays with this work and isn't held against the user's other agents. key is the id of the
   * conversation, the run or the mail, 16 to 128 of A-Z a-z 0-9 . _ ~ -. A person or the product's own code begins a piece of
   * work, never a model: one that could would clean itself.
   *
   * kelso_work_state says new until an agent's token was derived under the key. When it says that of a conversation the product
   * already had, kelso has forgotten what it read, so derive with kelso_session_taint=base, or high if its content isn't known.
   */
  async work(access: Access, scope: string, key: string): Promise<Schemas["TokenResponse"]> {
    await this.ready();
    const t = await this.ask(this.o.actKey, this.o.actDPoP, async () => ({ ...(await this.userForm(access, scope)), kelso_work: key }), access);
    await this.ready(); // the answer can be the first word of a restore
    return t;
  }

  /** outcome says what became of a call, also while the workspace is suspended. userId is kelso's id (usr_…). */
  outcome(ws: string, userId: string, key: string): Promise<Schemas["ManagedOutcome"]> {
    return this.manage("GET", `/v1/managed-workspaces/${seg(ws)}/outcome?user=${seg(userId)}`, undefined, { "Idempotency-Key": key });
  }

  // --- What a refusal means -----------------------------------------------------------------------------------------

  /**
   * restored is called after the product's own database came back from a backup, before any process serves. Its record may
   * be older than what requests on their way remember, so it gets a new generation, and the product has to reconcile.
   */
  async restored(): Promise<void> {
    for (;;) {
      const known = await this.o.store.known();
      if (await this.change(known, known.history, false)) return;
    }
  }

  /**
   * reconcile runs work until its result counts. Work lists the workspaces, repeats the product's own deletions, also the
   * confirmed ones, and makes again what the product still wants. Until then no refusal ends an access.
   */
  async reconcile(work: () => Promise<void>): Promise<void> {
    this.tokens.clear();
    for (;;) {
      const known = await this.o.store.known();
      // First the history the work is for. Learnt from an answer in the middle, it would make the work start again.
      const now = await this.current();
      if (now !== known.history) {
        await this.change(known, now, false);
        continue;
      }
      await work();
      // Another restore meanwhile has changed the generation: once more.
      if (await this.change(known, now, true)) return;
    }
  }

  private async ready(): Promise<void> {
    if (!(await this.o.store.known()).reconciled) throw new ReconciliationRequired();
  }

  private change(known: Known, history: string | undefined, reconciled: boolean): Promise<boolean> {
    return this.o.store.change(known.generation, { generation: random(), history, reconciled });
  }

  /** seen compares an answer's history with the one known when the request was sent. Another may only be late: ask kelso. */
  private async seen(history: string | undefined, sent: Known): Promise<void> {
    if (!history || history === sent.history) return;
    const now = await this.current();
    // The first history a new product learns leaves it nothing to reconcile. If the change fails, another process knows more.
    if (now !== sent.history) await this.change(sent, now, sent.history === undefined && sent.reconciled);
  }

  /** current asks kelso for its history as it is now. */
  private async current(): Promise<string> {
    const res = await this.f(new URL("/.well-known/kelso", this.o.issuer), { redirect: "error", cache: "no-store" });
    const now = (JSON.parse(await readCapped(res, maxAnswer)) as Schemas["Discovery"]).history;
    if (!res.ok || !now) throw new Error("kelso: no history");
    return now;
  }

  /** ends: only these two codes can end an access, only from the history the request was sent under, and the store decides. */
  private async ends(code: string | undefined, history: string | undefined, sent: Known, about: Partial<Access>): Promise<boolean> {
    try {
      await this.seen(history, sent);
      const { workspace, id } = about;
      if (!history || history !== sent.history || !workspace) return false;
      if (code === "workspace_deleted") return await this.o.store.end(sent.generation, { workspace });
      return code === "user_unknown" && id !== undefined && (await this.o.store.end(sent.generation, { workspace, id }));
    } catch {
      return false; // what the store can't write hasn't happened; the next request decides
    }
  }

  // --- Tokens and requests ------------------------------------------------------------------------------------------

  /** assertion is the statement "this user asked for it", by the profile user-assertion v1. */
  async assertion(ws: string, user: string, scope: string): Promise<string> {
    await this.ready();
    const iat = Math.floor(this.now().getTime() / 1000);
    const header = { typ: "kelso-user-assertion-v1+jwt", alg: "ES256", kid: this.o.actKey.kid };
    const claims = { iss: this.o.clientId, sub: user, aud: this.o.issuer, wsp: ws, scope, iat, exp: iat + 60, jti: random() };
    const input = `${encodeText(JSON.stringify(header))}.${encodeText(JSON.stringify(claims))}`;
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.o.actKey.privateKey, new TextEncoder().encode(input));
    return `${input}.${b64encode(new Uint8Array(sig))}`;
  }

  private userToken(cached: string, access: Access, scope: string): Promise<string> {
    return this.token(cached, this.o.actKey, this.o.actDPoP, () => this.userForm(access, scope), access);
  }

  private async userForm(access: Access, scope: string): Promise<Record<string, string>> {
    return { grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: await this.assertion(access.workspace, access.user, scope) };
  }

  private async manage<T>(method: string, path: string, body?: unknown, headers: Record<string, string> = {}, customer = false): Promise<T> {
    const workspace = /^\/v1\/managed-workspaces\/(wsp_[a-z2-7]+)/.exec(path)?.[1];
    const about = workspace ? { workspace } : {};
    const token = () => this.token("manage", this.o.manageKey, this.o.manageDPoP, () => Promise.resolve({ grant_type: "client_credentials", scope: "workspaces:manage" }));
    const send = async () => {
      const value = await token();
      if (customer) await this.ready();
      return this.api<T>(value, this.o.manageDPoP, method, path, body, headers, about);
    };
    try {
      return await send();
    } catch (e) {
      if (!(e instanceof Refused && e.code === "unauthenticated")) throw e;
      this.tokens.delete("manage");
      return await send();
    }
  }

  private async token(cached: string, key: ClientKey, dpop: DPoPKey, form: () => Promise<Record<string, string>>, about: Partial<Access> = {}): Promise<string> {
    const have = this.tokens.get(cached);
    if (have && have.expires - 30_000 > this.now().getTime()) return have.value;
    const t = await this.ask(key, dpop, form, about);
    this.tokens.set(cached, { value: t.access_token, expires: this.now().getTime() + t.expires_in * 1000 });
    return t.access_token;
  }

  /** ask sends a request to the token endpoint. The form is made per attempt: each assertion in it is used once. */
  private ask(key: ClientKey, dpop: DPoPKey, form: () => Promise<Record<string, string>>, about: Partial<Access>): Promise<Schemas["TokenResponse"]> {
    return this.send<Schemas["TokenResponse"]>(dpop, "POST", new URL("/oauth2/token", this.o.issuer), async () => ({
      headers: { "Content-Type": "application/x-www-form-urlencoded", "Kelso-Client": "managed-product" },
      body: new URLSearchParams({
        ...(await form()),
        client_id: this.o.clientId,
        client_assertion_type: assertionType,
        client_assertion: await clientAssertion(key, { clientId: this.o.clientId, issuer: this.o.issuer, now: this.now() }),
      }).toString(),
    }), about);
  }

  private api<T>(token: string, dpop: DPoPKey, method: string, path: string, body: unknown, headers: Record<string, string>, about: Partial<Access>): Promise<T> {
    const json = body === undefined ? {} : { body: JSON.stringify(body) };
    return this.send<T>(dpop, method, new URL(path, this.o.issuer), () =>
      Promise.resolve({ headers: { ...headers, Authorization: `DPoP ${token}`, "Content-Type": "application/json" }, ...json }), about, token);
  }

  /** send sends a request with a DPoP proof, once more when kelso demands a nonce, and reads the answer or the refusal. */
  private async send<T>(dpop: DPoPKey, method: string, url: URL, init: () => Promise<{ headers: Record<string, string>; body?: string }>, about: Partial<Access>, token?: string): Promise<T> {
    const ath = token === undefined ? {} : { ath: b64encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)))) };
    const endpoint = token === undefined ? "token" : "api";
    const sent = await this.o.store.known();
    for (let attempt = 0; ; attempt++) {
      const nonce = this.nonces.get(endpoint);
      const { headers, body } = await init();
      const DPoP = await proof(dpop, { method, url, now: this.now(), ...ath, ...(nonce ? { nonce } : {}) });
      const res = await this.f(url, { method, headers: { ...headers, DPoP }, ...(body === undefined ? {} : { body }), redirect: "error", cache: "no-store" });
      const fresh = res.headers.get("DPoP-Nonce");
      if (fresh) this.nonces.set(endpoint, fresh);
      const text = await readCapped(res, maxAnswer);
      let answer: Record<string, unknown> = {};
      try {
        const v = JSON.parse(text) as unknown;
        if (v && typeof v === "object") answer = v as Record<string, unknown>;
      } catch {
        if (res.ok) throw new Error("kelso: an answer that isn't JSON");
      }
      const str = (k: string) => (typeof answer[k] === "string" ? answer[k] : undefined);
      if (!res.ok) {
        const demanded = str("error") === "use_dpop_nonce" || (res.headers.get("WWW-Authenticate") ?? "").includes("use_dpop_nonce");
        if (attempt === 0 && fresh && demanded) continue;
        const code = str("code");
        throw new Refused(res.status, code, str("detail"), typeof answer.can_pass === "boolean" ? answer.can_pass : undefined, await this.ends(code, str("history"), sent, about));
      }
      await this.seen(str("history"), sent);
      return answer as T;
    }
  }

  private f(url: URL, init: RequestInit): Promise<Response> {
    return (this.o.fetch ?? fetch)(url, init);
  }

  private now(): Date {
    return this.o.now?.() ?? new Date();
  }
}
