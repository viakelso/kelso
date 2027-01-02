import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { type BrowserSession, NotActive, Product, ReconciliationRequired, type Known, type ProductOptions, Refused } from "../../examples/managed-product";
import { generateClientKey } from "../../src/app";
import { decode } from "../../src/b64url";
import { createDPoPKey } from "../../src/dpop";
import { MemoryStore } from "./memory-store";

const issuer = "https://kelso.test";
const ws = `wsp_${"b".repeat(26)}`;
const con = `con_${"c".repeat(26)}`;
const usr = `usr_${"e".repeat(26)}`;
const cse = `cse_${"d".repeat(26)}`;
const [h1, h2] = [`hst_${"a".repeat(26)}`, `hst_${"b".repeat(26)}`] as const;
const part = (jwt: string, i: number) => JSON.parse(new TextDecoder().decode(decode(jwt.split(".")[i]!))) as Record<string, unknown>;
const repoFile = (p: string) => JSON.parse(readFileSync(new URL(`../../../../../${p}`, import.meta.url), "utf8")) as Record<string, unknown>;

interface Sent {
  route: string;
  body: string;
  headers: Headers;
}
type Answer = [status: number, body: unknown, headers?: Record<string, string>];

/** setup is a product before a scripted gateway: answers says what each route gives, the token endpoint works by itself. */
async function setup(answers: Record<string, (s: Sent, n: number) => Answer | Promise<Answer>>, history: { now: string } = { now: h1 }, options: Partial<ProductOptions> = {}) {
  const sent: Sent[] = [];
  let n = 0;
  const gateway: typeof fetch = async (input, init) => {
    const u = new URL(input instanceof Request ? input.url : input.toString());
    const s: Sent = { route: `${init?.method ?? "GET"} ${u.pathname}`, body: typeof init?.body === "string" ? init.body : "", headers: new Headers(init?.headers) };
    sent.push(s);
    const answer = answers[s.route];
    let a: Answer;
    if (answer) a = await answer(s, sent.filter((x) => x.route === s.route).length);
    else if (u.pathname === "/.well-known/kelso") a = [200, { history: history.now }];
    else if (u.pathname === "/oauth2/token") a = [200, { access_token: `at-${++n}`, token_type: "DPoP", expires_in: 300, history: h1 }];
    else throw new Error(`unexpected ${s.route}`);
    return new Response(JSON.stringify(a[1]), { status: a[0], headers: a[2] ?? {} });
  };
  const store = new MemoryStore({ generation: "g-1", history: h1, reconciled: true });
  const product = new Product({
    issuer, clientId: "app_test", returnUrl: "https://app.test/connected", poll: 0, store, fetch: gateway,
    manageKey: (await generateClientKey()).key, actKey: (await generateClientKey()).key,
    manageDPoP: await createDPoPKey(), actDPoP: await createDPoPKey(),
    ...options,
  });
  return { product, sent, store, count: (route: string) => sent.filter((s) => s.route === route).length };
}

const sessions = `POST /v1/managed-workspaces/${ws}/connect-sessions`;
const session = `/v1/managed-workspaces/${ws}/connect-sessions/${cse}`;
const op = `POST /v1/connections/${con}/ops/github.issue.get`;
const created = () => [201, { id: cse, state: "created", user: "u_1", connector: "github", deadline: "2027-01-10T10:10:00Z", url: `${issuer}/connect/x` }] as Answer;
const failure = async (p: Promise<unknown>) => p.then(() => undefined, (e: unknown) => e as Refused);
const call = (p: Product) => p.call({ workspace: ws, user: "u_1", id: usr }, con, "github.issue.get", {}, "key-1");

describe("the sample product", () => {
  // A part the sample leaves out or adds is refused by every gateway that follows the profile.
  it("signs an assertion with exactly the parts of the profile", async () => {
    const { product } = await setup({});
    const jwt = await product.assertion(ws, "u_1", "ops:read");
    const vector = (repoFile("api/testvectors/user-assertion.json").cases as Record<string, string>[]).find((c) => c.name === "es256")!;
    const valid = `${vector.protected}.${vector.payload}`;
    const [header, claims] = [part(jwt, 0), part(jwt, 1)];
    expect(Object.keys(header).sort()).toEqual(Object.keys(part(valid, 0)).sort());
    expect(Object.keys(claims).sort()).toEqual(Object.keys(part(valid, 1)).sort());
    expect(header).toMatchObject({ typ: part(valid, 0).typ, alg: "ES256" });
    expect(claims).toMatchObject({ iss: "app_test", aud: issuer, sub: "u_1", wsp: ws, scope: "ops:read" });
    expect((claims.exp as number) - (claims.iat as number)).toBeLessThanOrEqual(300);
  });

  it("uses the manage key for management, the act key for a user, and new assertions after a nonce", async () => {
    const forms: URLSearchParams[] = [];
    const { product } = await setup({
      "POST /oauth2/token": (s, n) => {
        forms.push(new URLSearchParams(s.body));
        return n === 1 ? [400, { error: "use_dpop_nonce" }, { "DPoP-Nonce": "n-1" }] : [200, { access_token: `at-${n}`, token_type: "DPoP", expires_in: 300, history: h1 }];
      },
      [op]: () => [200, {}],
      [`PUT /v1/managed-workspaces/${ws}/users/u_1`]: () => [201, { id: "usr_x" }],
    });
    await call(product);
    await product.addUser(ws, "u_1");
    const [first, second, manage] = forms as [URLSearchParams, URLSearchParams, URLSearchParams];
    const kid = (f: URLSearchParams) => part(f.get("client_assertion")!, 0).kid;
    expect(second.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer");
    expect(second.has("scope")).toBe(false);
    for (const p of ["assertion", "client_assertion"]) expect(part(second.get(p)!, 1).jti).not.toBe(part(first.get(p)!, 1).jti);
    expect(kid(second)).toBe(part(second.get("assertion")!, 0).kid);
    expect([manage.get("grant_type"), manage.get("scope")]).toEqual(["client_credentials", "workspaces:manage"]);
    expect(kid(manage)).not.toBe(kid(second));
  });

  // A token kept for other work would hide which work it is for, and whether kelso still knows it.
  it("asks for each piece of work with its key and keeps no token of it", async () => {
    const forms: URLSearchParams[] = [];
    const { product } = await setup({
      "POST /oauth2/token": (s) => {
        forms.push(new URLSearchParams(s.body));
        return [200, { access_token: "at", token_type: "DPoP", expires_in: 300, history: h1, kelso_work_state: "new" }];
      },
      [op]: () => [200, {}],
    });
    const access = { workspace: ws, user: "u_1", id: usr };
    for (const key of ["chat-0123456789ab", "chat-0123456789ab", "chat-cdefghijklmn"]) {
      expect((await product.work(access, "ops:read ops:write agents:mint", key)).kelso_work_state).toBe("new");
    }
    await call(product);
    expect(forms.map((f) => f.get("kelso_work"))).toEqual(["chat-0123456789ab", "chat-0123456789ab", "chat-cdefghijklmn", null]);
    expect(part(forms[0]!.get("assertion")!, 1).scope).toBe("ops:read ops:write agents:mint");
  });

  // An attacker sends their own link, or the address they came back to, to somebody else.
  it("completes nothing for a browser that didn't begin the session", async () => {
    const { product, sent } = await setup({ [sessions]: created });
    const attacker: BrowserSession = { user: "u_1", workspace: ws };
    await product.connect(attacker, "github");
    const back = (state: string) => new URL(`https://app.test/connected?session=${cse}&state=${state}&code=KELSOCANARY-code`);
    const state = attacker.connecting!.state;
    const before = sent.length;
    await expect(product.connected({ user: "u_2", workspace: ws }, back(state))).rejects.toThrow("didn't begin");
    await expect(product.connected({ user: "u_2", workspace: ws, connecting: { session: cse, state: "another" } }, back(state))).rejects.toThrow("didn't begin");
    await expect(product.connected(attacker, back("wrong"))).rejects.toThrow("didn't begin");
    expect(sent.length).toBe(before);
  });

  it("completes for the person signed in, whatever the address says, and waits for the broker", async () => {
    const { product, sent } = await setup({
      [sessions]: created,
      [`POST ${session}/complete`]: () => [202, { id: cse, state: "completing" }],
      [`GET ${session}`]: () => [200, { id: cse, state: "completed", connection: { id: con } }],
    });
    const browser: BrowserSession = { user: "u_1", workspace: ws };
    await product.connect(browser, "github");
    // Somebody else signed in to the product in this browser meanwhile: kelso has to hear of them.
    browser.user = "u_2";
    const s = await product.connected(browser, new URL(`https://app.test/connected?session=${cse}&state=${browser.connecting!.state}&code=KELSOCANARY-code&user=u_1`));
    expect(s.state).toBe("completed");
    expect(JSON.parse(sent.find((x) => x.route.endsWith("/complete"))!.body)).toEqual({ code: "KELSOCANARY-code", user: "u_2" });
    expect(browser.connecting).toBeUndefined();
  });

  it("names the way to sign in only when one was chosen", async () => {
    const { product, sent } = await setup({ [sessions]: created });
    await product.connect({ user: "u_1", workspace: ws }, "slack", "oauth_user_read");
    await product.connect({ user: "u_1", workspace: ws }, "slack");
    const [chosen, none] = sent.filter((x) => x.route === sessions).map((x) => JSON.parse(x.body) as Record<string, unknown>);
    expect(chosen).toMatchObject({ connector: "slack", sign_in: "oauth_user_read" });
    expect(none).not.toHaveProperty("sign_in");
  });

  it("asks kelso why when the browser comes back without a code", async () => {
    const { product, count } = await setup({ [sessions]: created, [`GET ${session}`]: () => [200, { id: cse, state: "failed", reason: "declined" }] });
    const browser: BrowserSession = { user: "u_1", workspace: ws };
    await product.connect(browser, "github");
    const s = await product.connected(browser, new URL(`https://app.test/connected?session=${cse}&state=${browser.connecting!.state}`));
    expect(s).toMatchObject({ state: "failed", reason: "declined" });
    expect(count(`POST ${session}/complete`)).toBe(0);
  });

  // Calls into a suspended workspace fail one by one, and a product that took it for a usable one would show them as errors
  // of the service; one in deletion would get new connections that can't be made.
  it("gives a workspace only once it is active, and shows any other state", async () => {
    const open = async (...states: string[]) => (await opening({}, ...states));
    const opening = async (more: Partial<ProductOptions>, ...states: string[]) => {
      const answer = (s: string) => [200, { id: ws, state: s, history: h1 }] as Answer;
      const { product } = await setup({ "POST /v1/managed-workspaces": () => answer(states[0]!), [`GET /v1/managed-workspaces/${ws}`]: (_, n) => answer(states[n] ?? states.at(-1)!) }, undefined, more);
      return product.openWorkspace("customer-1");
    };
    expect(await open("creating", "creating", "active")).toMatchObject({ id: ws, state: "active" });
    for (const states of [["suspended"], ["deleting"], ["creating", "deleted"], ["a_later_state"]]) {
      const e = await open(...states).then(() => undefined, (x: unknown) => x);
      expect(e, states.join()).toBeInstanceOf(NotActive);
      expect((e as NotActive).workspace.state).toBe(states.at(-1));
    }
    // A pool that doesn't take the app never makes it active.
    await expect(opening({ wait: 20 }, "creating")).rejects.toMatchObject({ name: "NotActive", workspace: { state: "creating" } });
  });

  it("stops after a second unauthenticated, with a new assertion and the same Idempotency-Key", async () => {
    const { product, sent, count } = await setup({ [op]: () => [401, { code: "unauthenticated" }] });
    expect(await failure(call(product))).toMatchObject({ code: "unauthenticated", ended: false });
    expect([count(op), count("POST /oauth2/token")]).toEqual([2, 2]);
    expect(sent.filter((s) => s.route === op).map((s) => s.headers.get("Idempotency-Key"))).toEqual(["key-1", "key-1"]);
  });
});

describe("recovery before customer work", () => {
  it("repeats removals before using authority from a new history", async () => {
    const deleted = `wsp_${"f".repeat(26)}`;
    const { product, count, store } = await setup({
      "POST /oauth2/token": () => [200, { access_token: "fresh", expires_in: 300, history: h2 }],
      "GET /v1/managed-workspaces": () => [200, { items: [{ id: ws, state: "active" }], complete: true, history: h2 }],
      [`DELETE /v1/managed-workspaces/${deleted}`]: () => [200, { id: deleted, state: "deleted", history: h2 }],
      [`DELETE /v1/managed-workspaces/${ws}/users/old-person`]: () => [200, { id: usr, external_id: "old-person", removed_at: "2027-01-01T00:00:00Z" }],
      [op]: () => [200, {}],
    }, { now: h2 });
    await expect(call(product)).rejects.toBeInstanceOf(ReconciliationRequired);
    expect(count(op)).toBe(0);
    expect(store.record.reconciled).toBe(false);
    await product.reconcile(async () => {
      expect((await product.workspaces()).complete).toBe(true);
      await product.closeWorkspace(deleted);
      await product.removeUser(ws, "old-person");
      expect(count(op)).toBe(0);
      await expect(call(product)).rejects.toBeInstanceOf(ReconciliationRequired);
    });
    expect(store.record.reconciled).toBe(true);
    await call(product);
    expect(count(op)).toBe(1);
  });

  it("starts no account connection when its management token first reveals the restore", async () => {
    const { product, count } = await setup({
      "POST /oauth2/token": () => [200, { access_token: "fresh", expires_in: 300, history: h2 }],
      [sessions]: created,
    }, { now: h2 });
    const browser: BrowserSession = { workspace: ws, user: "u_1" };
    await expect(product.connect(browser, "github")).rejects.toBeInstanceOf(ReconciliationRequired);
    expect(count(sessions)).toBe(0);
    expect(browser.connecting).toBeUndefined();
  });
});

describe("what ends an access", () => {
  const refused = (body: unknown, status = 403) => ({ [op]: () => [status, body] as Answer });

  it("only workspace_deleted and user_unknown, with the current history", async () => {
    for (const code of ["workspace_deleted", "user_unknown"]) {
      expect(await failure(call((await setup(refused({ code, history: h1 }))).product))).toMatchObject({ code, ended: true });
      expect(await failure(call((await setup(refused({ code }))).product)), "without a history").toMatchObject({ code, ended: false });
    }
    for (const code of ["user_disabled", "workspace_unknown", "workspace_suspended", "workspace_deleting", "app_stopped", "ceiling_denied", "assertion_invalid", "a_new_code", undefined]) {
      expect(await failure(call((await setup(refused({ code, can_pass: false, history: h1 }))).product)), code).toMatchObject({ ended: false });
    }
  });

  // Whoever forgets an access here must have it done by the store: "ended" says what has happened there.
  it("in the store, by kelso's id", async () => {
    for (const [code, access] of [["workspace_deleted", { workspace: ws }], ["user_unknown", { workspace: ws, id: usr }]] as const) {
      const { product, store } = await setup(refused({ code, history: h1 }));
      await failure(call(product));
      expect(store.ended).toEqual([access]);
    }
  });

  it("not the first refusal after a restore, nor any before the product has reconciled", async () => {
    const { product, store } = await setup(refused({ code: "workspace_deleted", history: h2 }), { now: h2 });
    expect(await failure(call(product))).toMatchObject({ ended: false });
    expect(store.record).toMatchObject({ history: h2, reconciled: false });
    let rounds = 0;
    await product.reconcile(async () => {
      expect(await failure(call(product))).toMatchObject({ ended: false });
      // Another restore is seen during the first round: that round doesn't count.
      if (++rounds === 1) store.record = { generation: "g-other", history: h2, reconciled: false };
    });
    expect([rounds, store.ended]).toEqual([2, []]);
    // The scripted token endpoint gives the old history, and the token is still good.
    expect(await failure(call(product))).toMatchObject({ ended: true });
  });

  it("not a late refusal from before the restore", async () => {
    const { product, store } = await setup(refused({ code: "workspace_deleted", history: h2 }), { now: h1 });
    expect(await failure(call(product))).toMatchObject({ ended: false });
    expect(store.record).toEqual({ generation: "g-1", history: h1, reconciled: true });
  });

  // An order of the product is carried out again at kelso each time, and counts for the hourly limit.
  it("does the work of reconciling once when nobody has told the product of the restore yet", async () => {
    const list = "GET /v1/managed-workspaces/" + ws;
    const { product, store, count } = await setup({ [list]: () => [200, { id: ws, state: "active", history: h2 }], "POST /oauth2/token": () => [200, { access_token: "at-1", token_type: "DPoP", expires_in: 300, history: h2 }] }, { now: h2 });
    await product.reconcile(async () => void (await product.outcome(ws, usr, "key-1").catch(() => undefined)));
    expect(count(`${list}/outcome`)).toBe(1);
    expect(store.record).toMatchObject({ history: h2, reconciled: true });
  });

  /** late is a product whose call is on its way: answer gives it the refusal, and the promise says what came of it. */
  async function late(known: Partial<Known> = {}) {
    let answer: (a: Answer) => void = () => undefined;
    const s = await setup({ [op]: () => new Promise<Answer>((r) => (answer = r)) });
    Object.assign(s.store.record, known);
    const asked = failure(call(s.product));
    while (s.count(op) === 0) await new Promise((r) => setTimeout(r, 1));
    return { ...s, refuse: (code = "user_unknown") => {
      answer([403, { code, can_pass: false, history: h1 }]);
      return asked;
    } };
  }

  // One process waits for its answer while another one hears of the restore. The first has seen nothing but h1.
  it("not a late refusal in a process that hasn't heard of the restore, when another has", async () => {
    const a = await late();
    const b = await setup({ [`GET /v1/managed-workspaces/${ws}/outcome`]: () => [200, { state: "done", history: h2 }] }, { now: h2 }, { store: a.store });
    await b.product.outcome(ws, usr, "key-1");
    expect(a.store.record).toMatchObject({ history: h2, reconciled: false });
    expect(await a.refuse()).toMatchObject({ code: "user_unknown", ended: false });
    // Nor when the other one has reconciled as well, and made the user again.
    const c = await late();
    const d = await setup({}, { now: h1 }, { store: c.store });
    await d.product.reconcile(() => Promise.resolve());
    expect(await c.refuse()).toMatchObject({ ended: false });
    expect([a.store.ended, c.store.ended]).toEqual([[], []]);
  });

  it("not when the record changes between the decision and the end", async () => {
    const { product, store } = await setup(refused({ code: "user_unknown", history: h1 }));
    store.beforeWrite = () => (store.record = { generation: "g-2", history: h2, reconciled: false });
    expect(await failure(call(product))).toMatchObject({ ended: false });
    expect(store.ended).toEqual([]);
  });

  it("not when the store fails, neither when ending nor when it can't keep a new history", async () => {
    const fails = () => {
      throw new Error("the store is away");
    };
    const { product, store } = await setup(refused({ code: "user_unknown", history: h1 }));
    store.beforeWrite = fails;
    expect(await failure(call(product))).toMatchObject({ code: "user_unknown", ended: false });
    store.beforeWrite = undefined;
    expect(await failure(call(product))).toMatchObject({ ended: true });

    const history = { now: h2 };
    const other = await setup(refused({ code: "user_unknown", history: h2 }), history);
    other.store.beforeWrite = fails;
    for (let i = 0; i < 2; i++) expect(await failure(call(other.product))).toMatchObject({ ended: false });
    other.store.beforeWrite = undefined;
    expect(await failure(call(other.product))).toMatchObject({ ended: false });
    expect(other.store.record).toMatchObject({ history: h2, reconciled: false });
  });

  // The backup holds the very record the request was sent under, so only a new generation tells the two lives apart.
  it("not a refusal from before the product restored its own backup", async () => {
    const { product, store, refuse } = await late();
    const backup = { ...store.record };
    store.record = { generation: "g-2", history: h1, reconciled: true };
    store.record = backup;
    await product.restored();
    expect(store.record).toMatchObject({ history: h1, reconciled: false });
    await product.reconcile(() => Promise.resolve());
    expect(await refuse()).toMatchObject({ ended: false });
    expect(store.ended).toEqual([]);
  });

  // A new product has nothing to reconcile, and mustn't stay unable to end anything. One restored from a backup has.
  it("counts the first history as reconciled for a new product only", async () => {
    for (const reconciled of [true, false]) {
      const { product, store } = await setup({
        ...refused({ code: "user_unknown", history: h1 }),
        [`GET /v1/managed-workspaces/${ws}`]: () => [200, { id: ws, state: "active", history: h1 }],
      });
      store.record = { generation: "g-0", reconciled };
      // Management reads can learn the history while customer work remains stopped.
      await product.workspace(ws);
      expect(await failure(call(product))).toMatchObject({ ended: reconciled });
      expect(store.record).toMatchObject({ history: h1, reconciled });
    }
  });
});
