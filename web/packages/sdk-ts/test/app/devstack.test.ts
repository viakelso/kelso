// The app pieces against a real kelso: the dev stack (conformance/cmd/kelso-dev; conformance/testkit/stack) with the
// gateway, a broker and the service fakes. conformance/cmd/kelso-dev's TestSDKTSAgainstDevStack starts the stack,
// registers this app from a test key, and runs this file with:
//
//   KELSO_DEV_INFO        the stack's info file (gateway, control, connections, apps)
//   KELSO_DEV_CLIENT_KEY  the app's private JWK (a throwaway test key)
//   NODE_EXTRA_CA_CERTS   the stack's CA, so fetch trusts the gateway
//
// Without KELSO_DEV_INFO the suite is skipped (pnpm check runs without a stack); KELSO_DEV_REQUIRED=1 makes a
// missing stack a failure.

import { readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { AppClient, fileKeyStore, importClientKey, memoryTokenStore, OAuthError, SeenEvents, StreamReplacedError, Subscription, type Delivery, type PrivateJWK } from "../../src/app";
import { ApiError } from "../../src/client";

interface Info {
  gateway: string;
  control: string;
  connections: { id: string; connector: string; label: string }[];
  apps: { name: string; client_id: string; redirect_uris: string[] }[];
}

const infoPath = process.env.KELSO_DEV_INFO;
if (!infoPath && process.env.KELSO_DEV_REQUIRED === "1") throw new Error("KELSO_DEV_INFO is not set: the dev stack is required");

async function control<T>(info: Info, method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(info.control + path, {
    method,
    ...(body === undefined ? {} : { body: JSON.stringify(body), headers: { "Content-Type": "application/json" } }),
  });
  const j = (await res.json()) as T & { error?: string };
  if (!res.ok) throw new Error(`control ${method} ${path}: ${res.status} ${j.error ?? ""}`);
  return j;
}

describe.skipIf(!infoPath)("the app pieces against the dev stack", () => {
  let info: Info;
  let dir: string;
  let app: AppClient;
  let appInfo: Info["apps"][number];

  const newApp = async (keyFile: string) => {
    const clientKey = await importClientKey(JSON.parse(readFileSync(process.env.KELSO_DEV_CLIENT_KEY!, "utf8")) as PrivateJWK);
    return new AppClient({
      issuer: info.gateway,
      clientId: appInfo.client_id,
      redirectUri: appInfo.redirect_uris[0]!,
      clientKey,
      dpopKey: await fileKeyStore(join(dir, keyFile)).loadOrCreate(),
      tokens: memoryTokenStore(),
    });
  };

  // The user consents on kelso's page (the control plays the owner with the passkey), leaving out unticked.
  const signIn = async (a: AppClient, scope: string, untick: string[] = []) => {
    const req = await a.authorize(scope);
    const { redirect_uri } = await control<{ redirect_uri: string }>(info, "POST", "/consent", { authorize_url: req.url, untick });
    expect(redirect_uri.startsWith(appInfo.redirect_uris[0]!)).toBe(true);
    return a.exchange(req, redirect_uri);
  };

  beforeAll(async () => {
    info = JSON.parse(readFileSync(infoPath!, "utf8")) as Info;
    appInfo = info.apps[0]!;
    dir = await mkdtemp(join(tmpdir(), "kelso-sdk-dev-"));
    app = await newApp("dpop.json");
  });
  afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("signs in with the code flow; the unticked connection is out of reach", async () => {
    const t = await signIn(app, "ops:read ops:write events:read events:watch approvals:read", ["slack"]);
    expect(t.refreshToken).toBeTruthy();
    expect(t.session).toMatch(/^ws_/);
    const me = await app.call<{ principal: string; kind: string }>("GET", "/v1/me");
    expect(me.kind).toBe("user");
    const r = await app.call<{ status: string }>("POST", `/v1/connections/github/ops/github.issue.list`, { body: { owner: "kelso-test", name: "widgets" } });
    expect(JSON.stringify(r)).toContain("Crash on start");
    // The token carries the consent: to it, the unticked connection doesn't exist.
    const refused = (await app.call("POST", "/v1/connections/slack/ops/slack.channel.list", { body: {} }).catch((e: unknown) => e)) as ApiError;
    expect(refused).toBeInstanceOf(ApiError);
    expect([refused.status, refused.code, refused.problem?.detail]).toEqual([404, "not_found", "connection"]);
    // The same op runs for a sign-in that ticked slack: the refusal was the consent's, not the op's.
    const all = await newApp("dpop-all.json");
    await signIn(all, "ops:read");
    const channels = await all.call<unknown>("POST", "/v1/connections/slack/ops/slack.channel.list", { body: {} });
    expect(channels).toBeTruthy();
  });

  it("refreshes with rotation, and a consumed refresh token stops working", async () => {
    const before = await app.tokens();
    const t = await app.refresh();
    expect(t.accessToken).not.toBe(before!.accessToken);
    expect(t.refreshToken).not.toBe(before!.refreshToken);
    await app.call("GET", "/v1/me");
    // Within the refresh grace a retry of the old token by the same client and key would get the same pair back
    // (05; a client that lost the answer). Once the successor is used, the old token is reuse: refused, and the
    // family ends.
    await app.refresh();
    const replay = new AppClient({ ...(app as unknown as { opts: ConstructorParameters<typeof AppClient>[0] }).opts, tokens: memoryTokenStore() });
    await (replay as unknown as { store: { save: (x: unknown) => Promise<void> } }).store.save({ ...before });
    const err = await replay.refresh().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OAuthError);
    expect((err as OAuthError).error).toBe("invalid_grant");
  });

  it("consumes events by long-poll and by SSE with acks", async () => {
    const a = await newApp("dpop2.json");
    await signIn(a, "ops:read ops:write events:read approvals:read");
    const sub = await a.call<{ id: string }>("POST", "/v1/subscriptions", { body: { name: "board", system_types: ["approval.requested"] } });
    const s = new Subscription(a, sub.id);
    // An outward write (risk 3) under trusted-writes is held for approval: approval.requested.
    const hold = async (title: string) => {
      const held = await a.call<{ approval: { id: string } }>("POST", "/v1/connections/github/ops/github.issue.create", {
        body: { owner: "kelso-test", name: "widgets", title, body: "held" },
      });
      expect(held.approval.id).toMatch(/^apr_/);
      return held.approval.id;
    };
    const until = async (mode: "poll" | "sse", seen: SeenEvents, want: number) => {
      const got: Delivery[] = [];
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), 60_000);
      await s.consume(
        (b) => {
          got.push(...b);
          if (got.length >= want) ac.abort();
        },
        { mode, wait: 5, signal: ac.signal, dedupe: seen },
      );
      clearTimeout(timer);
      return got;
    };
    const seen = new SeenEvents();
    const first = await hold("first");
    const polled = await until("poll", seen, 1);
    expect(polled.map((d) => d.event.type)).toEqual(["approval.requested"]);
    expect(polled[0]!.cursor).toMatch(/^cur_/);

    // The next one arrives over SSE, resuming after what was acked; nothing comes twice.
    const second = await hold("second");
    const streamed = await until("sse", seen, 1);
    expect(streamed.map((d) => d.event.type)).toEqual(["approval.requested"]);
    expect(streamed[0]!.event.id).not.toBe(polled[0]!.event.id);
    // Everything handled was acked: a pull now has nothing.
    expect((await s.poll({ wait: 0 })).events).toEqual([]);
    // A second SSE reader replaces the first (one stream per subscription): the first stops with
    // StreamReplacedError instead of taking the stream back, so the two don't replace each other in a loop.
    const firstReader = s.consume(() => undefined, { mode: "sse" });
    await new Promise((r) => setTimeout(r, 1000));
    const ac2 = new AbortController();
    const secondReader = s.consume(() => undefined, { mode: "sse", signal: ac2.signal });
    await expect(firstReader).rejects.toBeInstanceOf(StreamReplacedError);
    ac2.abort();
    await secondReader;
    // The app cancels its holds (its own requests, which the owner would otherwise decide on kelso's page).
    for (const id of [first, second]) await a.call("POST", `/v1/approvals/${id}/cancel`);
  });

  // An app's watch is checked against its user's consent for the app (Watches.consent through
  // AppRegistry.ConsentOf): an app that ticked the connection creates one.
  it("an app creates a watch on a consented connection", async () => {
    const a = await newApp("dpop3.json");
    const t = await signIn(a, "ops:read events:read events:watch");
    expect(t.scope?.split(" ")).toContain("events:watch");
    const sub = await a.call<{ id: string }>("POST", "/v1/subscriptions", { body: { name: "watch" } });
    const w = await a.call<{ id: string }>("POST", "/v1/watches", {
      body: { connection: "github", kind: "github.issue.changed", args: { owner: "kelso-test", name: "widgets" }, events: ["issue.created"], subscription: sub.id },
    });
    expect(w.id).toMatch(/^wat_/);
  });

  it("refuses an app whose consent was revoked", async () => {
    const a = await newApp("dpop4.json");
    await signIn(a, "events:read");
    // An app can't revoke itself (forbidden); the user does, in kelso.
    const self = await a.call("DELETE", `/v1/me/apps/${appInfo.client_id}`).catch((e: unknown) => e as ApiError);
    expect((self as ApiError).status).toBe(403);
    await control(info, "POST", `/apps/${appInfo.client_id}/revoke`);
    const err = await a.call("GET", "/v1/me").catch((e: unknown) => e);
    expect(err instanceof ApiError || err instanceof OAuthError).toBe(true);
  });
});
