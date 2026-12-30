import { describe, expect, it } from "vitest";

import { decode, encode } from "../../src/b64url";
import { thumbprint } from "../../src/dpop";
import { assertionType, generateClientKey, type PublicJWK } from "../../src/app/assertion";
import { memoryKeyStore } from "../../src/app/keystore";
import { AppClient, constantTimeEqual, OAuthError } from "../../src/app/oauth";
import { ApiError } from "../../src/client";

const issuer = "https://kelso.test";
const part = (jwt: string, i: number) => JSON.parse(new TextDecoder().decode(decode(jwt.split(".")[i]!))) as Record<string, unknown>;

async function verifyES256(jwt: string, jwk: PublicJWK | Record<string, unknown>): Promise<boolean> {
  const pub = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x as string, y: jwk.y as string }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const [a, b, s] = jwt.split(".");
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, decode(s!), new TextEncoder().encode(`${a}.${b}`));
}

const sha = async (s: string) => encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))));

/** fakeServer is a gateway's token endpoint and one API route, checking what kelso checks. */
async function setup(opts: { accessTTL?: number } = {}) {
  const { key: clientKey } = await generateClientKey();
  const dpopKey = await memoryKeyStore().loadOrCreate();
  const jkt = await thumbprint(dpopKey.jwk);
  const log: { path: string; status: number; form?: URLSearchParams }[] = [];
  const state = { nonce: "n-1", issued: 0, refreshes: 0, disabled: false, valid: new Set<string>(), refresh: "", codes: new Map<string, string>() };
  const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
  const fetchFn: typeof fetch = async (input, init) => {
    const u = new URL(input instanceof Request ? input.url : input.toString());
    const h = new Headers(init?.headers);
    const proof = h.get("DPoP") ?? "";
    const ph = part(proof, 0);
    const pc = part(proof, 1);
    if (ph.typ !== "dpop+jwt" || !(await verifyES256(proof, ph.jwk as PublicJWK)) || pc.htu !== u.origin + u.pathname || pc.htm !== init?.method) {
      return json(400, { error: "invalid_dpop_proof" });
    }
    if (u.pathname === "/oauth2/token") {
      if (h.get("Kelso-Client") !== "sdk-ts-app") return json(401, { code: "unauthenticated", detail: "the Kelso-Client header is required" });
      const form = new URLSearchParams(init!.body as string);
      if (pc.nonce !== state.nonce) {
        // kelso answers 401 here (RFC 9449 §8 says 400): the client takes either.
        const status = state.issued % 2 ? 400 : 401;
        log.push({ path: u.pathname, status, form });
        return json(status, { error: "use_dpop_nonce" }, { "DPoP-Nonce": state.nonce });
      }
      const as = form.get("client_assertion") ?? "";
      const ac = part(as, 1);
      if (form.get("client_assertion_type") !== assertionType || !(await verifyES256(as, clientKey.publicJwk)) || ac.aud !== issuer || ac.iss !== "app_test" || ac.sub !== "app_test") {
        return json(401, { error: "invalid_client" });
      }
      if (state.disabled) {
        log.push({ path: u.pathname, status: 400, form });
        return json(400, { error: "unauthorized_client", code: "user_disabled", can_pass: true });
      }
      let ok = false;
      if (form.get("grant_type") === "authorization_code") {
        ok = state.codes.get(form.get("code") ?? "") === (await sha(form.get("code_verifier") ?? "")) && form.get("redirect_uri") === "https://app.test/cb";
      } else if (form.get("grant_type") === "refresh_token") {
        ok = form.get("refresh_token") === state.refresh;
        state.refreshes++;
      }
      log.push({ path: u.pathname, status: ok ? 200 : 400, form });
      if (!ok) return json(400, { error: "invalid_grant" });
      const at = `at-${++state.issued}`;
      state.valid.add(at);
      state.refresh = `rt-${state.issued}`;
      return json(200, { access_token: at, token_type: "DPoP", expires_in: opts.accessTTL ?? 600, refresh_token: state.refresh, scope: "events:read", kelso_session: "ses_1" });
    }
    const auth = h.get("Authorization") ?? "";
    const at = auth.replace(/^DPoP /, "");
    log.push({ path: u.pathname, status: 0 });
    if (pc.ath !== (await sha(at))) return json(401, { code: "unauthenticated" }, { "WWW-Authenticate": 'DPoP error="invalid_dpop_proof"' });
    if (!state.valid.has(at)) return json(401, { code: "unauthenticated", title: "x" }, { "WWW-Authenticate": 'DPoP error="invalid_token"', "Content-Type": "application/problem+json" });
    if (u.pathname === "/v1/me") return json(200, { principal: "usr_1", kind: "user", jkt });
    return json(404, { code: "not_found", title: "Not found" }, { "Content-Type": "application/problem+json" });
  };
  const app = new AppClient({ issuer, clientId: "app_test", redirectUri: "https://app.test/cb", clientKey, dpopKey, fetch: fetchFn });
  const signIn = async () => {
    const req = await app.authorize("events:read events:watch");
    const q = new URL(req.url).searchParams;
    const code = "code-1";
    state.codes.set(code, q.get("code_challenge")!);
    return app.exchange(req, `https://app.test/cb?code=${code}&state=${q.get("state")}&iss=${encodeURIComponent(issuer)}`);
  };
  return { app, state, log, jkt, signIn };
}

describe("the authorization code flow", () => {
  it("builds the request with PKCE S256, dpop_jkt and the resource", async () => {
    const { app, jkt } = await setup();
    const req = await app.authorize("events:read");
    const u = new URL(req.url);
    expect(u.origin + u.pathname).toBe(`${issuer}/oauth2/authorize`);
    const q = u.searchParams;
    expect(Object.fromEntries(q)).toMatchObject({ response_type: "code", client_id: "app_test", redirect_uri: "https://app.test/cb", code_challenge_method: "S256", resource: `${issuer}/v1`, dpop_jkt: jkt, scope: "events:read", state: req.state });
    expect(q.get("code_challenge")).toBe(await sha(req.verifier));
    expect(req.state).not.toBe((await app.authorize("events:read")).state);
  });

  it("redeems the code with a client assertion and a DPoP proof, after the demanded nonce", async () => {
    const { signIn, log, app } = await setup();
    const t = await signIn();
    expect(t).toMatchObject({ accessToken: "at-1", refreshToken: "rt-1", scope: "events:read", session: "ses_1" });
    expect(log.filter((l) => l.path === "/oauth2/token").map((l) => l.status)).toEqual([401, 200]);
    expect(await app.call("GET", "/v1/me")).toMatchObject({ principal: "usr_1" });
  });

  it("refuses a callback with another state, another iss, an error or no code", async () => {
    const { app } = await setup();
    const req = await app.authorize("events:read");
    const cb = (q: string) => app.exchange(req, `https://app.test/cb?${q}`);
    const iss = `iss=${encodeURIComponent(issuer)}`;
    await expect(cb(`code=c&state=other&${iss}`)).rejects.toThrow(/state/);
    await expect(cb(`code=c&state=${req.state}&iss=https%3A%2F%2Fevil.test`)).rejects.toThrow(/iss/);
    await expect(cb(`code=c&state=${req.state}`)).rejects.toThrow(/iss/);
    const denied = await cb(`error=access_denied&state=${req.state}&${iss}`).catch((e: unknown) => e);
    expect(denied).toBeInstanceOf(OAuthError);
    expect((denied as OAuthError).error).toBe("access_denied");
    await expect(cb(`state=${req.state}&${iss}`)).rejects.toThrow(/no code/);
  });

  it("an invalid_grant from the token endpoint is an OAuthError without the code", async () => {
    const { app } = await setup();
    const req = await app.authorize("events:read");
    const err = (await app.exchange(req, `https://app.test/cb?code=never-issued&state=${req.state}&iss=${encodeURIComponent(issuer)}`).catch((e: unknown) => e)) as OAuthError;
    expect(err).toBeInstanceOf(OAuthError);
    expect(err.error).toBe("invalid_grant");
    expect(err.message).not.toContain("never-issued");
  });
});

describe("refresh", () => {
  it("rotates once for concurrent callers", async () => {
    const { signIn, app, state } = await setup();
    await signIn();
    const ts = await Promise.all([app.refresh(), app.refresh(), app.refresh()]);
    expect(state.refreshes).toBe(1);
    expect(new Set(ts.map((t) => t.accessToken)).size).toBe(1);
    expect((await app.tokens())?.refreshToken).toBe("rt-2");
  });

  it("refreshes ahead of expiry, and once after the gateway refused the access token", async () => {
    const short = await setup({ accessTTL: 10 });
    await short.signIn();
    await short.app.call("GET", "/v1/me");
    expect(short.state.refreshes).toBe(1); // 10 s left is inside the 30 s skew

    const s = await setup();
    await s.signIn();
    s.state.valid.clear(); // the gateway ended the access token
    expect(await s.app.call("GET", "/v1/me")).toMatchObject({ principal: "usr_1" });
    expect(s.state.refreshes).toBe(1);
  });

  it("after invalid_grant the dead refresh token is dropped: later calls don't ask again", async () => {
    const { signIn, app, state, log } = await setup({ accessTTL: 10 });
    await signIn();
    state.refresh = "rt-revoked"; // kelso ended the family
    const before = log.filter((l) => l.path === "/oauth2/token").length;
    const err = (await app.refresh().catch((e: unknown) => e)) as OAuthError;
    expect(err).toBeInstanceOf(OAuthError);
    expect(err.error).toBe("invalid_grant");
    expect((await app.tokens())?.refreshToken).toBeUndefined();
    const after = log.filter((l) => l.path === "/oauth2/token").length;
    expect(after).toBeGreaterThan(before);
    for (let i = 0; i < 3; i++) await app.call("GET", "/v1/me").catch(() => undefined);
    expect(log.filter((l) => l.path === "/oauth2/token").length).toBe(after);
  });

  it("a disabled user's refusal says that it can pass, and the refresh token is kept for then", async () => {
    const { signIn, app, state } = await setup();
    await signIn();
    state.disabled = true;
    const err = (await app.refresh().catch((e: unknown) => e)) as OAuthError;
    expect(err).toBeInstanceOf(OAuthError);
    expect(err).toMatchObject({ error: "unauthorized_client", code: "user_disabled", canPass: true });
    state.disabled = false;
    expect((await app.refresh()).refreshToken).toBe("rt-2");
    state.refresh = "rt-revoked";
    const ended = (await app.refresh().catch((e: unknown) => e)) as OAuthError;
    expect([ended.error, ended.code, ended.canPass]).toEqual(["invalid_grant", undefined, undefined]);
  });

  it("a problem answer is an ApiError with the code", async () => {
    const { signIn, app } = await setup();
    await signIn();
    const err = (await app.call("GET", "/v1/nothing").catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.code).toBe("not_found");
  });
});

describe("request guards", () => {
  it("refuses an issuer that is not an https origin and paths outside /v1", async () => {
    const { app } = await setup();
    const { key } = await generateClientKey();
    const dpopKey = await memoryKeyStore().loadOrCreate();
    expect(() => new AppClient({ issuer: "http://kelso.test", clientId: "a", redirectUri: "https://a/cb", clientKey: key, dpopKey })).toThrow(/https origin/);
    expect(() => new AppClient({ issuer: "https://kelso.test/x", clientId: "a", redirectUri: "https://a/cb", clientKey: key, dpopKey })).toThrow(/https origin/);
    for (const p of ["/oauth2/token", "/v1/../oauth2/token", "//evil.test/v1/x", "/v1/a?b=c", "/v1/./a", "https://evil.test/v1/a", "/v1/a\\b", "/v1/%2e%2e/oauth2/revoke", "/v1/%2E%2E/oauth2/token", "/v1/.%2e/x", "/v1/a%2fb", "/v1/a%5cb"]) {
      await expect(app.fetch("GET", p)).rejects.toThrow(/path/);
    }
  });

  it("compares in constant time", () => {
    expect(constantTimeEqual("abc", "abc")).toBe(true);
    expect(constantTimeEqual("abc", "abd")).toBe(false);
    expect(constantTimeEqual("abc", "ab")).toBe(false);
    expect(constantTimeEqual("", "")).toBe(true);
  });
});
