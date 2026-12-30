// A registered app acting for a user (ADR-0031; 05 Registered apps), for Node and other non-browser runtimes:
//   - the authorization code flow with PKCE (S256), RFC 9207's iss check on the callback and dpop_jkt, so the code is
//     bound to the app's DPoP key before it leaves kelso;
//   - client authentication with private_key_jwt on every token request (./assertion.ts);
//   - DPoP-bound tokens (RFC 9449): a proof on every token request and API call, with ath over the access token, and
//     the server's DPoP-Nonce kept per origin and endpoint class and retried once when demanded;
//   - refresh with rotation, one refresh at a time, ahead of expiry and once after an invalid_token answer.
// Tokens are secrets: they live in a TokenStore the app chooses (memory by default) and never appear in an error.

import type { components } from "../gen/kelso.v1";
import { encode as b64encode } from "../b64url";
import { ApiError, clientHeader } from "../client";
import { type DPoPKey, proof, thumbprint } from "../dpop";
import type { JSONValue } from "../jcs";
import { assertionType, type ClientKey, clientAssertion } from "./assertion";

type Problem = components["schemas"]["Problem"];

/** Tokens are what the token endpoint issued. */
export interface Tokens {
  accessToken: string;
  refreshToken?: string;
  /** When the access token expires, in ms since the epoch. */
  expiresAt: number;
  scope?: string;
  /** The work session the tokens belong to (kelso_session). */
  session?: string;
}

/**
 * TokenStore keeps an app's tokens for one user. The refresh token is a long-lived secret: store it sealed.
 *
 * Refresh tokens rotate and are single use: presenting one twice (two processes refreshing at once, or a retry after
 * a lost response) is reuse, and kelso ends the whole token family. AppClient serialises refreshes within one
 * instance only. When several processes or replicas share one store, the store must serialise them across processes
 * too: hold a lock (a database row lock, an advisory lock) around refresh, or make save a compare-and-swap on the
 * refresh token and reload on conflict, so only one of them presents a given refresh token.
 */
export interface TokenStore {
  load(): Promise<Tokens | undefined>;
  save(t: Tokens): Promise<void>;
  clear(): Promise<void>;
}

/** memoryTokenStore keeps tokens in memory. */
export function memoryTokenStore(): TokenStore {
  let v: Tokens | undefined;
  return {
    load: () => Promise.resolve(v),
    save: (t) => {
      v = t;
      return Promise.resolve();
    },
    clear: () => {
      v = undefined;
      return Promise.resolve();
    },
  };
}

/** OAuthError is an RFC 6749 error from the token endpoint or the authorization callback. */
export class OAuthError extends Error {
  readonly status: number;
  readonly error: string;
  readonly description: string | undefined;
  /** code is kelso's stable code for the cause, when it has one: user_disabled. */
  readonly code: string | undefined;
  /** canPass says, with code, whether the same request may succeed later as it is: wait, the user need not sign in again. */
  readonly canPass: boolean | undefined;
  constructor(status: number, error: string, description?: string, cause: { code?: string; canPass?: boolean } = {}) {
    super(`oauth: ${error}${description ? `: ${description}` : ""}`);
    this.name = "OAuthError";
    this.status = status;
    this.error = error;
    this.description = description;
    this.code = cause.code;
    this.canPass = cause.canPass;
  }
}

/** AppClientOptions configure an AppClient. */
export interface AppClientOptions {
  /** kelso's origin: the issuer of its tokens and the audience of the client assertions. */
  issuer: string;
  /** The registered client id (app_…). */
  clientId: string;
  /** The redirect URI exactly as registered. */
  redirectUri: string;
  clientKey: ClientKey;
  /** The DPoP key every token is bound to (./keystore.ts keeps one across restarts). */
  dpopKey: DPoPKey;
  tokens?: TokenStore;
  fetch?: typeof fetch;
  now?: () => Date;
  /** The resource the tokens are for; default issuer + "/v1". */
  resource?: string;
  /** Refresh when the access token has less than this left, in seconds; default 30. */
  refreshSkew?: number;
  /**
   * The Kelso-Client header value: kelso's CSRF check requires it on a state-changing request without an
   * Authorization header (the token endpoint). Lower-case letters, digits and dashes; default "sdk-ts-app".
   */
  clientName?: string;
}

/** AuthorizationRequest is a pending code flow: send the user to url, keep the rest for exchange. */
export interface AuthorizationRequest {
  url: string;
  state: string;
  verifier: string;
  resource: string;
}

/** RequestOptions are the options of AppClient.fetch and AppClient.call. */
export interface RequestOptions {
  query?: Record<string, string | number | boolean | undefined>;
  body?: JSONValue;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

const maxTokenResponse = 1 << 20;
const maxAPIResponse = 16 << 20;

/** readCapped reads a response body as text, refusing one over max bytes. */
export async function readCapped(res: globalThis.Response, max: number): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      throw new Error(`kelso app: response larger than ${max} bytes`);
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let o = 0;
  for (const c of chunks) {
    all.set(c, o);
    o += c.byteLength;
  }
  return new TextDecoder().decode(all);
}

function randomToken(): string {
  return b64encode(crypto.getRandomValues(new Uint8Array(32)));
}

async function sha256b64(s: string): Promise<string> {
  return b64encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))));
}

/** constantTimeEqual compares two strings without an early exit on the first difference. */
export function constantTimeEqual(a: string, b: string): boolean {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  let d = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) d |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return d === 0;
}

/**
 * needsNonce reports a use_dpop_nonce answer with a fresh nonce: 401 with the WWW-Authenticate error (a resource), or
 * 400 or 401 with the OAuth error body (the token endpoint).
 */
function needsNonce(res: globalThis.Response, body: string | undefined): boolean {
  if (!res.headers.has("DPoP-Nonce")) return false;
  if (res.status === 401 && /use_dpop_nonce/.test(res.headers.get("WWW-Authenticate") ?? "")) return true;
  return (res.status === 400 || res.status === 401) && body !== undefined && /"use_dpop_nonce"/.test(body);
}

/** AppClient is one app acting for one user. */
export class AppClient {
  readonly issuer: string;
  readonly resource: string;
  private readonly f: typeof fetch;
  private readonly now: () => Date;
  private readonly store: TokenStore;
  private readonly nonces = new Map<string, string>();
  private refreshing: Promise<Tokens> | undefined;
  private readonly clientName: string;

  constructor(private readonly opts: AppClientOptions) {
    const u = new URL(opts.issuer);
    if (u.protocol !== "https:" || u.origin !== opts.issuer.replace(/\/$/, "")) throw new Error("kelso app: the issuer must be an https origin");
    if (!opts.clientId) throw new Error("kelso app: no client id");
    this.issuer = u.origin;
    this.resource = opts.resource ?? `${this.issuer}/v1`;
    this.f = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.now = opts.now ?? (() => new Date());
    this.store = opts.tokens ?? memoryTokenStore();
    this.clientName = opts.clientName ?? "sdk-ts-app";
    if (!/^[a-z][a-z0-9-]{0,31}$/.test(this.clientName)) throw new Error("kelso app: clientName must match [a-z][a-z0-9-]{0,31}");
  }

  /** authorize starts the code flow for scope (space-separated): send the user to the returned url. */
  async authorize(scope: string, extra: { level?: string } = {}): Promise<AuthorizationRequest> {
    const state = randomToken();
    const verifier = randomToken();
    const q = new URLSearchParams({
      response_type: "code",
      client_id: this.opts.clientId,
      redirect_uri: this.opts.redirectUri,
      code_challenge: await sha256b64(verifier),
      code_challenge_method: "S256",
      state,
      resource: this.resource,
      dpop_jkt: await thumbprint(this.opts.dpopKey.jwk),
    });
    if (scope) q.set("scope", scope);
    if (extra.level) q.set("kelso_level", extra.level);
    return { url: `${this.issuer}/oauth2/authorize?${q.toString()}`, state, verifier, resource: this.resource };
  }

  /**
   * exchange checks the callback (state, iss, error) and redeems its code. callback is the URL the browser came back
   * to, or its query.
   */
  async exchange(req: AuthorizationRequest, callback: string | URL | URLSearchParams): Promise<Tokens> {
    const q = callback instanceof URLSearchParams ? callback : new URL(callback.toString()).searchParams;
    if (!constantTimeEqual(q.get("state") ?? "", req.state)) throw new OAuthError(0, "invalid_request", "the callback's state does not match the request");
    if (q.get("iss") !== this.issuer) throw new OAuthError(0, "invalid_request", "the callback's iss is not this issuer");
    const err = q.get("error");
    if (err) throw new OAuthError(0, err, q.get("error_description") ?? undefined);
    const code = q.get("code");
    if (!code) throw new OAuthError(0, "invalid_request", "the callback has no code");
    return this.token({ grant_type: "authorization_code", code, code_verifier: req.verifier, redirect_uri: this.opts.redirectUri, resource: req.resource });
  }

  /**
   * refresh rotates the refresh token. Concurrent callers of this instance share one request (see TokenStore for
   * several processes). When kelso refuses the refresh token (invalid_grant: revoked, expired, or ended by reuse
   * detection), it is dropped from the store, so later calls don't ask again: they fail until the user signs in
   * again (authorize). Any other refusal keeps it: with canPass (a disabled user) the same refresh works later.
   */
  refresh(): Promise<Tokens> {
    this.refreshing ??= (async () => {
      try {
        const t = await this.store.load();
        if (!t?.refreshToken) throw new OAuthError(0, "invalid_grant", "no refresh token");
        try {
          return await this.token({ grant_type: "refresh_token", refresh_token: t.refreshToken });
        } catch (e) {
          if (e instanceof OAuthError && e.error === "invalid_grant") {
            const cur = await this.store.load();
            if (cur?.refreshToken === t.refreshToken) {
              const rest: Tokens = { ...cur };
              delete rest.refreshToken;
              await this.store.save(rest);
            }
          }
          throw e;
        }
      } finally {
        this.refreshing = undefined;
      }
    })();
    return this.refreshing;
  }

  /** tokens returns the stored tokens, if any. */
  tokens(): Promise<Tokens | undefined> {
    return this.store.load();
  }

  /** signOut forgets the tokens (the user revokes the app's access in kelso: DELETE /v1/me/apps/{app}). */
  signOut(): Promise<void> {
    return this.store.clear();
  }

  /** accessToken returns a valid access token, refreshing when it is about to expire. */
  async accessToken(): Promise<string> {
    const t = await this.store.load();
    if (!t) throw new OAuthError(0, "invalid_grant", "not signed in");
    if (t.expiresAt - (this.opts.refreshSkew ?? 30) * 1000 > this.now().getTime()) return t.accessToken;
    if (!t.refreshToken) return t.accessToken; // the server will say when it's over
    return (await this.refresh()).accessToken;
  }

  private nonceClass(u: URL): string {
    return u.origin + (u.pathname.startsWith("/oauth2/") ? "/oauth2" : "");
  }

  private async proofFor(method: string, u: URL, access?: string): Promise<string> {
    const nonce = this.nonces.get(this.nonceClass(u));
    return proof(this.opts.dpopKey, { method, url: u, now: this.now(), ...(nonce ? { nonce } : {}), ...(access ? { ath: await sha256b64(access) } : {}) });
  }

  private keepNonce(u: URL, res: globalThis.Response): void {
    const n = res.headers.get("DPoP-Nonce");
    if (n) this.nonces.set(this.nonceClass(u), n);
  }

  private async token(form: Record<string, string>): Promise<Tokens> {
    const u = new URL("/oauth2/token", this.issuer);
    for (let attempt = 0; ; attempt++) {
      const body = new URLSearchParams({
        ...form,
        client_id: this.opts.clientId,
        client_assertion_type: assertionType,
        client_assertion: await clientAssertion(this.opts.clientKey, { clientId: this.opts.clientId, issuer: this.issuer, now: this.now() }),
      });
      const res = await this.f(u, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json", [clientHeader]: this.clientName, DPoP: await this.proofFor("POST", u) },
        body: body.toString(),
        redirect: "error",
        cache: "no-store",
      });
      this.keepNonce(u, res);
      const text = await readCapped(res, maxTokenResponse);
      if (attempt === 0 && needsNonce(res, text)) continue;
      let j: Record<string, unknown>;
      try {
        j = JSON.parse(text) as Record<string, unknown>;
      } catch {
        j = {};
      }
      if (res.status !== 200) {
        throw new OAuthError(res.status, typeof j.error === "string" ? j.error : "server_error", typeof j.error_description === "string" ? j.error_description : undefined, {
          ...(typeof j.code === "string" ? { code: j.code } : {}),
          ...(typeof j.can_pass === "boolean" ? { canPass: j.can_pass } : {}),
        });
      }
      if (typeof j.access_token !== "string" || !j.access_token || typeof j.token_type !== "string" || j.token_type.toLowerCase() !== "dpop") {
        throw new OAuthError(res.status, "invalid_response", "the token response is not a DPoP-bound token");
      }
      const prev = await this.store.load();
      const expiresIn = typeof j.expires_in === "number" && j.expires_in > 0 ? j.expires_in : 300;
      const t: Tokens = { accessToken: j.access_token, expiresAt: this.now().getTime() + expiresIn * 1000 };
      const rt = typeof j.refresh_token === "string" && j.refresh_token ? j.refresh_token : form.grant_type === "refresh_token" ? prev?.refreshToken : undefined;
      if (rt) t.refreshToken = rt;
      if (typeof j.scope === "string") t.scope = j.scope;
      if (typeof j.kelso_session === "string") t.session = j.kelso_session;
      await this.store.save(t);
      return t;
    }
  }

  /** url resolves an API path ("/v1/…") against the issuer, refusing anything else. */
  private url(path: string, query?: RequestOptions["query"]): URL {
    // Dot segments are refused raw and percent-encoded (%2e: the URL parser resolves "/v1/%2e%2e/x" to "/x"), and
    // so are encoded slashes and backslashes; the resolved path must still be the one given, under /v1/.
    if (!path.startsWith("/v1/") || path.includes("//") || /(^|\/)\.\.?(\/|$)/.test(path) || /[?#\\]/.test(path) || /%(2e|2f|5c)/i.test(path)) {
      throw new Error("kelso app: the path must be an API path under /v1/ without query or dot segments");
    }
    const u = new URL(path, this.issuer);
    if (u.origin !== this.issuer) throw new Error("kelso app: cross-origin request refused");
    if (!u.pathname.startsWith("/v1/") || u.pathname !== path) {
      throw new Error("kelso app: the path must be an API path under /v1/ without query or dot segments");
    }
    for (const [k, v] of Object.entries(query ?? {})) if (v !== undefined) u.searchParams.set(k, String(v));
    return u;
  }

  /**
   * fetch sends an API request with the access token and a DPoP proof and returns the raw response (for streams). It
   * retries once with a demanded nonce, and once after refreshing when the access token was refused.
   */
  async fetch(method: string, path: string, o: RequestOptions = {}): Promise<globalThis.Response> {
    const u = this.url(path, o.query);
    const body = o.body === undefined ? undefined : JSON.stringify(o.body);
    let refreshed = false;
    let nonced = false;
    for (;;) {
      const access = await this.accessToken();
      const headers = new Headers(o.headers);
      headers.set("Authorization", `DPoP ${access}`);
      headers.set("DPoP", await this.proofFor(method, u, access));
      if (!headers.has("Accept")) headers.set("Accept", "application/json, application/problem+json");
      headers.set(clientHeader, this.clientName);
      if (body !== undefined) headers.set("Content-Type", "application/json");
      const res = await this.f(u, { method, headers, ...(body === undefined ? {} : { body }), redirect: "error", cache: "no-store", ...(o.signal ? { signal: o.signal } : {}) });
      this.keepNonce(u, res);
      if (res.status === 401) {
        const wa = res.headers.get("WWW-Authenticate") ?? "";
        if (!nonced && needsNonce(res, undefined)) {
          nonced = true;
          await res.body?.cancel();
          continue;
        }
        if (!refreshed && /invalid_token/.test(wa) && (await this.store.load())?.refreshToken) {
          refreshed = true;
          await res.body?.cancel();
          await this.refresh();
          continue;
        }
      }
      return res;
    }
  }

  /** call sends an API request and decodes the JSON answer (undefined for 204); a problem is an ApiError. */
  async call<T>(method: string, path: string, o: RequestOptions = {}): Promise<T> {
    const res = await this.fetch(method, path, o);
    const text = await readCapped(res, maxAPIResponse);
    const ctype = res.headers.get("Content-Type") ?? "";
    if (!res.ok) {
      let problem: Problem | undefined;
      if (/^application\/(problem\+)?json\b/.test(ctype)) {
        try {
          problem = JSON.parse(text) as Problem;
        } catch {
          problem = undefined;
        }
      }
      throw new ApiError(res.status, problem);
    }
    if (res.status === 204 || text === "") return undefined as T;
    if (!/^application\/json\b/.test(ctype)) throw new ApiError(res.status);
    return JSON.parse(text) as T;
  }
}
