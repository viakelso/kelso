// The HTTP client the web admin uses for /v1. Same-origin only, JSON only, and every request carries what the
// gateway's CSRF and session-binding checks expect (22 Authentication to the API):
//   - a DPoP proof from the page's non-extractable key, retried once with the server's DPoP-Nonce;
//   - Content-Type: application/json on every non-GET request, even without a body;
//   - the custom header Kelso-Client: web-admin, which a cross-site form or simple request can't set;
//   - Kelso-Request: 1 on every request that isn't a GET: the gateway asks it of a web
//     session's request with a body that isn't DPoP-bound, and of every upstream begin and confirmation;
//   - credentials: same-origin, cache: no-store, redirect: error.
// Problems (RFC 9457) become ApiError with the stable code. Error messages never include request bodies.

import type { components } from "./gen/kelso.v1";
import { type DPoPKey, proof } from "./dpop";
import type { JSONValue } from "./jcs";
import { type StepUpTarget, stepUpHeader, stepUpParams } from "./stepup";

/** The custom CSRF header and its value. */
export const clientHeader = "Kelso-Client";
export const clientHeaderValue = "web-admin";

/** The header a page's own writes carry (authn.RequestHeader); a cross-site form can't send it. */
export const requestHeader = "Kelso-Request";
export const requestHeaderValue = "1";

type Problem = components["schemas"]["Problem"];

/** ApiError is a failed call, carrying the problem document when the gateway sent one. */
export class ApiError extends Error {
  readonly status: number;
  readonly problem: Problem | undefined;
  constructor(status: number, problem?: Problem) {
    super(problem ? `${problem.code}: ${problem.title}` : `HTTP ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.problem = problem;
  }
  /** code is the stable error code, or "internal" when the response had none. */
  get code(): string {
    return this.problem?.code ?? "internal";
  }
}

/** NoKeyError is a call refused before it is sent: the client binds its requests to a DPoP key and has none. */
export class NoKeyError extends Error {
  constructor() {
    super("kelso client: no session key; sign in again");
    this.name = "NoKeyError";
  }
}

/** Request describes one call by its OpenAPI route template, so a step-up can bind the exact same values. */
export interface Request {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  route: string;
  params?: Record<string, string>;
  query?: Record<string, string | number | boolean | readonly string[] | undefined>;
  body?: JSONValue;
  ifMatch?: string;
  idempotencyKey?: string;
  /** Present for routes that need a step-up: signs the request and returns the Kelso-Step-Up header value. */
  stepUp?: StepUpSigner;
  signal?: AbortSignal;
  /**
   * A call the page makes on its own (polling), not on a user action. It carries Kelso-Background: 1 so the gateway
   * doesn't count it as activity for the idle timeout, and onAnswer reports it as background.
   */
  background?: boolean;
}

/** backgroundHeader marks calls that are not user activity (05 Sessions: idle timeout). */
export const backgroundHeader = "Kelso-Background";

/** StepUpInfo is what a request carries besides its target: a page that sends the request again itself (after a
 * full-page round trip to the identity provider) needs it to send the same request. */
export interface StepUpInfo {
  idempotencyKey?: string;
}

/** StepUpSigner runs the step-up ceremony for target and returns the header value. */
export type StepUpSigner = (target: StepUpTarget, info?: StepUpInfo) => Promise<string>;

/** Response is a decoded answer with the ETag, when the gateway sent one, and its status (a 202 holds a change). */
export interface Response<T> {
  data: T;
  etag: string | undefined;
  status: number;
}

/** ClientOptions configure a Client. */
export interface ClientOptions {
  /** The gateway origin; the admin is served from it, so this is location.origin. */
  origin: string;
  fetch?: typeof fetch;
  /** The DPoP key bound to the session; undefined before sign-in. */
  dpopKey?: () => DPoPKey | undefined;
  /** Called after every answer, for the idle timer and the signed-out state. */
  onAnswer?: (status: number, info: { background: boolean }) => void;
  /** The session's workspace id (GET /v1/me), which a step-up binds; undefined before sign-in. */
  workspace?: () => string | undefined;
}

/** pathOf fills a route template; parameters are percent-encoded and dot segments refused. */
export function pathOf(route: string, params: Record<string, string> = {}): string {
  return route.replace(/\{([a-z_]+)\}/g, (_, name: string) => {
    const v = params[name];
    if (v === undefined || v === "" || v === "." || v === "..") throw new Error(`kelso client: path parameter ${name} missing or invalid`);
    return encodeURIComponent(v);
  });
}

/** targetOf returns the step-up target of a request for workspace (stepup.ts documents the fields). */
export function targetOf(r: Request, workspace: string): StepUpTarget {
  return { workspace, method: r.method, route: r.route, params: stepUpParams(r.params ?? {}, r.query), body: r.body ?? null, expected_version: r.ifMatch ?? null };
}

const methods: readonly Request["method"][] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/**
 * requestOf is the request a step-up target was made from (targetOf's inverse): the route's own parameters are path
 * parameters and the rest the query (stepUpParams refuses a query parameter that shadows one). A page that confirmed
 * a request at the identity provider in a full-page round trip sends it from here once it is back, with the
 * Idempotency-Key the signer was told (info), so a retry the gateway already ran isn't run twice.
 */
export function requestOf(t: StepUpTarget, info: StepUpInfo = {}): Request {
  const method = methods.find((m) => m === t.method);
  if (!method) throw new Error(`kelso client: method ${t.method} can't be sent`);
  const names = new Set([...t.route.matchAll(/\{([a-z_]+)\}/g)].map((m) => m[1]!));
  const params: Record<string, string> = {};
  const query: Record<string, string> = {};
  for (const [k, v] of Object.entries(t.params)) (names.has(k) ? params : query)[k] = v;
  return {
    method,
    route: t.route,
    ...(Object.keys(params).length ? { params } : {}),
    ...(Object.keys(query).length ? { query } : {}),
    ...(t.body !== null ? { body: t.body } : {}),
    ...(t.expected_version !== null ? { ifMatch: t.expected_version } : {}),
    ...(info.idempotencyKey ? { idempotencyKey: info.idempotencyKey } : {}),
  };
}

export class Client {
  private nonce: string | undefined;
  private readonly fetch: typeof fetch;
  constructor(private readonly opts: ClientOptions) {
    this.fetch = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  /** call sends r and returns the decoded JSON (undefined for 204). */
  async call<T>(r: Request): Promise<Response<T>> {
    const url = new URL(pathOf(r.route, r.params), this.opts.origin);
    if (url.origin !== new URL(this.opts.origin).origin) throw new Error("kelso client: cross-origin request refused");
    for (const [k, v] of Object.entries(r.query ?? {})) {
      if (v === undefined) continue;
      url.searchParams.set(k, Array.isArray(v) ? v.join(",") : String(v));
    }
    const headers = new Headers({ Accept: "application/json, application/problem+json", [clientHeader]: clientHeaderValue });
    if (r.method !== "GET") {
      headers.set("Content-Type", "application/json");
      headers.set(requestHeader, requestHeaderValue);
    }
    if (r.ifMatch) headers.set("If-Match", r.ifMatch);
    if (r.idempotencyKey) headers.set("Idempotency-Key", r.idempotencyKey);
    if (r.background) headers.set(backgroundHeader, "1");
    if (r.stepUp) {
      const wsp = this.opts.workspace?.();
      if (!wsp) throw new Error("kelso client: a step-up needs the session's workspace");
      headers.set(stepUpHeader, await r.stepUp(targetOf(r, wsp), r.idempotencyKey ? { idempotencyKey: r.idempotencyKey } : {}));
    }
    const body = r.body === undefined ? undefined : JSON.stringify(r.body);

    let res = await this.send(url, r, headers, body);
    if (res.status === 401 && res.headers.has("DPoP-Nonce") && /use_dpop_nonce/.test(res.headers.get("WWW-Authenticate") ?? "")) {
      res = await this.send(url, r, headers, body);
    }
    this.opts.onAnswer?.(res.status, { background: r.background === true });
    const ctype = res.headers.get("Content-Type") ?? "";
    if (!res.ok) {
      let problem: Problem | undefined;
      if (/^application\/(problem\+)?json\b/.test(ctype)) {
        try {
          problem = (await res.json()) as Problem;
        } catch {
          problem = undefined;
        }
      }
      throw new ApiError(res.status, problem);
    }
    const etag = res.headers.get("ETag") ?? undefined;
    if (res.status === 204) return { data: undefined as T, etag, status: res.status };
    if (!/^application\/json\b/.test(ctype)) throw new ApiError(res.status);
    return { data: (await res.json()) as T, etag, status: res.status };
  }

  private async send(url: URL, r: Request, headers: Headers, body: string | undefined): Promise<globalThis.Response> {
    if (this.opts.dpopKey) {
      const key = this.opts.dpopKey();
      if (!key) throw new NoKeyError();
      headers.set("DPoP", await proof(key, { method: r.method, url, ...(this.nonce ? { nonce: this.nonce } : {}) }));
    }
    const res = await this.fetch(url, {
      method: r.method,
      headers,
      ...(body === undefined ? {} : { body }),
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      ...(r.signal ? { signal: r.signal } : {}),
    });
    const n = res.headers.get("DPoP-Nonce");
    if (n) this.nonce = n;
    return res;
  }
}
