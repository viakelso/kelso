// Step-up binding (05 Human authentication): a widening request carries a fresh passkey assertion over a challenge
// the gateway derives from
//
//   request_hash = base64url(SHA-256(JCS({workspace, method, route, params, body, expected_version})))
//
// exactly as sdk/go StepUpRequestHash computes it and api/testvectors/stepup.json pins it:
//   workspace         the id of the workspace the request is for (GET /v1/me names it), "wsp_…"
//   method            upper-case HTTP method, "POST"
//   route             the OpenAPI path template, "/v1/admin/connections/{connection}/adopt"
//   params            the path and query parameters by name, one string each ({} when none). A name used both as a
//                     path and a query parameter, or a query parameter with several values, is refused: either
//                     would let two different requests share a hash.
//   body              the full JSON body as sent (a credential put includes its sealed blob), or null without a body;
//                     the value at each of the route's write-only paths (a property its request schema marks
//                     writeOnly, by position, such as a provider's client_secret) is replaced by
//                     "sha256:" + base64url(SHA-256(JCS(value))) first (bindTarget); a key of the same name elsewhere,
//                     in a free-form object such as a policy's rules, is kept. The gateway stores and a hand-off shows
//                     this bound form, never the secret.
//   expected_version  the If-Match value, or null
// The assertion travels in the Kelso-Step-Up header as base64url(JCS(StepUpAssertion)).

import { encode as b64encode, encodeText } from "./b64url";
import { writeOnlyPaths } from "./gen/writeonly";
import { canonicalize, type JSONValue } from "./jcs";

/** StepUpTarget is the request a step-up is bound to. */
export class StepUpTargetError extends Error {
  override name = "StepUpTargetError";
}

/**
 * stepUpParams merges path and query parameters into the hash's params map. It refuses a query name that is also a
 * path parameter and a query value that is a list, instead of joining it: both would make the hash ambiguous.
 */
export function stepUpParams(path: Readonly<Record<string, string>>, query: Readonly<Record<string, string | number | boolean | readonly string[] | undefined>> = {}): Record<string, string> {
  const out: Record<string, string> = { ...path };
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined) continue;
    if (Object.hasOwn(path, k)) throw new StepUpTargetError(`step-up: query parameter ${k} shadows a path parameter`);
    if (Array.isArray(v)) throw new StepUpTargetError(`step-up: query parameter ${k} has several values`);
    out[k] = String(v);
  }
  return out;
}

export interface StepUpTarget {
  workspace: string;
  method: string;
  route: string;
  params: Record<string, string>;
  body: JSONValue | null;
  expected_version: string | null;
}

/** StepUpAssertion is the JSON inside the Kelso-Step-Up header (OpenAPI StepUpAssertion). */
export interface StepUpAssertion {
  challenge_id: string;
  credential_id: string;
  authenticator_data: string;
  client_data_json: string;
  signature: string;
}

/** stepUpHeader is the request header that carries the assertion. */
export const stepUpHeader = "Kelso-Step-Up";

// The method is hashed as given, like sdk/go; a lower-case one would hash differently there, so it is refused.
const upper = (m: string) => {
  if (!/^[A-Z]+$/.test(m)) throw new StepUpTargetError("step-up: method must be upper case");
  return m;
};

/** canonicalTarget returns the JCS bytes the request hash is computed over. */
export function canonicalTarget(t: StepUpTarget): string {
  if (!t.workspace) throw new StepUpTargetError("step-up: the request's workspace is missing");
  return canonicalize({
    workspace: t.workspace,
    method: upper(t.method),
    route: t.route,
    params: t.params,
    body: t.body,
    expected_version: t.expected_version,
  });
}

/** requestHash returns base64url(SHA-256(JCS(bindTarget(target)))) for a request as sent. */
export async function requestHash(t: StepUpTarget): Promise<string> {
  return boundHash(await bindTarget(t));
}

/** boundHash returns base64url(SHA-256(JCS(target))) for a request already in its bound form, as a hand-off shows it. */
export async function boundHash(t: StepUpTarget): Promise<string> {
  return sha256(canonicalTarget(t));
}

/**
 * bindTarget returns t with the value at each of its route's write-only paths (writeOnlyPaths) replaced by its digest:
 * the form the step-up binds. Every other value is kept. The digest is only as strong as the value is unguessable; a
 * client secret is high-entropy.
 */
export async function bindTarget(t: StepUpTarget): Promise<StepUpTarget> {
  let body = t.body;
  for (const p of writeOnlyPaths.get(`${t.method} ${t.route}`) ?? []) body = await bindAt(body, p);
  return { ...t, body };
}

/** itemSegment stands for every item of an array in a write-only path. */
const itemSegment = "*";

/** bindAt returns v with the value at path p (an object member, or with itemSegment every array item) digested. */
async function bindAt(v: JSONValue | null, p: readonly string[]): Promise<JSONValue | null> {
  if (p.length === 0 || v === null || typeof v !== "object") return v;
  const [head, ...rest] = p;
  if (Array.isArray(v)) {
    if (head !== itemSegment) return v;
    return Promise.all(v.map((x) => (rest.length === 0 ? digest(x) : bindAt(x, rest)))) as Promise<JSONValue>;
  }
  if (head === undefined || head === itemSegment || !Object.hasOwn(v, head)) return v;
  const x = (v as Record<string, JSONValue>)[head];
  if (x === undefined) return v;
  // fromEntries defines own properties, so a member named __proto__ stays a member.
  const entries = Object.entries(v).map(([k, y]) => [k, y] as [string, JSONValue | null]);
  const bound = rest.length === 0 ? await digest(x) : await bindAt(x, rest);
  return Object.fromEntries(entries.map(([k, y]) => [k, k === head ? bound : y])) as JSONValue;
}

async function digest(x: JSONValue): Promise<string> {
  return "sha256:" + (await sha256(canonicalize(x)));
}

async function sha256(s: string): Promise<string> {
  return b64encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))));
}

/**
 * encodeUpstreamStepUp returns the Kelso-Step-Up header value of an upstream confirmation (ADR-0027 §2.6): the
 * challenge the provider's callback confirmed for this request, which the gateway spends against the request's hash.
 */
export function encodeUpstreamStepUp(challengeId: string): string {
  return encodeText(canonicalize({ challenge_id: challengeId, method: "upstream" }));
}

/** encodeStepUp returns the Kelso-Step-Up header value for an assertion. */
export function encodeStepUp(a: StepUpAssertion): string {
  return encodeText(canonicalize({ ...a }));
}
