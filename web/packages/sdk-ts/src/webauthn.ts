// WebAuthn JSON plumbing. The gateway is the relying party (05 Human authentication): it sends
// PublicKeyCredential{Creation,Request}OptionsJSON and verifies the RegistrationResponseJSON or
// AuthenticationResponseJSON the page returns. The page only converts between JSON and the browser API; it holds no
// authority. The conversions are written out instead of relying on PublicKeyCredential.parse*FromJSON, which not
// every supported browser has.

import { decode as b64decode, encode as b64encode } from "./b64url";
import type { StepUpAssertion } from "./stepup";

type JSONObject = Record<string, unknown>;

/** WebAuthnError reports malformed options from the server or an unusable credential. */
export class WebAuthnError extends Error {
  constructor(reason: string) {
    super(`webauthn: ${reason}`);
    this.name = "WebAuthnError";
  }
}

function obj(v: unknown, what: string): JSONObject {
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new WebAuthnError(`${what} is not an object`);
  return v as JSONObject;
}

function bin(v: unknown, what: string): ArrayBuffer {
  if (typeof v !== "string") throw new WebAuthnError(`${what} is not base64url`);
  try {
    return b64decode(v).slice().buffer;
  } catch {
    throw new WebAuthnError(`${what} is not base64url`);
  }
}

function descriptors(v: unknown, what: string): PublicKeyCredentialDescriptor[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new WebAuthnError(`${what} is not an array`);
  return v.map((d, i) => {
    const o = obj(d, `${what}[${i}]`);
    const out: PublicKeyCredentialDescriptor = { type: "public-key", id: bin(o.id, `${what}[${i}].id`) };
    if (Array.isArray(o.transports)) out.transports = o.transports.filter((t): t is AuthenticatorTransport => typeof t === "string");
    return out;
  });
}

/** creationOptions converts PublicKeyCredentialCreationOptionsJSON for navigator.credentials.create. */
export function creationOptions(json: unknown): PublicKeyCredentialCreationOptions {
  const o = obj(json, "creation options");
  const user = obj(o.user, "user");
  const rp = obj(o.rp, "rp");
  if (!Array.isArray(o.pubKeyCredParams)) throw new WebAuthnError("pubKeyCredParams is not an array");
  const out: PublicKeyCredentialCreationOptions = {
    ...(o as object),
    rp: rp as unknown as PublicKeyCredentialRpEntity,
    user: { ...(user as object), id: bin(user.id, "user.id") } as PublicKeyCredentialUserEntity,
    challenge: bin(o.challenge, "challenge"),
    pubKeyCredParams: o.pubKeyCredParams as PublicKeyCredentialParameters[],
  };
  const ex = descriptors(o.excludeCredentials, "excludeCredentials");
  if (ex) out.excludeCredentials = ex;
  else delete out.excludeCredentials;
  delete (out as unknown as JSONObject).hints;
  return out;
}

/** requestOptions converts PublicKeyCredentialRequestOptionsJSON for navigator.credentials.get. */
export function requestOptions(json: unknown): PublicKeyCredentialRequestOptions {
  const o = obj(json, "request options");
  const out: PublicKeyCredentialRequestOptions = { ...(o as object), challenge: bin(o.challenge, "challenge") };
  const allow = descriptors(o.allowCredentials, "allowCredentials");
  if (allow) out.allowCredentials = allow;
  else delete out.allowCredentials;
  delete (out as unknown as JSONObject).hints;
  return out;
}

/** challengeOf returns the base64url challenge of options JSON, for comparison with a locally computed one. */
export function challengeOf(json: unknown): string {
  const c = obj(json, "options").challenge;
  if (typeof c !== "string") throw new WebAuthnError("challenge is not base64url");
  return c;
}

// ArrayBuffer.isView rather than instanceof ArrayBuffer, which fails for buffers from another realm.
const b64 = (b: ArrayBuffer | ArrayBufferView) => b64encode(ArrayBuffer.isView(b) ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength) : new Uint8Array(b));

/** registrationJSON converts a credential from navigator.credentials.create to RegistrationResponseJSON. */
export function registrationJSON(c: PublicKeyCredential): JSONObject {
  const r = c.response as AuthenticatorAttestationResponse;
  const response: JSONObject = {
    clientDataJSON: b64(r.clientDataJSON),
    attestationObject: b64(r.attestationObject),
    transports: typeof r.getTransports === "function" ? r.getTransports() : [],
  };
  if (typeof r.getAuthenticatorData === "function") response.authenticatorData = b64(r.getAuthenticatorData());
  if (typeof r.getPublicKeyAlgorithm === "function") response.publicKeyAlgorithm = r.getPublicKeyAlgorithm();
  const pk = typeof r.getPublicKey === "function" ? r.getPublicKey() : null;
  if (pk) response.publicKey = b64(pk);
  return {
    id: c.id,
    rawId: b64(c.rawId),
    type: c.type,
    response,
    clientExtensionResults: c.getClientExtensionResults(),
    ...(c.authenticatorAttachment ? { authenticatorAttachment: c.authenticatorAttachment } : {}),
  };
}

/** assertionJSON converts a credential from navigator.credentials.get to AuthenticationResponseJSON. */
export function assertionJSON(c: PublicKeyCredential): JSONObject {
  const r = c.response as AuthenticatorAssertionResponse;
  const response: JSONObject = {
    clientDataJSON: b64(r.clientDataJSON),
    authenticatorData: b64(r.authenticatorData),
    signature: b64(r.signature),
  };
  if (r.userHandle) response.userHandle = b64(r.userHandle);
  return {
    id: c.id,
    rawId: b64(c.rawId),
    type: c.type,
    response,
    clientExtensionResults: c.getClientExtensionResults(),
    ...(c.authenticatorAttachment ? { authenticatorAttachment: c.authenticatorAttachment } : {}),
  };
}

/** stepUpAssertion converts an assertion to the Kelso-Step-Up header JSON. */
export function stepUpAssertion(challengeID: string, c: PublicKeyCredential): StepUpAssertion {
  const r = c.response as AuthenticatorAssertionResponse;
  return {
    challenge_id: challengeID,
    credential_id: b64(c.rawId),
    authenticator_data: b64(r.authenticatorData),
    client_data_json: b64(r.clientDataJSON),
    signature: b64(r.signature),
  };
}

/** Ceremonies is the browser API the admin uses; tests substitute it. */
export interface Ceremonies {
  create(options: PublicKeyCredentialCreationOptions, signal?: AbortSignal): Promise<PublicKeyCredential>;
  get(options: PublicKeyCredentialRequestOptions, signal?: AbortSignal): Promise<PublicKeyCredential>;
}

/** browserCeremonies calls navigator.credentials. */
export const browserCeremonies: Ceremonies = {
  async create(publicKey, signal) {
    const c = await navigator.credentials.create({ publicKey, ...(signal ? { signal } : {}) });
    if (!(c instanceof PublicKeyCredential)) throw new WebAuthnError("no credential created");
    return c;
  },
  async get(publicKey, signal) {
    const c = await navigator.credentials.get({ publicKey, ...(signal ? { signal } : {}) });
    if (!(c instanceof PublicKeyCredential)) throw new WebAuthnError("no assertion");
    return c;
  },
};
