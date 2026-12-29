// Verification the mock gateway performs, so the admin's end-to-end tests fail when the page sends something the real
// gateway would refuse: WebAuthn client data and signatures (05 Human authentication), DPoP proofs (RFC 9449) and
// the step-up request hash (stepup.ts in @kelso/sdk-ts). This is test code; it is not shipped.

import { b64url, dpop } from "@kelso/sdk-ts";

/** mockWorkspace is the mock gateway's one workspace (the session's, which step-ups bind). */
export const mockWorkspace = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa";

const te = new TextEncoder();
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b as Uint8Array<ArrayBuffer>));

export class MockError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    detail?: string,
    readonly refusal?: string,
  ) {
    super(detail ?? code);
  }
}

/** derToRaw converts an ASN.1 DER ECDSA signature to r ‖ s (32 bytes each), the form WebCrypto verifies. */
export function derToRaw(der: Uint8Array): Uint8Array<ArrayBuffer> {
  let i = 2;
  if (der[0] !== 0x30) throw new MockError(400, "invalid_input", "signature");
  if (der[1]! & 0x80) i = 2 + (der[1]! & 0x7f);
  const read = () => {
    if (der[i++] !== 0x02) throw new MockError(400, "invalid_input", "signature");
    const n = der[i++]!;
    let v = der.subarray(i, i + n);
    i += n;
    while (v.length > 32 && v[0] === 0) v = v.subarray(1);
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    return out;
  };
  const r = read();
  const s = read();
  const raw = new Uint8Array(64);
  raw.set(r);
  raw.set(s, 32);
  return raw;
}

export interface StoredPasskey {
  id: string; // pk_…
  credentialID: string; // base64url
  spki: Uint8Array<ArrayBuffer>;
  name: string;
  createdAt: string;
}

/** checkClientData checks a ceremony's client data: type, challenge and origin. */
export function checkClientData(cdjB64: string, type: "webauthn.create" | "webauthn.get", challenge: string, origin: string): void {
  const cd = JSON.parse(new TextDecoder().decode(b64url.decode(cdjB64))) as { type: string; challenge: string; origin: string };
  if (cd.type !== type) throw new MockError(400, "invalid_input", "client data type");
  if (cd.challenge !== challenge) throw new MockError(400, "invalid_input", "challenge mismatch");
  if (cd.origin !== origin) throw new MockError(400, "invalid_input", "origin mismatch");
}

/** verifyAssertion checks rpIdHash, the UP and UV flags and the signature against the registered key. */
export async function verifyAssertion(pk: StoredPasskey, rpID: string, ad: string, cdj: string, sig: string): Promise<void> {
  const authData = b64url.decode(ad);
  const rpHash = await sha256(te.encode(rpID));
  if (authData.length < 37 || rpHash.some((x, i) => authData[i] !== x)) throw new MockError(400, "invalid_input", "rpIdHash");
  const flags = authData[32]!;
  if (!(flags & 0x01) || !(flags & 0x04)) throw new MockError(400, "invalid_input", "UP and UV flags");
  const msg = new Uint8Array(authData.length + 32);
  msg.set(authData);
  msg.set(await sha256(b64url.decode(cdj)), authData.length);
  const key = await crypto.subtle.importKey("spki", pk.spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  if (!(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(b64url.decode(sig)), msg))) throw new MockError(400, "invalid_input", "assertion signature");
}

/** verifyDPoP checks a proof's signature, htm, htu, iat and jti, and returns its key thumbprint. */
export async function verifyDPoP(proof: string | null, method: string, url: string, seen: Set<string>, nonce: string | null): Promise<string> {
  if (!proof) throw new MockError(401, "invalid_dpop", "missing proof");
  const [h, c, s] = proof.split(".");
  if (!h || !c || !s) throw new MockError(401, "invalid_dpop", "malformed");
  const header = JSON.parse(new TextDecoder().decode(b64url.decode(h))) as { typ: string; alg: string; jwk: dpop.DPoPKey["jwk"] };
  const claims = JSON.parse(new TextDecoder().decode(b64url.decode(c))) as { jti: string; htm: string; htu: string; iat: number; nonce?: string };
  if (header.typ !== "dpop+jwt" || header.alg !== "ES256") throw new MockError(401, "invalid_dpop", "header");
  const key = await crypto.subtle.importKey("jwk", { ...header.jwk }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  if (!(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, b64url.decode(s), te.encode(`${h}.${c}`)))) throw new MockError(401, "invalid_dpop", "signature");
  if (claims.htm !== method || claims.htu !== dpop.htu(url)) throw new MockError(401, "invalid_dpop", "htm/htu");
  if (Math.abs(claims.iat - Date.now() / 1000) > 60) throw new MockError(401, "invalid_dpop", "iat");
  if (seen.has(claims.jti)) throw new MockError(401, "invalid_dpop", "replayed jti");
  seen.add(claims.jti);
  if (nonce !== null && claims.nonce !== nonce) throw new MockError(401, "use_dpop_nonce", "nonce");
  return dpop.thumbprint(header.jwk);
}
