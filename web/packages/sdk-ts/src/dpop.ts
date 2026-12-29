// DPoP proofs (RFC 9449) for the web session (22 Authentication to the API): at sign-in the page creates a
// non-extractable P-256 key; the gateway binds the session to its thumbprint, so every call carries a proof and a
// stolen cookie on its own is not enough. The key is kept across reloads as a non-extractable CryptoKey in IndexedDB
// (keystore.ts; 22 Browser storage) and deleted on sign-out.

import { encode as b64encode, encodeText } from "./b64url";

/** DPoPKey is a signing key whose private half can't be exported. */
export interface DPoPKey {
  privateKey: CryptoKey;
  jwk: { kty: "EC"; crv: "P-256"; x: string; y: string };
}

/** createDPoPKey makes a fresh non-extractable ES256 key. */
export async function createDPoPKey(): Promise<DPoPKey> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"])) as CryptoKeyPair;
  const pub = await crypto.subtle.exportKey("jwk", kp.publicKey);
  if (kp.privateKey.extractable) throw new Error("dpop: private key is extractable");
  return { privateKey: kp.privateKey, jwk: { kty: "EC", crv: "P-256", x: pub.x!, y: pub.y! } };
}

/** thumbprint returns the RFC 7638 JWK thumbprint (base64url SHA-256), the session's jkt. */
export async function thumbprint(jwk: DPoPKey["jwk"]): Promise<string> {
  const canon = `{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`;
  return b64encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canon))));
}

/** htu returns the proof's target URI: the request URL without query and fragment. */
export function htu(url: string | URL): string {
  const u = new URL(url);
  return u.origin + u.pathname;
}

/** ProofInput is what a proof is bound to. */
export interface ProofInput {
  method: string;
  url: string | URL;
  nonce?: string;
  /** Access token hash; absent for cookie sessions. */
  ath?: string;
  now?: Date;
}

/** proof returns a compact DPoP JWT for one request. */
export async function proof(key: DPoPKey, p: ProofInput): Promise<string> {
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: key.jwk };
  const jti = b64encode(crypto.getRandomValues(new Uint8Array(16)));
  const claims: Record<string, string | number> = {
    jti,
    htm: p.method.toUpperCase(),
    htu: htu(p.url),
    iat: Math.floor((p.now ?? new Date()).getTime() / 1000),
  };
  if (p.nonce) claims.nonce = p.nonce;
  if (p.ath) claims.ath = p.ath;
  const input = `${encodeText(JSON.stringify(header))}.${encodeText(JSON.stringify(claims))}`;
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, new TextEncoder().encode(input));
  return `${input}.${b64encode(new Uint8Array(sig))}`;
}
