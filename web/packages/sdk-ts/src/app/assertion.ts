// Client authentication for registered apps (ADR-0031; 05 Registered apps): private_key_jwt (RFC 7523 §2.2,
// OpenID Connect Core §9). The app signs a short JWT with its own ES256 key; kelso holds only the public key set the
// admin registered. The assertion's aud is kelso's issuer identifier and nothing else (not the token endpoint URL),
// iss and sub are the client id, jti is single use and exp is at most five minutes away.

import { encode as b64encode, encodeText } from "../b64url";
import { thumbprint } from "../dpop";

/** The client_assertion_type of private_key_jwt. */
export const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** The longest assertion lifetime kelso accepts, in seconds. */
export const maxAssertionLifetime = 300;

/** PublicJWK is an EC P-256 public key as a JWK. */
export interface PublicJWK {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  kid?: string;
  use?: "sig";
  alg?: "ES256";
}

/** ClientKey is the app's client authentication key: a non-extractable ES256 signing key, its public JWK and kid. */
export interface ClientKey {
  privateKey: CryptoKey;
  publicJwk: PublicJWK;
  /** The key id in the registered JWKS: the RFC 7638 thumbprint unless the app chose another. */
  kid: string;
}

/** PrivateJWK is an EC P-256 private key as a JWK (what an app keeps in its secret store). */
export interface PrivateJWK extends PublicJWK {
  d: string;
}

const ecdsa = { name: "ECDSA", namedCurve: "P-256" } as const;

function publicOf(j: { x?: string | undefined; y?: string | undefined }): PublicJWK {
  if (typeof j.x !== "string" || typeof j.y !== "string") throw new Error("client key: not an EC P-256 key");
  return { kty: "EC", crv: "P-256", x: j.x, y: j.y };
}

/**
 * generateClientKey makes a new client key. With exportable, it also returns the private JWK, for the app to keep
 * in its own secret store; the returned CryptoKey is never extractable.
 */
export async function generateClientKey(opts: { exportable?: boolean } = {}): Promise<{ key: ClientKey; privateJwk?: PrivateJWK }> {
  const kp = (await crypto.subtle.generateKey(ecdsa, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as JsonWebKey;
  const key = await importClientKey(jwk as PrivateJWK);
  if (!opts.exportable) return { key };
  return { key, privateJwk: { ...publicOf(jwk), d: jwk.d!, kid: key.kid } };
}

/** importClientKey imports the app's private JWK as a non-extractable signing key. The kid defaults to the thumbprint. */
export async function importClientKey(jwk: PrivateJWK, kid?: string): Promise<ClientKey> {
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.d !== "string") throw new Error("client key: want an EC P-256 private JWK");
  const pub = publicOf(jwk);
  const privateKey = await crypto.subtle.importKey("jwk", { ...pub, d: jwk.d }, ecdsa, false, ["sign"]);
  return { privateKey, publicJwk: pub, kid: kid ?? jwk.kid ?? (await thumbprint(pub)) };
}

/** clientJWKS is the public key set to register for the app (kelso-gateway admin apps add --jwks-file). */
export function clientJWKS(...keys: ClientKey[]): { keys: PublicJWK[] } {
  return { keys: keys.map((k) => ({ ...k.publicJwk, kid: k.kid, use: "sig", alg: "ES256" })) };
}

/** AssertionInput says what an assertion is for. */
export interface AssertionInput {
  clientId: string;
  /** kelso's issuer identifier (its origin, as /.well-known/oauth-authorization-server names it). */
  issuer: string;
  /** Lifetime in seconds; default 60, at most maxAssertionLifetime. */
  lifetime?: number;
  now?: Date;
}

/** clientAssertion signs a fresh client assertion: iss = sub = client id, aud = issuer, a random jti. */
export async function clientAssertion(key: ClientKey, a: AssertionInput): Promise<string> {
  if (!a.clientId) throw new Error("client assertion: no client id");
  if (!a.issuer) throw new Error("client assertion: no issuer");
  const lifetime = a.lifetime ?? 60;
  if (!(lifetime > 0 && lifetime <= maxAssertionLifetime)) throw new Error(`client assertion: lifetime must be 1-${maxAssertionLifetime} s`);
  const iat = Math.floor((a.now ?? new Date()).getTime() / 1000);
  const header = { alg: "ES256", typ: "JWT", kid: key.kid };
  const claims = { iss: a.clientId, sub: a.clientId, aud: a.issuer, jti: b64encode(crypto.getRandomValues(new Uint8Array(32))), iat, exp: iat + lifetime };
  const input = `${encodeText(JSON.stringify(header))}.${encodeText(JSON.stringify(claims))}`;
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, new TextEncoder().encode(input));
  return `${input}.${b64encode(new Uint8Array(sig))}`;
}
