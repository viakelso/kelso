// An agent login made in the browser (22 Screens: Connect a CLI or agent; 05 Act chains). The page generates the
// agent's own P-256 DPoP key, registers the agent with the key's thumbprint, asks the gateway for a login bound to
// that key (with a passkey step-up) and hands the person one file: the key and the refresh tokens, for
// `kelso agent import`. The key is extractable only because it must leave the browser in that file; the page keeps
// no copy, and nothing is written to browser storage.

import { b64url, dpop, type Schemas } from "@kelso/sdk-ts";

/** loginFormat names the file's format; `kelso agent import` refuses any other. */
export const loginFormat = "kelso-agent-login/1";

export interface AgentKey {
  jkt: string;
  pkcs8: string; // base64url PKCS#8 DER
}

/** agentKey generates the agent's key and returns its thumbprint and private key. */
export async function agentKey(): Promise<AgentKey> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])) as CryptoKeyPair;
  const pub = await crypto.subtle.exportKey("jwk", kp.publicKey);
  const jkt = await dpop.thumbprint({ kty: "EC", crv: "P-256", x: pub.x!, y: pub.y! });
  const pkcs8 = b64url.encode(new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey)));
  return { jkt, pkcs8 };
}

export interface LoginFile {
  format: typeof loginFormat;
  gateway: string;
  gateway_identity?: string;
  agent: { id: string; name: string };
  key: string;
  refresh_tokens: Record<string, string>;
  session?: string;
  scopes: string[];
  connections?: string[];
  may?: Schemas["ConnectionRights"];
  expires_at?: string;
}

/** loginFile is the JSON `kelso agent import` reads. */
export function loginFile(gateway: string, identity: string | undefined, key: AgentKey, l: Schemas["AgentLogin"]): LoginFile {
  return {
    format: loginFormat,
    gateway,
    ...(identity ? { gateway_identity: identity } : {}),
    agent: { id: l.agent.id, name: l.agent.name },
    key: key.pkcs8,
    refresh_tokens: l.refresh_tokens,
    ...(l.session ? { session: l.session } : {}),
    scopes: l.scopes,
    ...(l.connections ? { connections: l.connections } : {}),
    ...(l.may ? { may: l.may } : {}),
    ...(l.expires_at ? { expires_at: l.expires_at } : {}),
  };
}

/** slug makes a name safe for a file or directory name in a shell command: lower-case letters, digits and hyphens. */
export function slug(name: string): string {
  const s = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return s || "agent";
}

/** agentNameRule is what the gateway takes as an agent's name, for the hint beside the field. */
export const agentNameRule = "Letters, digits, dots, hyphens and underscores, at most 64, for example my-agent.";

const agentNameRE = /^[A-Za-z0-9._-]{1,64}$/;

/** agentName is what was typed as a name that the gateway takes, or "" when nothing of it can stay. A valid one stays as it is. */
export function agentName(typed: string): string {
  const t = typed.trim();
  if (agentNameRE.test(t)) return t;
  return t
    .normalize("NFKD")
    .replace(/\p{M}+/gu, "") // the accents that NFKD split off: é is e
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^-+/, "")
    .slice(0, 64)
    .replace(/-+$/, "");
}
