// The script of kelso's connect page (37 Managed workspaces, The page), where a product's customer pastes a token or types a
// password. It encrypts the secret for the broker of the product's pool, so that the gateway stores and forwards what it can't read. It can't protect
// from a gateway that serves another script than this one.
import { b64url, brokerkey, hpke } from "@kelso/sdk-ts";

/** What the person types. */
export type Kind = "token" | "password";

/** What the gateway answers to do=prepare: where this session's secret is sealed for, with a number the broker takes once. */
export interface Target extends brokerkey.SealKeys {
  suite: string;
  workspace: string;
  connection: string;
  slot: string;
  number: string;
  destination: string[];
}

/** Fault is a sentence for the person. Nothing of it comes from the secret. */
export class Fault extends Error {}

/** The longest secret in bytes, as the gateway takes it. */
export const maxSecret = 4096;

/** tokenOf is the token in what was pasted: blanks around it come with the copying, one inside means that it isn't a token alone. */
export function tokenOf(pasted: string): Uint8Array<ArrayBuffer> {
  const token = pasted.trim();
  if (!token) throw new Fault("Paste the token first.");
  if (!/^[\x21-\x7e]+$/.test(token)) throw new Fault("That isn't only a token: it has a blank or another character that tokens don't have. Copy it again.");
  if (token.length > maxSecret) throw new Fault("That is too long for a token. Copy it again.");
  return new TextEncoder().encode(token);
}

/** passwordOf is the password as it was typed: blanks and letters of every language belong to it. */
export function passwordOf(typed: string): Uint8Array<ArrayBuffer> {
  if (!typed) throw new Fault("Type the password first.");
  if (/[\0\r\n]/.test(typed)) throw new Fault("A password can't have a line break. Type it again.");
  const password = new TextEncoder().encode(typed);
  if (password.length <= maxSecret) return password;
  password.fill(0);
  throw new Fault("That is too long for a password. Type it again.");
}

/** secretOf is tokenOf or passwordOf. */
export const secretOf = (kind: Kind, typed: string) => (kind === "password" ? passwordOf(typed) : tokenOf(typed));

/** seal encrypts the secret for target, if that is a broker's own key and goes only where the page said. It clears secret. */
export async function seal(target: Target, servers: readonly string[], secret: Uint8Array<ArrayBuffer>): Promise<string> {
  try {
    if (target.suite !== hpke.suiteName) throw new Fault("kelso asks for an encryption that this page doesn't know. Reload the page.");
    const key = await brokerkey.verifySealTarget(target);
    if (JSON.stringify(hpke.destinationServers(target.destination, target.slot)) !== JSON.stringify(servers))
      throw new Fault("The server that this goes to has changed. Reload the page and look at it again.");
    return b64url.encode(await hpke.sealCredential(key, b64url.decode(target.number), target.workspace, target.broker, target.connection, target.slot, target.destination, secret));
  } finally {
    secret.fill(0);
  }
}

/** canSeal reports a browser that has all that sealing needs. */
export async function canSeal(): Promise<boolean> {
  try {
    await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
    await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["verify", "sign"]);
    return true;
  } catch {
    return false;
  }
}
