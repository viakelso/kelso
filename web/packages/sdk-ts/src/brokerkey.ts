// Checks on a broker's keys before the admin seals a credential to it (OpenAPI SealTarget, pkg/sas, ids):
//   - the broker id is brk_<lower(base32(SHA-256(identity_pub)))[:26]>, so the id names exactly this identity key;
//   - the identity key (Ed25519) signed "kelso-sealing-key-v1" ‖ uint32_be(len(sealing_pub)) ‖ sealing_pub.
// They stop a gateway bug from mixing keys of different brokers. They don't stop a compromised gateway, which can
// supply a broker it made up; the connect screen says so and offers the local command (22 Integrity of the served UI).

import { decode as b64decode } from "./b64url";

const base32 = "abcdefghijklmnopqrstuvwxyz234567";

/** sealingKeyTag is pkg/sas.SealingKeyTag. */
export const sealingKeyTag = "kelso-sealing-key-v1";

function base32Lower(b: Uint8Array<ArrayBuffer>): string {
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const x of b) {
    acc = (acc << 8) | x;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += base32[(acc >> bits) & 31]!;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += base32[(acc << (5 - bits)) & 31]!;
  return out;
}

/** brokerIDFromKey derives the broker id from its Ed25519 identity public key (ids.BrokerIDFromKey). */
export async function brokerIDFromKey(identityPub: Uint8Array<ArrayBuffer>): Promise<string> {
  const sum = new Uint8Array(await crypto.subtle.digest("SHA-256", identityPub));
  return "brk_" + base32Lower(sum).slice(0, 26);
}

/** sealingKeyMessage returns the bytes the identity key signs over the sealing key (pkg/sas.SealingKeyMessage). */
export function sealingKeyMessage(sealingPub: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  const tag = new TextEncoder().encode(sealingKeyTag);
  const out = new Uint8Array(tag.length + 4 + sealingPub.length);
  out.set(tag);
  new DataView(out.buffer).setUint32(tag.length, sealingPub.length);
  out.set(sealingPub, tag.length + 4);
  return out;
}

/** BrokerKeyError says why a seal target was refused. */
export class BrokerKeyError extends Error {
  constructor(reason: string) {
    super(`broker key: ${reason}`);
    this.name = "BrokerKeyError";
  }
}

/** SealKeys is the part of SealTarget the checks need. */
export interface SealKeys {
  broker: string;
  identity_pub: string;
  sealing_pub: string;
  sealing_pub_sig: string;
}

/** verifySealTarget checks the broker id and the sealing-key signature and returns the raw sealing key. */
export async function verifySealTarget(t: SealKeys): Promise<Uint8Array<ArrayBuffer>> {
  let idPub: Uint8Array<ArrayBuffer>, sealPub: Uint8Array<ArrayBuffer>, sig: Uint8Array<ArrayBuffer>;
  try {
    idPub = b64decode(t.identity_pub);
    sealPub = b64decode(t.sealing_pub);
    sig = b64decode(t.sealing_pub_sig);
  } catch {
    throw new BrokerKeyError("malformed key encoding");
  }
  if (idPub.length !== 32 || sealPub.length !== 32 || sig.length !== 64) throw new BrokerKeyError("wrong key or signature size");
  if ((await brokerIDFromKey(idPub)) !== t.broker) throw new BrokerKeyError("broker id does not match its identity key");
  let ok: boolean;
  try {
    const key = await crypto.subtle.importKey("raw", idPub, { name: "Ed25519" }, false, ["verify"]);
    ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sig, sealingKeyMessage(sealPub));
  } catch {
    ok = false;
  }
  if (!ok) throw new BrokerKeyError("the identity key did not sign this sealing key");
  return sealPub;
}
