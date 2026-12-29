// The gateway identity fingerprint (pkg/gatewayid.Fingerprint, ADR-0025): "kelso-gw:" plus lower-case RFC 4648
// base32 without padding of the 32-byte gid = SHA-256(gateway identity public key). Brokers and the CLI pin it;
// people compare it with the operator.

import { decode } from "./b64url";

/** fingerprintPrefix starts every printed gid. */
export const fingerprintPrefix = "kelso-gw:";

const alphabet = "abcdefghijklmnopqrstuvwxyz234567";

/** fingerprint prints a gid (32 bytes). */
export function fingerprint(gid: Uint8Array): string {
  if (gid.length !== 32) throw new Error("gatewayid: a gid is 32 bytes");
  let out = fingerprintPrefix;
  let acc = 0;
  let bits = 0;
  for (const b of gid) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += alphabet[(acc >> bits) & 31];
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += alphabet[(acc << (5 - bits)) & 31];
  return out;
}

/** fingerprintOf prints a gid sent as base64url (OpenAPI Hash), e.g. JoinToken.gateway_identity. */
export function fingerprintOf(gidB64url: string): string {
  return fingerprint(decode(gidB64url));
}
