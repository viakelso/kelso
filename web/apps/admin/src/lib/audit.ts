// The admin checks the audit log the way the CLI does (12 Verification; sdk tlog, cli/cmd/audit). Per gateway
// origin it remembers two public integrity anchors (22 Browser storage): the audit log keys it pinned, each with its
// window of checkpoint sizes, and the last checkpoint it verified. Every audit fetch opens the latest checkpoint
// under the pins and proves it consistent with the stored one; a smaller tree is a rollback, another root for the same
// size or a proof that fails is a fork, and either is an alarm that leaves the anchors as they were.
//
// The anchors live on the gateway's origin, so they catch history rewritten in the gateway's database, not a
// compromised gateway serving modified page code; the CLI is the independent check. Storage is optional: when the
// browser refuses it, the anchors last for this page only.

import { type Api, tlog } from "@kelso/sdk-ts";

/** Anchors are what the admin keeps per gateway. */
export interface Anchors {
  /** The log origin the pins are for. */
  origin: string;
  pins: tlog.KeyPin[];
  /** The last checkpoint verified (signed note), or "". */
  checkpoint: string;
}

const memory = new Map<string, string>();
const key = (gateway: string) => `kelso.audit.v1:${gateway}`;

/** storageKind says where anchors are kept: "browser" across sessions, or "page" when storage is unavailable. */
export function storageKind(): "browser" | "page" {
  try {
    const k = "kelso.audit.v1:probe";
    window.localStorage.setItem(k, "1");
    window.localStorage.removeItem(k);
    return "browser";
  } catch {
    return "page";
  }
}

function read(gateway: string): string | null {
  try {
    const v = window.localStorage.getItem(key(gateway));
    if (v !== null) return v;
  } catch {
    // storage unavailable: memory only
  }
  return memory.get(key(gateway)) ?? null;
}

function write(gateway: string, a: Anchors) {
  const v = JSON.stringify(a);
  memory.set(key(gateway), v);
  try {
    window.localStorage.setItem(key(gateway), v);
  } catch {
    // storage unavailable: memory only
  }
}

const isPin = (p: unknown): p is tlog.KeyPin => {
  const x = p as tlog.KeyPin;
  return typeof x === "object" && x !== null && typeof x.vkey === "string" && Number.isSafeInteger(x.from) && (x.until === undefined || Number.isSafeInteger(x.until));
};

/** loadAnchors returns the anchors kept for a gateway, or none. Anything malformed counts as none. */
export function loadAnchors(gateway: string): Anchors | undefined {
  const raw = read(gateway);
  if (!raw) return undefined;
  try {
    const a = JSON.parse(raw) as Anchors;
    if (typeof a.origin === "string" && typeof a.checkpoint === "string" && Array.isArray(a.pins) && a.pins.every(isPin)) return a;
  } catch {
    // malformed: none
  }
  return undefined;
}

/** AuditCheck is the outcome of one verified audit fetch. */
export interface AuditCheck {
  origin: string;
  pins: tlog.KeyPin[];
  change: tlog.PinChange;
  checkpoint: tlog.Opened;
  previous?: number;
  proven: boolean;
  storage: "browser" | "page";
}

/** checkAudit fetches discovery and the latest checkpoint, merges the served keys into the pins, and advances the
 * stored checkpoint with the gateway's consistency proof. It throws tlog.TlogError (an alarm for rollback, fork or a
 * stored checkpoint the pins no longer open); the anchors change only when everything verified. */
export async function checkAudit(api: Api, gateway: string, workspace: string): Promise<AuditCheck> {
  const d = await api.getDiscovery();
  const origin = d.audit_origin;
  tlog.checkOrigin(origin, gateway, workspace);
  const served = d.public_keys?.audit_log ?? [];
  const held = loadAnchors(gateway);
  const stored = held && held.origin === origin ? held.checkpoint : "";
  const { pins, change } = await tlog.mergePins(held?.origin ?? "", held?.pins ?? [], origin, served, stored);
  if (pins.length === 0) throw new tlog.TlogError("checkpoint", "the gateway serves no audit log keys yet");
  const keys = await tlog.KeyPins.create(origin, pins);
  const cp = await api.getLatestCheckpoint();
  const adv = await tlog.advance(keys, stored, cp.signed_note, async (from, to) => tlog.decodeHashes((await api.getConsistencyProof(from, to)).hashes));
  write(gateway, { origin, pins, checkpoint: adv.next });
  return { origin, pins, change, checkpoint: adv.checkpoint, ...(adv.previous !== undefined ? { previous: adv.previous } : {}), proven: adv.proven, storage: storageKind() };
}

/** forgetAnchors drops what the admin keeps for a gateway: the next check pins the served keys again, as at first. */
export function forgetAnchors(gateway: string) {
  memory.delete(key(gateway));
  try {
    window.localStorage.removeItem(key(gateway));
  } catch {
    // storage unavailable: memory only
  }
}
