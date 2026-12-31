import { readFileSync } from "node:fs";

export const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
export const toHex = (b: Uint8Array) => Buffer.from(b).toString("hex");
export const b64u = (s: string) => Uint8Array.from(Buffer.from(s, "base64url"));

export function vector<T>(name: string): T {
  return JSON.parse(readFileSync(new URL(`./vectors/${name}`, import.meta.url), "utf8")) as T;
}

/** testvector reads a shared vector file from api/testvectors (the cross-language contract; README there). */
export function testvector<T>(name: string): T {
  return JSON.parse(readFileSync(new URL(`../../../../api/testvectors/${name}`, import.meta.url), "utf8")) as T;
}

export interface HPKEVectors {
  suite_kem_kdf_aead: number[];
  vectors: { name: string; recipient_sk: string; recipient_pk: string; number: string; ten: string; brk: string; con: string; slot: string; destination?: string[]; info: string; plaintext: string; blob: string }[];
}
export interface SASVectors {
  vectors: { name: string; identity_pub: string; sealing_pub: string; gateway_identity_sha256: string; join_token_id: string; sealing_key_message: string; sealing_pub_sig: string; sas: string }[];
}
export interface GatewayIDVectors {
  keys: { name: string; identity_pub: string; gid: string; fingerprint: string }[];
  bindings: { name: string; identity_pub: string; cose: string; check_origin: string; presented_spki_sha256: string; now: number; valid: boolean }[];
  chains: { name: string; pinned_gid: string; chain: string[]; current_pub: string; valid: boolean }[];
}
export interface ApprovalVectors {
  statement: string;
  challenge: string;
  batch: string;
  batch_challenge: string;
  floor_statement: string;
  floor_challenge: string;
}
export interface DisplayVectors {
  lookalikes: string[];
  vectors: { name: string; input: string; display: string; display_hidden: number; display_confusables: number; line: string; line_hidden: number; line_confusables: number }[];
}
export interface TlogVectors {
  origin: string;
  keys: Record<string, string>;
  notes: { name: string; origin: string; pins: { vkey: string; from: number; until?: number }[]; signed: string; ok: boolean; size?: number; root?: string; signers?: string[]; other?: number }[];
  consistency: { name: string; from: number; to: number; from_root: string; to_root: string; hashes: string[]; ok: boolean }[];
  merge: {
    name: string;
    pinned_origin: string;
    pinned: { vkey: string; from: number; until?: number }[] | null;
    origin: string;
    served: { vkey: string; from: number; until?: number; checkpoint?: string }[];
    stored: string;
    ok: boolean;
    pins?: { vkey: string; from: number; until?: number }[];
    first?: boolean;
    added?: number;
    narrowed?: number;
  }[];
  advance: { name: string; pins: { vkey: string; from: number; until?: number }[]; stored: string; fetched: string; proof?: string[]; ok: boolean; proven?: boolean; error?: string; next: string }[];
}
export interface StepUpVectors {
  vectors: { name: string; workspace: string; method: string; route: string; params: Record<string, string>; body: unknown; expected_version?: string; jcs: string; request_hash: string }[];
}

/**
 * GoVectors (test/vectors/go-crosscheck.json) covers what api/testvectors doesn't: a broker whose id derives from its
 * identity key (ids.BrokerIDFromKey) with a known sealing private key, which the mock API also uses.
 */
export interface GoVectors {
  broker: {
    tenant: string;
    connection: string;
    slot: string;
    broker: string;
    identity_pub: string;
    sealing_priv: string;
    sealing_pub: string;
    sealing_pub_sig: string;
    sealing_key_message: string;
    info: string;
    plaintext: string;
    sealed: string;
  };
  statement: { st: string; challenge: string; batch: string; batch_challenge: string };
}
