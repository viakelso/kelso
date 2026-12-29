// The mock gateway's audit log: an RFC 6962 tree over entry commitments, checkpoints signed as C2SP notes with an
// Ed25519 log key, consistency proofs (RFC 6962 §2.1.2), and discovery's public_keys.audit_log. Tests can make it
// misbehave: serve an older checkpoint (rollback) or rewrite history (fork). Test keys only; not shipped.

import { b64url, type Schemas } from "@kelso/sdk-ts";

type S = Schemas;

const enc = new TextEncoder();
const sha = async (...parts: Uint8Array[]) => {
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", all));
};
const std = (b: Uint8Array) => Buffer.from(b).toString("base64");

/** largestPow2Below returns the largest power of two strictly below n (n > 1). */
const split = (n: number) => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};

export type AuditMode = "normal" | "rollback" | "fork";

export class MockAuditLog {
  private key?: Promise<{ priv: CryptoKey; pub: Uint8Array; hash: Uint8Array }>;
  leaves: Uint8Array[] = [];
  entries: S["AuditEntry"][] = [];
  mode: AuditMode = "normal";
  private forged: Uint8Array[] = [];
  private served = 0; // the largest size served in normal mode

  constructor(readonly origin: string) {}

  // One key however many requests ask at once: two concurrent first calls (the home's checkpoint and discovery's
  // keys) must not each make one.
  private keys() {
    this.key ??= (async () => {
      const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
      const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
      const h = await sha(enc.encode(this.origin + "\n"), Uint8Array.of(1), pub);
      return { priv: kp.privateKey, pub, hash: h.slice(0, 4) };
    })();
    return this.key;
  }

  /** append adds an entry for an event, written now or at time. */
  async append(kind: S["AuditKind"], entry: Record<string, unknown>, time = new Date()) {
    const seq = this.entries.length + 1;
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const commit = await sha(salt, enc.encode(JSON.stringify(entry)));
    const leaf = await sha(Uint8Array.of(0), commit);
    this.leaves.push(leaf);
    this.entries.push({ seq, kind, time: time.toISOString(), entry: entry as S["JSONObject"], salt: b64url.encode(salt), commit: b64url.encode(commit), leaf: b64url.encode(leaf), state: "present" });
  }

  private async root(leaves: Uint8Array[]): Promise<Uint8Array> {
    if (leaves.length === 0) return sha();
    if (leaves.length === 1) return leaves[0]!;
    const k = split(leaves.length);
    return sha(Uint8Array.of(1), await this.root(leaves.slice(0, k)), await this.root(leaves.slice(k)));
  }

  // RFC 6962 §2.1.2 SUBPROOF(m, D[n], b).
  private async subproof(m: number, d: Uint8Array[], b: boolean): Promise<Uint8Array[]> {
    const n = d.length;
    if (m === n) return b ? [] : [await this.root(d)];
    const k = split(n);
    if (m <= k) return [...(await this.subproof(m, d.slice(0, k), b)), await this.root(d.slice(k))];
    return [...(await this.subproof(m - k, d.slice(k), false)), await this.root(d.slice(0, k))];
  }

  async vkey(): Promise<string> {
    const k = await this.keys();
    return `${this.origin}+${Buffer.from(k.hash).toString("hex")}+${std(Uint8Array.of(1, ...k.pub))}`;
  }

  /** publicKeys is discovery's public_keys: the log key, in use from the first checkpoint. */
  async publicKeys(): Promise<S["PublicKeys"]> {
    return { audit_log: [{ vkey: await this.vkey(), from: 0 }] };
  }

  private async sign(size: number, root: Uint8Array): Promise<string> {
    const k = await this.keys();
    const text = `${this.origin}\n${size}\n${std(root)}\n`;
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, k.priv, enc.encode(text)));
    return `${text}\n— ${this.origin} ${std(Uint8Array.of(...k.hash, ...sig))}\n`;
  }

  /** checkpoint is the latest checkpoint, or what the misbehaving modes serve instead. */
  async checkpoint(): Promise<S["Checkpoint"]> {
    let size = this.leaves.length;
    let leaves = this.leaves;
    if (this.mode === "rollback") size = Math.max(0, this.served - 1);
    else if (this.mode === "fork") {
      // History rewritten from the second entry on, one entry longer than served before.
      leaves = [...this.leaves.slice(0, 1)];
      for (let i = 1; i <= this.served; i++) leaves.push(await sha(enc.encode(`forged-${i}`)));
      size = leaves.length;
      this.forged = leaves;
    } else this.served = size;
    const root = await this.root(leaves.slice(0, size));
    return { origin: this.origin, tree_size: size, root_hash: b64url.encode(root), signed_note: await this.sign(size, root), cosignatures: [] };
  }

  /** consistency proves the tree of size to extends the tree of size from, over the history the log serves now. */
  async consistency(from: number, to: number): Promise<S["Proof"]> {
    const leaves = this.mode === "fork" ? this.forged : this.leaves;
    if (!Number.isSafeInteger(from) || !Number.isSafeInteger(to) || from < 1 || from > to || to > leaves.length) throw new RangeError("sizes");
    const proof = from === to ? [] : await this.subproof(from, leaves.slice(0, to), true);
    return { from, to, hashes: proof.map((h) => b64url.encode(h)) };
  }
}
