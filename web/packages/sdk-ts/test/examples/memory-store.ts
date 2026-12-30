import type { Known, Store } from "../../examples/managed-product";

/** MemoryStore is a Store for tests: each method decides and writes in one step, as a transaction would. */
export class MemoryStore implements Store {
  ended: { workspace: string; id?: string | undefined }[] = [];
  /** Runs before a write decides: what another process does at that moment, or an error of the database. */
  beforeWrite: (() => void) | undefined;

  constructor(public record: Known) {}

  known(): Promise<Known> {
    return Promise.resolve(this.record);
  }

  async change(generation: string, to: Known): Promise<boolean> {
    await Promise.resolve();
    this.beforeWrite?.();
    if (this.record.generation !== generation) return false;
    this.record = to;
    return true;
  }

  async end(generation: string, access: { workspace: string; id?: string | undefined }): Promise<boolean> {
    await Promise.resolve();
    this.beforeWrite?.();
    if (this.record.generation !== generation || !this.record.reconciled) return false;
    this.ended.push(access);
    return true;
  }
}
