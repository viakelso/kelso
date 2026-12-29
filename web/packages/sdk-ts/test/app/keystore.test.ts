import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { fileKeyStore, memoryKeyStore } from "../../src/app/keystore";

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "kelso-keystore-"));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe("the file DPoP key store", () => {
  it("creates the key once, 0600 in a 0700 directory, and loads the same key after a restart", async () => {
    const path = join(dir, "keys", "dpop.json");
    const k1 = await fileKeyStore(path).loadOrCreate();
    expect(k1.privateKey.extractable).toBe(false);
    expect((await stat(path)).mode & 0o777).toBe(0o600);
    expect((await stat(join(dir, "keys"))).mode & 0o777).toBe(0o700);
    const k2 = await fileKeyStore(path).loadOrCreate(); // a new process
    expect(k2.jwk).toEqual(k1.jwk);
  });

  it("gives processes that start together one key", async () => {
    const path = join(dir, "dpop.json");
    const keys = await Promise.all(Array.from({ length: 8 }, () => fileKeyStore(path).loadOrCreate()));
    for (const k of keys) expect(k.jwk).toEqual(keys[0]!.jwk);
  });

  it("refuses a file that is not a key without echoing it, and leaves it for the operator", async () => {
    const path = join(dir, "dpop.json");
    await writeFile(path, '{"kty":"EC","crv":"P-256","x":"secret-ish","d":"nope"}', { mode: 0o600 });
    const err = (await fileKeyStore(path).loadOrCreate().catch((e: unknown) => e)) as Error;
    expect(err).toBeInstanceOf(Error);
    expect(err.message).not.toContain("secret-ish");
    expect(await readFile(path, "utf8")).toContain("secret-ish");
  });

  describe.skipIf(typeof process.getuid !== "function")("refuses what the user doesn't alone control", () => {
    const made = async () => {
      const path = join(dir, "keys", "dpop.json");
      await fileKeyStore(path).loadOrCreate();
      return path;
    };
    const refused = async (path: string, why: RegExp) => {
      const err = (await fileKeyStore(path).loadOrCreate().catch((e: unknown) => e)) as Error;
      expect(err).toBeInstanceOf(Error);
      expect(err.message).toMatch(why);
    };

    it("a key file readable by others", async () => {
      const path = await made();
      await chmod(path, 0o644);
      await refused(path, /file: its mode is looser than 0600/);
    });

    it("a key file writable by the group", async () => {
      const path = await made();
      await chmod(path, 0o620);
      await refused(path, /file: its mode is looser than 0600/);
    });

    it("a directory open to others, existing or new", async () => {
      const path = await made();
      await chmod(join(dir, "keys"), 0o755);
      await refused(path, /directory: its mode is looser than 0700/);
      const shared = join(dir, "shared");
      await mkdir(shared, { mode: 0o777 });
      await chmod(shared, 0o777);
      await refused(join(shared, "dpop.json"), /directory: its mode is looser than 0700/);
    });

    it("a key file that is a symlink, even to a good key", async () => {
      const path = await made();
      const link = join(dir, "keys", "link.json");
      await symlink(path, link);
      await refused(link, /file: it is a symlink/);
    });

    it("a directory that is a symlink", async () => {
      const path = await made();
      await symlink(join(dir, "keys"), join(dir, "alias"));
      await refused(join(dir, "alias", "dpop.json"), /directory: it is a symlink/);
      expect(path).toBeTruthy();
    });

    it("a key path that is not a regular file", async () => {
      await mkdir(join(dir, "keys", "dpop.json"), { recursive: true, mode: 0o700 });
      await chmod(join(dir, "keys"), 0o700);
      await refused(join(dir, "keys", "dpop.json"), /file: it is not a regular file/);
    });
    // A file owned by another user needs a second account to set up; the uid check sits next to the mode check.
  });

  it("clear(mine) deletes only its own key", async () => {
    const path = join(dir, "dpop.json");
    const s = fileKeyStore(path);
    const mine = await s.loadOrCreate();
    const other = await memoryKeyStore().loadOrCreate();
    await s.clear(other);
    expect((await s.loadOrCreate()).jwk).toEqual(mine.jwk);
    await s.clear(mine);
    expect((await s.loadOrCreate()).jwk).not.toEqual(mine.jwk);
  });
});

describe("the memory DPoP key store", () => {
  it("keeps one key until cleared", async () => {
    const s = memoryKeyStore();
    const [a, b] = await Promise.all([s.loadOrCreate(), s.loadOrCreate()]);
    expect(a.jwk).toEqual(b!.jwk);
    await s.clear();
    expect((await s.loadOrCreate()).jwk).not.toEqual(a.jwk);
  });
});
