import { describe, expect, it } from "vitest";

import { encode as b64 } from "../src/b64url";
import { type CBORMap, type CBORValue, decode as cborDecode, encode as cborEncode } from "../src/cbor";
import {
  challenge,
  ChallengeMismatchError,
  checkCode,
  checkConnectionStatement,
  checkHandOffStatement,
  checkRefreshStatement,
  ConnectionStatementError,
  decodeConnectionStatement,
  fenceURLs,
  sameCheckCode,
} from "../src/connstatement";
import { hex, testvector } from "./helpers";

interface ConnectionVectors {
  statement: string;
  challenge: string;
  check_code: string;
  record: string;
  tenant: string;
  broker: string;
  label: string;
  connector: string;
  config: Record<string, string>;
  fence_urls: string[];
  now: number;
}

const v = testvector<ConnectionVectors>("connection.json");
const now = new Date(v.now * 1000);
const expectFor = { label: v.label, connector: v.connector, config: v.config, now };

describe("api/testvectors/connection.json (api/cddl/broker-local.cddl connection-statement)", () => {
  it("decodes the statement, its record and fence, and recomputes the challenge", async () => {
    const st = hex(v.statement);
    const s = decodeConnectionStatement(st);
    expect(s.ten).toBe(v.tenant);
    expect(s.brk).toBe(v.broker);
    expect(s.label).toBe(v.label);
    expect(s.rec.connector).toBe(v.connector);
    expect({ ...s.rec.config }).toEqual(v.config);
    expect(fenceURLs(s.rec)).toEqual(v.fence_urls);
    expect(s.rec.ceiling).toEqual({ access: "read", ops: ["*"], raw: "deny", mcp: "deny", rootPrincipals: [], rate: { rps: 5, burst: 10, concurrency: 4 } });
    expect(Buffer.from(await challenge(st)).toString("hex")).toBe(v.challenge);
    await expect(checkConnectionStatement(b64(st), b64(hex(v.challenge)), expectFor)).resolves.toBeTruthy();
  });

  it("refuses options for another statement, another connection, or an expired one", async () => {
    const st = b64(hex(v.statement));
    const other = new Uint8Array(32);
    await expect(checkConnectionStatement(st, b64(other), expectFor)).rejects.toBeInstanceOf(ChallengeMismatchError);
    const ch = b64(hex(v.challenge));
    await expect(checkConnectionStatement(st, ch, { ...expectFor, config: { host: "evil.kelso.test" } })).rejects.toBeInstanceOf(ConnectionStatementError);
    await expect(checkConnectionStatement(st, ch, { ...expectFor, config: {} })).rejects.toBeInstanceOf(ConnectionStatementError);
    await expect(checkConnectionStatement(st, ch, { ...expectFor, label: "other" })).rejects.toBeInstanceOf(ConnectionStatementError);
    await expect(checkConnectionStatement(st, ch, { ...expectFor, now: new Date((v.now + 3600) * 1000) })).rejects.toBeInstanceOf(ConnectionStatementError);
  });

  it("checks a refresh statement against the connection and the fence the plan showed", async () => {
    const st = b64(hex(v.statement));
    const ch = b64(hex(v.challenge));
    const id = decodeConnectionStatement(hex(v.statement)).rec.id;
    const want = { connection: id, label: v.label, connector: v.connector, fence: [...v.fence_urls].reverse(), now };
    await expect(checkRefreshStatement(st, ch, want)).resolves.toBeTruthy();
    await expect(checkRefreshStatement(st, b64(new Uint8Array(32)), want)).rejects.toBeInstanceOf(ChallengeMismatchError);
    await expect(checkRefreshStatement(st, ch, { ...want, connection: "con_other" })).rejects.toBeInstanceOf(ConnectionStatementError);
    await expect(checkRefreshStatement(st, ch, { ...want, label: "other" })).rejects.toBeInstanceOf(ConnectionStatementError);
    await expect(checkRefreshStatement(st, ch, { ...want, fence: v.fence_urls.slice(1) })).rejects.toBeInstanceOf(ConnectionStatementError);
    await expect(checkRefreshStatement(st, ch, { ...want, fence: [...v.fence_urls, "https://evil.kelso.test/"] })).rejects.toBeInstanceOf(ConnectionStatementError);
    await expect(checkRefreshStatement(st, ch, { ...want, now: new Date((v.now + 3600) * 1000) })).rejects.toBeInstanceOf(ConnectionStatementError);
  });

  it("derives the check code the CLI prints (28), and checks a handed-off statement", async () => {
    expect(await checkCode(hex(v.challenge))).toBe(v.check_code);
    // pkg/brokerlocal TestConfirmationCheckCode: 32 zero bytes.
    expect(await checkCode(new Uint8Array(32))).toBe("NZS-G46");
    const st = b64(hex(v.statement));
    const got = await checkHandOffStatement(st, b64(hex(v.challenge)), now);
    expect(got.code).toBe(v.check_code);
    expect(got.statement.label).toBe(v.label);
    await expect(checkHandOffStatement(st, b64(new Uint8Array(32)), now)).rejects.toBeInstanceOf(ChallengeMismatchError);
    await expect(checkHandOffStatement(st, b64(hex(v.challenge)), new Date((v.now + 3600) * 1000))).rejects.toBeInstanceOf(ConnectionStatementError);
    expect(sameCheckCode(" lab pfz ", "LAB-PFZ")).toBe(true);
    expect(sameCheckCode("LAB-PF", "LAB-PFZ")).toBe(false);
    expect(sameCheckCode("LAB-PFY", "LAB-PFZ")).toBe(false);
  });

  it("refuses unknown fields and fields only the broker host sets", () => {
    const rec = hex(v.record);
    const withRec = (r: CBORMap) =>
      cborEncode(new Map<string, CBORValue>([["v", 1], ["ten", "t"], ["brk", "b"], ["rec", cborEncode(r)], ["label", "l"], ["iat", 1], ["exp", 2]]));
    const decoded = cborDecode(rec) as CBORMap;
    expect(() => decodeConnectionStatement(withRec(decoded))).not.toThrow();
    for (const [k, x] of [["account", "12"], ["allow_shared_account", true], ["extra", 1]] as const) {
      const m = new Map(decoded);
      m.set(k, x);
      expect(() => decodeConnectionStatement(withRec(m))).toThrow(ConnectionStatementError);
    }
    const badRate = new Map(decoded);
    const ceiling = new Map(decoded.get("ceiling") as CBORMap);
    ceiling.set("rate", new Map<string, CBORValue>([["rps", 1], ["burst", 1], ["concurrency", 1], ["x", 1]]));
    badRate.set("ceiling", ceiling);
    expect(() => decodeConnectionStatement(withRec(badRate))).toThrow(ConnectionStatementError);
    const st = new Map<string, CBORValue>([["v", 1], ["ten", "t"], ["brk", "b"], ["rec", rec], ["label", "l"], ["iat", 1], ["exp", 2], ["x", 1]]);
    expect(() => decodeConnectionStatement(cborEncode(st))).toThrow(ConnectionStatementError);
    const long = new Map<string, CBORValue>([["v", 1], ["ten", "t"], ["brk", "b"], ["rec", rec], ["label", "l"], ["iat", 1], ["exp", 1000]]);
    expect(() => decodeConnectionStatement(cborEncode(long))).toThrow(ConnectionStatementError);
  });
});
