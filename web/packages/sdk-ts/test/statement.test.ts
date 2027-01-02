import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { encode as b64 } from "../src/b64url";
import { encode as cborEncode } from "../src/cbor";
import { challenge, ChallengeMismatchError, checkStatement, constantTimeEqual, decodeStatement, StatementError } from "../src/statement";
import { type ApprovalVectors, b64u, type GoVectors, hex, testvector, vector } from "./helpers";

const go = vector<GoVectors>("go-crosscheck.json");
const now = new Date(1796515300 * 1000);

const p1 = testvector<ApprovalVectors>("approval.json");

describe("api/testvectors/approval.json (api/cddl/approval.cddl)", () => {
  it("decodes the statement and recomputes its challenge", async () => {
    const st = hex(p1.statement);
    const d = decodeStatement(st);
    expect(d.kind).toBe("statement");
    expect(Buffer.from(await challenge(st)).toString("hex")).toBe(p1.challenge);
    const s = d.items[0];
    await expect(checkStatement(b64(st), b64(hex(p1.challenge)), { approvals: [s.aid], now: new Date((s.iat + 1) * 1000) })).resolves.toBeTruthy();
    await expect(checkStatement(b64(st), b64(hex(p1.batch_challenge)), { approvals: [s.aid], now: new Date((s.iat + 1) * 1000) })).rejects.toBeInstanceOf(ChallengeMismatchError);
  });
  it("decodes a floor action's statement (floor: true) and recomputes its challenge", async () => {
    const st = hex(p1.floor_statement);
    const s = decodeStatement(st).items[0];
    expect(s.floor).toBe(true);
    expect(decodeStatement(hex(p1.statement)).items[0].floor).toBeUndefined();
    expect(Buffer.from(await challenge(st)).toString("hex")).toBe(p1.floor_challenge);
  });
  it("decodes the batch and recomputes its challenge", async () => {
    const st = hex(p1.batch);
    const d = decodeStatement(st);
    expect(d.kind).toBe("batch");
    expect(d.items.length).toBeGreaterThan(1);
    expect(Buffer.from(await challenge(st)).toString("hex")).toBe(p1.batch_challenge);
    await expect(checkStatement(b64(st), b64(hex(p1.batch_challenge)), { approvals: d.items.map((s) => s.aid), now: new Date((d.items[0]!.iat + 1) * 1000) })).resolves.toBeTruthy();
  });
});

describe("approval statement", () => {
  it("decodes the Go-encoded statement and computes the same challenge", async () => {
    const st = b64u(go.statement.st);
    const d = decodeStatement(st);
    expect(d.kind).toBe("statement");
    const s = d.items[0];
    expect(s.aid).toBe("apr_cccccccccccccccccccccccccc");
    expect(s.op).toBe("github.pull.merge@1");
    expect(s.eff).toEqual(["outward", "irreversible"]);
    expect({ ...s.bind }).toEqual({ owner: "acme", repo: "api", number: "412" });
    expect(s.rh).toHaveLength(32);
    expect(s.exp - s.iat).toBe(600);
    expect(b64(await challenge(st))).toBe(go.statement.challenge);
  });

  it("decodes a Go-encoded batch; empty containers are maps and arrays, never null", async () => {
    const st = b64u(go.statement.batch);
    const d = decodeStatement(st);
    expect(d.kind).toBe("batch");
    expect(d.items.map((s) => s.aid)).toEqual(["apr_cccccccccccccccccccccccccc", "apr_eeeeeeeeeeeeeeeeeeeeeeeeee"]);
    expect(d.items[1]!.eff).toEqual([]);
    expect({ ...d.items[1]!.bind }).toEqual({});
    expect(Object.keys(d.items[1]!.bh!)).toEqual(["/body"]);
    expect(b64(await challenge(st))).toBe(go.statement.batch_challenge);
  });

  it("re-encoding the decoded fields gives the same bytes (one reading per statement)", () => {
    const st = b64u(go.statement.st);
    const s = decodeStatement(st).items[0];
    expect(cborEncode({ ...s, bind: new Map(Object.entries(s.bind)) } as never)).toEqual(st);
  });

  it("checkStatement accepts the matching challenge and the opened approvals", async () => {
    const d = await checkStatement(go.statement.st, go.statement.challenge, { approvals: ["apr_cccccccccccccccccccccccccc"], now });
    expect(d.items).toHaveLength(1);
  });

  it("refuses a challenge for other bytes", async () => {
    await expect(checkStatement(go.statement.st, go.statement.batch_challenge, { approvals: ["apr_cccccccccccccccccccccccccc"], now })).rejects.toBeInstanceOf(ChallengeMismatchError);
  });

  it("refuses a statement for other approvals than the ones opened", async () => {
    await expect(checkStatement(go.statement.st, go.statement.challenge, { approvals: ["apr_x"], now })).rejects.toThrow(/other approvals/);
    await expect(checkStatement(go.statement.batch, go.statement.batch_challenge, { approvals: ["apr_cccccccccccccccccccccccccc"], now })).rejects.toThrow(/other approvals/);
  });

  it("refuses an expired statement", async () => {
    await expect(checkStatement(go.statement.st, go.statement.challenge, { approvals: ["apr_cccccccccccccccccccccccccc"], now: new Date(1796515800 * 1000) })).rejects.toThrow(/expired/);
  });

  const base = () => {
    const s = decodeStatement(b64u(go.statement.st)).items[0] as unknown as Record<string, unknown>;
    return { ...s, bind: new Map(Object.entries(s.bind as object)) } as Record<string, unknown>;
  };
  it.each([
    ["an unknown field", (s: Record<string, unknown>) => ({ ...s, extra: "x" })],
    ["version 1", (s: Record<string, unknown>) => ({ ...s, v: 1 })],
    ['dec other than "approve" and "answer"', (s: Record<string, unknown>) => ({ ...s, dec: "deny" })],
    ["a lifetime over 600 s", (s: Record<string, unknown>) => ({ ...s, exp: (s.iat as number) + 601 })],
    ["exp before iat", (s: Record<string, unknown>) => ({ ...s, exp: (s.iat as number) - 1 })],
    ["an unknown effect", (s: Record<string, unknown>) => ({ ...s, eff: ["outward", "teleport"] })],
    ["a short nonce", (s: Record<string, unknown>) => ({ ...s, nonce: new Uint8Array(15) })],
    ["a missing field", (s: Record<string, unknown>) => Object.fromEntries(Object.entries(s).filter(([k]) => k !== "brk"))],
    ["a non-text bind value", (s: Record<string, unknown>) => ({ ...s, bind: new Map([["a", 1]]) })],
    ["floor: false (absent is the only spelling)", (s: Record<string, unknown>) => ({ ...s, floor: false })],
    ["a non-boolean floor", (s: Record<string, unknown>) => ({ ...s, floor: 1 })],
  ])("refuses %s", (_, mutate) => {
    expect(() => decodeStatement(cborEncode(mutate(base()) as never))).toThrow(StatementError);
  });

  it("reads an answer to a service, and refuses one in a batch", () => {
    const answer = { ...base(), dec: "answer" };
    expect(decodeStatement(cborEncode(answer as never)).items[0].dec).toBe("answer");
    expect(() => decodeStatement(cborEncode({ v: 2, items: [base(), answer] } as never))).toThrow(/never in a batch/);
  });

  it("property: a flipped byte never passes checkStatement with the original challenge", async () => {
    const st = b64u(go.statement.st);
    await fc.assert(
      fc.asyncProperty(fc.nat(st.length - 1), fc.integer({ min: 1, max: 255 }), async (at, x) => {
        const m = Uint8Array.from(st);
        m[at]! ^= x;
        await expect(checkStatement(b64(m), go.statement.challenge, { approvals: ["apr_cccccccccccccccccccccccccc"], now })).rejects.toThrow();
      }),
      { numRuns: 300 },
    );
  });

  it("fuzz: decodeStatement throws only StatementError", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 300 }), (b) => {
        try {
          decodeStatement(b);
        } catch (e) {
          expect(e).toBeInstanceOf(StatementError);
        }
      }),
      { numRuns: 5000 },
    );
  });

  it("constantTimeEqual", () => {
    expect(constantTimeEqual("abc", "abc")).toBe(true);
    expect(constantTimeEqual("abc", "abd")).toBe(false);
    expect(constantTimeEqual("abc", "ab")).toBe(false);
    expect(constantTimeEqual("", "")).toBe(true);
  });
});
