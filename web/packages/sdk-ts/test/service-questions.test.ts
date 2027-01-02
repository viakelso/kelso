import { describe, expect, it } from "vitest";

import type { Schemas } from "../src/api";
import { answerWords, checkServiceStatement, selectedAnswers } from "../src/service-questions";
import type { Statement } from "../src/statement";
import { hex, testvector } from "./helpers";

type View = Schemas["ServiceQuestionView"];
const fixture = testvector<{ pending: { continuation: string; question_digest: string }; display_digest: string; answer_digest: string }>("service-question.json");
const question: View = {
  continuation: fixture.pending.continuation, question_digest: fixture.pending.question_digest,
  display_digest: fixture.display_digest, deadline: 1800000000000, local_timeout: false,
  questions: [{ message: "Allow this call?", accept_available: true, choices: [
    { index: 0, label: "Same answer", lifetime: "once", available: true },
    { index: 1, label: "Same answer", lifetime: "once", available: true },
  ] }],
};
const bound = (): Statement => ({
  v: 2, ten: "wsp_test", aid: "apr_test", nonce: new Uint8Array(16), iat: 1, exp: 2,
  brk: "brk_test", con: "con_test", op: "mcp.tool.call@1", eff: [], root: "usr_test",
  ch: new Uint8Array(32), dh: new Uint8Array(32), n: 1, dec: "answer", bind: { "service_answer.1": "choice 2" }, bh: {
  service_question: hex(question.question_digest), service_display: hex(question.display_digest), service_answer: hex(fixture.answer_digest),
} });

describe("the response bound by a service statement", () => {
  it("keeps identical labels separate by their original positions and selects nothing by default", async () => {
    expect(selectedAnswers(question, {})).toBeUndefined();
    expect(selectedAnswers(question, { 0: 1 })).toEqual([{ action: "accept", choice: 1 }]);
    await expect(checkServiceStatement(bound(), question, [{ action: "accept", choice: 1 }])).resolves.toBeUndefined();
    await expect(checkServiceStatement(bound(), question, [{ action: "accept", choice: 0 }])).rejects.toThrow("another answer");
  });

  it("signs only a statement that says it is an answer and names the chosen one", async () => {
    const chosen = [{ action: "accept" as const, choice: 1 }];
    const check = (s: Partial<Statement>) => checkServiceStatement({ ...bound(), ...s }, question, chosen);
    await expect(check({ dec: "approve" })).rejects.toThrow("another answer");
    await expect(check({ bind: {} })).rejects.toThrow("another answer");
    await expect(check({ bind: { "service_answer.1": "choice 1" } })).rejects.toThrow("another answer");
    await expect(check({ bind: { "service_answer.1": "choice 2", "service_answer.2": "accept" } })).rejects.toThrow("another answer");
    expect([{ action: "accept" as const, choice: 1 }, { action: "accept" as const }, { action: "decline" as const }].map(answerWords)).toEqual(["choice 2", "accept", "decline"]);
  });

  it("refuses a response when the person lost permission for that choice", async () => {
    const unavailable = { ...question, questions: [{ ...question.questions[0]!, choices: question.questions[0]!.choices.map((c) => ({ ...c, available: false })) }] };
    expect(selectedAnswers(unavailable, { 0: 1 })).toBeUndefined();
    await expect(checkServiceStatement(bound(), unavailable, [{ action: "accept", choice: 1 }])).rejects.toThrow("unavailable");
  });

  it("does not sign another displayed question or another kelso permission", async () => {
    const changed = { ...question, questions: [{ ...question.questions[0]!, message: "A different question" }] };
    await expect(checkServiceStatement(bound(), changed, [{ action: "accept", choice: 1 }])).rejects.toThrow("another displayed question");
    await expect(checkServiceStatement(bound(), { ...question, display_digest: "33".repeat(32) }, [{ action: "accept", choice: 1 }])).rejects.toThrow("another displayed question");
    await expect(checkServiceStatement(bound(), { ...question, original_approval: "apr_other" }, [{ action: "accept", choice: 1 }])).rejects.toThrow("another question or response");
  });
});
