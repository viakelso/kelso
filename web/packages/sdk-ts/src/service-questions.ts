import type { Schemas } from "./api";
import { canonicalize } from "./jcs";
import type { Statement } from "./statement";

export type ServiceAnswers = Schemas["ServiceQuestionAnswers"];
type Question = Schemas["ServiceQuestionView"];

/** selectedAnswers uses original positions, with no default selection and no interpretation of the service's labels. */
export function selectedAnswers(question: Question, selected: Readonly<Record<number, number>>): ServiceAnswers | undefined {
  const answers: ServiceAnswers = [];
  for (const [i, form] of question.questions.entries()) {
    if (form.choices.some((c, n) => c.index !== n)) return undefined;
    if (!form.accept_available) return undefined;
    if (!form.choices.length) {
      answers.push({ action: "accept" });
      continue;
    }
    const index = selected[i];
    const choice = form.choices.find((c) => c.index === index);
    if (!choice?.available) return undefined;
    answers.push({ action: "accept", choice: choice.index });
  }
  return answers.length ? answers : undefined;
}

/** answerBind is how a statement names the answer to each question: "service_answer.1" and so on. */
export const answerBind = "service_answer.";

/** answerWords is how a statement and the approval's record say an answer: the choice's number as the page shows it. */
export const answerWords = (a: ServiceAnswers[number]): string => (a.action === "decline" ? "decline" : a.choice === undefined ? "accept" : `choice ${a.choice + 1}`);

const hex = (bytes: Uint8Array): string => [...bytes].map((n) => n.toString(16).padStart(2, "0")).join("");

async function displayedDigest(question: Question): Promise<string> {
  const shown = {
    deadline: question.deadline, local_timeout: question.local_timeout,
    questions: question.questions.map((q) => ({
      message: q.message, title: q.title ?? "", description: q.description ?? "", field_title: q.field_title ?? "", field_description: q.field_description ?? "",
      choices: q.choices.map((c) => ({ index: c.index, label: c.label, description: c.description ?? "", lifetime: c.lifetime, memory: c.memory ?? "" })),
    })),
  };
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalize(shown)))));
}

/** checkServiceStatement verifies the response this person selected, before the ordinary confirmation. The broker's
 * local identifier is public to this approval surface; opaque server continuation state is never returned here. */
export async function checkServiceStatement(s: Statement, question: Question, answers: ServiceAnswers): Promise<void> {
  if (!/^[0-9a-f]{32}$/.test(question.continuation) || !/^[0-9a-f]{64}$/.test(question.question_digest) || !/^[0-9a-f]{64}$/.test(question.display_digest)) {
    throw new Error("service question: invalid binding");
  }
  if (answers.length !== question.questions.length || answers.length === 0) throw new Error("service question: incomplete response");
  for (const [i, answer] of answers.entries()) {
    const form = question.questions[i]!;
    if (form.choices.some((c, n) => c.index !== n)) throw new Error("service question: invalid choice positions");
    if (answer.action === "decline") {
      if (answer.choice !== undefined) throw new Error("service question: a refusal has no choice");
    } else if (answer.action === "accept" && form.accept_available) {
      if (form.choices.length ? !form.choices.some((c) => c.index === answer.choice && c.available) : answer.choice !== undefined) {
        throw new Error("service question: the selected choice is unavailable");
      }
    } else {
      throw new Error("service question: the selected choice is unavailable");
    }
  }
  const named = Object.keys(s.bind).filter((k) => k.startsWith(answerBind));
  if (s.dec !== "answer" || named.length !== answers.length || answers.some((a, i) => s.bind[`${answerBind}${i + 1}`] !== answerWords(a))) {
    throw new Error("service question: the statement names another answer");
  }
  const raw = canonicalize({ v: 1, mode: "answer", continuation: question.continuation, question_digest: question.question_digest, answers });
  const digest = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))));
  if (await displayedDigest(question) !== question.display_digest) throw new Error("service question: another displayed question");
  if (!s.bh || hex(s.bh.service_question ?? new Uint8Array()) !== question.question_digest ||
      hex(s.bh.service_display ?? new Uint8Array()) !== question.display_digest || hex(s.bh.service_answer ?? new Uint8Array()) !== digest ||
      (s.bind.kelso_approval ?? "") !== (question.original_approval ?? "")) {
    throw new Error("service question: the statement binds another question or response");
  }
}
