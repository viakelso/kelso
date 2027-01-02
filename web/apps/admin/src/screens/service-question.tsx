import { Alert, Badge, ChosenAnswer, PlainText } from "@kelso/ui";
import { answerWords, display, type Schemas } from "@kelso/sdk-ts";

import { relative, when } from "../lib/ui";

type Question = Schemas["ServiceQuestionView"];
type Approval = Schemas["Approval"];

const count = (n: number, one: string, many: string) => (n === 1 ? `1 ${one}` : `${n} ${many}`);

/** ServiceWords shows a service's text exactly, and below it, apart, kelso's plain reading where the exact text is hard
 * to read only because of harmless characters (display.readable). */
function ServiceWords({ escaped, multiline = false }: { escaped: string; multiline?: boolean }) {
  const read = display.readable(escaped);
  const Tag = multiline ? "div" : "span";
  return <>
    <PlainText escaped={escaped} max={1 << 20} multiline={multiline} />
    {read ? <Tag className="flex flex-col items-start gap-1 rounded-md border border-dashed bg-muted/40 p-2 text-sm" data-testid="kelso-reading">
      <Badge variant="outline">Kelso's reading</Badge>
      <PlainText escaped={read.text} max={1 << 20} multiline={multiline} />
      <span className="text-xs text-muted-foreground">
        Easier to read, but not the service's exact words, which are above:{" "}
        {[read.invisible ? `${count(read.invisible, "invisible character is", "invisible characters are")} left out` : "", read.wide ? `${count(read.wide, "wide character is", "wide characters are")} shown as usual` : ""].filter(Boolean).join(", ")}.
      </span>
    </Tag> : null}
  </>;
}

/** Service words are always text, with visible controls from the gateway and the original choice number beside
 * each answer. No Markdown, links, images or automatic selection is made from the service's words. */
export function ServiceQuestion({ question, selected, onChoice, now, disabled = false }: {
  question: Question;
  selected: Readonly<Record<number, number>>;
  onChoice: (question: number, choice: number) => void;
  now: number;
  disabled?: boolean;
}) {
  const deadline = new Date(question.deadline).toISOString();
  return <section className="flex flex-col gap-3" aria-label="The service's question">
    <p>{question.original_approval
      ? "Kelso's policy required its own approval, which has already been given. This is the service's question."
      : "Kelso allowed this call. The service is asking for your response."}</p>
    <p className="text-sm text-muted-foreground">
      {question.local_timeout ? "Kelso waits for an answer until " : "The service waits for an answer until "}<time dateTime={deadline}>{when(deadline)}</time> ({relative(deadline, now)}).
      {" "}The service may stop waiting earlier. Closing this page sends nothing. You can always decline the request.
    </p>
    {question.escapes?.length ? <Alert>Hidden or confusable characters in the service's words have been made visible.</Alert> : null}
    {question.questions.map((form, i) => <fieldset key={i} className="flex flex-col gap-2 rounded-lg border p-3" disabled={disabled}>
      <legend className="px-1 text-sm font-medium">The service's words · question {i + 1}</legend>
      {form.title ? <ServiceWords escaped={form.title} multiline /> : null}
      <ServiceWords escaped={form.message} multiline />
      {form.description ? <ServiceWords escaped={form.description} multiline /> : null}
      {form.field_title ? <ServiceWords escaped={form.field_title} multiline /> : null}
      {form.field_description ? <ServiceWords escaped={form.field_description} multiline /> : null}
      {form.choices.map((choice) => <label key={choice.index} className="flex items-start gap-2 rounded border p-2">
        <input type="radio" name={`service-question-${i}`} value={choice.index} checked={selected[i] === choice.index}
          disabled={disabled || !choice.available} onChange={() => onChoice(i, choice.index)} />
        <span className="flex min-w-0 flex-col gap-1">
          <span><span className="font-mono">{choice.index + 1}. </span><ServiceWords escaped={choice.label} /></span>
          {choice.description ? <ServiceWords escaped={choice.description} /> : null}
          {choice.lifetime === "lasting" ? <span className="text-sm">The service remembers this choice; kelso does not.</span> : null}
          {choice.lifetime === "unknown" ? <span className="text-sm">The service does not say whether this choice lasts. Kelso treats it as lasting.</span> : null}
          {choice.memory ? <span className="text-sm">What the service says it remembers: <ServiceWords escaped={choice.memory} /></span> : null}
          {choice.lifetime !== "once" && !choice.memory ? <span className="text-sm">The service has not described what a saved choice would cover.</span> : null}
          {!choice.available && choice.reason ? <span className="text-sm text-muted-foreground">{choice.reason}</span> : null}
        </span>
      </label>)}
      {!form.choices.length && !form.accept_available ? <p>{form.accept_reason}</p> : null}
    </fieldset>)}
    <p className="text-sm text-muted-foreground">Your response applies to this exact question and call. A lasting choice may affect other users of this service account. Its coverage is what the service states.</p>
  </section>;
}

/** statusText is an approval's status in words: a service's question is answered or declined, never approved. */
export function statusText(a: Pick<Approval, "kind" | "status">): string {
  if (a.kind !== "service") return a.status;
  switch (a.status) {
    case "approved":
    case "executed":
      return "answered";
    case "executing":
      return "sending the answer";
    case "denied":
      return "declined";
    default:
      return a.status;
  }
}

/** verdictText is a decision in one word, as a badge shows it. */
export function verdictText(a: Pick<Approval, "kind">, verdict: string): string {
  return verdict === "answer" ? "answered" : verdict === "approve" ? "approved" : a.kind === "service" ? "declined" : "denied";
}

/** GivenAnswers says what a decision chose in answer to the service's question; nothing for another decision or for
 * someone who may not see it. */
export function GivenAnswers({ a, d }: { a: Pick<Approval, "service_question">; d: NonNullable<Approval["decisions"]>[number] }) {
  if (d.verdict !== "answer" || !d.service_answers?.length) return null;
  return <span data-testid="given-answer">{d.service_answers.map((x, i) => <span key={i}>{i ? ", " : null}<ChosenAnswer answer={answerWords(x)} form={a.service_question?.questions[i]} /></span>)}</span>;
}

/** callText is the outcome of a call a service's question interrupted. */
export function callText(s: Approval["service_status"]): string {
  switch (s) {
    case "unknown":
      return "The interrupted call's outcome is unknown. Do not repeat it.";
    case "completed":
      return "The interrupted call ended, and whoever asked for it can read the service's reply.";
    case "refused":
      return "The interrupted call ended with a refusal.";
    case "executing":
      return "The interrupted call is running.";
    default:
      return "The interrupted call is waiting.";
  }
}

/** SaidToService is what the service was told: by the viewer, where they decided, or else by whoever did last. */
export function SaidToService({ a, me }: { a: Pick<Approval, "kind" | "service_question" | "decisions">; me: string | undefined }) {
  if (a.kind !== "service") return null;
  const own = a.decisions?.filter((d) => d.by === me).at(-1);
  const d = own ?? a.decisions?.at(-1);
  if (d?.verdict === "deny") return own ? "You declined the service's request. " : "The service's request was declined. ";
  return d?.verdict === "answer" && d.service_answers?.length ? <>{own ? "You answered" : "Answered"}: <GivenAnswers a={a} d={d} />. </> : null;
}
