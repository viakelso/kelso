import { Alert, PlainText } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";

type Question = Schemas["ServiceQuestionView"];

/** Service words are always text, with visible controls from the gateway and the original choice number beside
 * each answer. No Markdown, links, images or automatic selection is made from the service's words. */
export function ServiceQuestion({ question, selected, onChoice, disabled = false }: {
  question: Question;
  selected: Readonly<Record<number, number>>;
  onChoice: (question: number, choice: number) => void;
  disabled?: boolean;
}) {
  return <section className="flex flex-col gap-3" aria-label="The service's question">
    <p>{question.original_approval
      ? "Kelso's policy required its own approval, which has already been given. This is the service's question."
      : "Kelso allowed this call. The service is asking for your response."}</p>
    <p className="text-sm text-muted-foreground">
      {question.local_timeout ? "Kelso's local timeout: " : "The service's expiration: "}{new Date(question.deadline).toISOString()}.
      {" "}The service may stop waiting earlier. Closing this page sends nothing. You can always decline the request.
    </p>
    {question.escapes?.length ? <Alert>Hidden or confusable characters in the service's words have been made visible.</Alert> : null}
    {question.questions.map((form, i) => <fieldset key={i} className="flex flex-col gap-2 rounded-lg border p-3" disabled={disabled}>
      <legend className="px-1 text-sm font-medium">The service's words · question {i + 1}</legend>
      {form.title ? <PlainText escaped={form.title} max={1 << 20} multiline /> : null}
      <PlainText escaped={form.message} max={1 << 20} multiline />
      {form.description ? <PlainText escaped={form.description} max={1 << 20} multiline /> : null}
      {form.field_title ? <PlainText escaped={form.field_title} max={1 << 20} multiline /> : null}
      {form.field_description ? <PlainText escaped={form.field_description} max={1 << 20} multiline /> : null}
      {form.choices.map((choice) => <label key={choice.index} className="flex items-start gap-2 rounded border p-2">
        <input type="radio" name={`service-question-${i}`} value={choice.index} checked={selected[i] === choice.index}
          disabled={disabled || !choice.available} onChange={() => onChoice(i, choice.index)} />
        <span className="flex min-w-0 flex-col gap-1">
          <span><span className="font-mono">{choice.index + 1}. </span><PlainText escaped={choice.label} max={1 << 20} /></span>
          {choice.description ? <PlainText escaped={choice.description} max={1 << 20} /> : null}
          {choice.lifetime === "lasting" ? <span className="text-sm">The service remembers this choice; kelso does not.</span> : null}
          {choice.lifetime === "unknown" ? <span className="text-sm">The service does not say whether this choice lasts. Kelso treats it as lasting.</span> : null}
          {choice.memory ? <span className="text-sm">What the service says it remembers: <PlainText escaped={choice.memory} max={1 << 20} /></span> : null}
          {choice.lifetime !== "once" && !choice.memory ? <span className="text-sm">The service has not described what a saved choice would cover.</span> : null}
          {!choice.available && choice.reason ? <span className="text-sm text-muted-foreground">{choice.reason}</span> : null}
        </span>
      </label>)}
      {!form.choices.length && !form.accept_available ? <p>{form.accept_reason}</p> : null}
    </fieldset>)}
    <p className="text-sm text-muted-foreground">Your response applies to this exact question and call. A lasting choice may affect other users of this service account. Its coverage is what the service states.</p>
  </section>;
}
