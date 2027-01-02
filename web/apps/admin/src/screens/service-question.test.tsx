import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { Schemas } from "@kelso/sdk-ts";
import { callText, GivenAnswers, SaidToService, ServiceQuestion, statusText, verdictText } from "./service-question";

describe("the service's own words", () => {
  it("renders literal text, visible controls and original positions without choosing an answer", () => {
    const question: Schemas["ServiceQuestionView"] = {
      continuation: "12".repeat(16), question_digest: "34".repeat(32), display_digest: "56".repeat(32),
      deadline: 1800000000000, local_timeout: false, escapes: ["questions[0].message"],
      questions: [{ message: "Allow \\u{202E}this? ![image](https://service.example/image) <img src=x>", accept_available: true,
        choices: [
          { index: 0, label: "Same answer", lifetime: "once", available: true },
          { index: 1, label: "Same answer", lifetime: "unknown", available: false, reason: "Connection settings permission is required." },
        ] }],
    };
    const html = renderToStaticMarkup(<ServiceQuestion question={question} selected={{}} onChoice={() => {}} now={1800000000000 - 7200e3} />);
    expect(html).toContain("The service&#x27;s words");
    expect(html).toContain("![image](https://service.example/image)");
    expect(html).toContain("&lt;img src=x&gt;");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("\u202e");
    expect(html).toContain('data-escape="\\u{202E}"');
    expect(html).toContain("1. ");
    expect(html).toContain("2. ");
    expect(html).not.toContain("checked");
    expect(html).toContain("Connection settings permission is required.");
    expect(html).toContain("The service may stop waiting earlier.");
    expect(html).toContain("Closing this page sends nothing.");
    expect(html).toContain("The service has not described what a saved choice would cover.");
  });

  const asked = (message: string, label: string): Schemas["ServiceQuestionView"] => ({
    continuation: "12".repeat(16), question_digest: "34".repeat(32), display_digest: "56".repeat(32), deadline: 1800000000000, local_timeout: false,
    questions: [{ message, accept_available: true, choices: [{ index: 0, label: "Allow", lifetime: "once", available: true }, { index: 1, label, lifetime: "once", available: true }] }],
  });
  const shown = (q: Schemas["ServiceQuestionView"]) => renderToStaticMarkup(<ServiceQuestion question={q} selected={{}} onChoice={() => {}} now={1800000000000 - 7200e3} />);

  it("keeps the exact words and adds kelso's reading, marked as such, where only harmless characters are in the way", () => {
    const html = shown(asked("Send to ann\\u{2060}\\u{FF20}example.com?", "Don't allow"));
    expect(html).toContain('data-escape="\\u{2060}"');
    expect(html).toContain('data-escape="\\u{FF20}"');
    const reading = html.slice(html.indexOf('data-testid="kelso-reading"'));
    expect(reading.indexOf("Kelso&#x27;s reading")).toBeLessThan(reading.indexOf("Send to ann@example.com?"));
    expect(reading).toContain("not the service&#x27;s exact words");
    expect(reading).toContain("1 invisible character is left out, 1 wide character is shown as usual.");
    expect(html.match(/kelso-reading/g)).toHaveLength(1);
  });

  it("gives no reading of words that could mislead, or that read well already", () => {
    expect(shown(asked("Send to ann\\u{2060}@example.com \\u{202E}moc", "Don't allow"))).not.toContain("kelso-reading");
    expect(shown(asked("Send to ann@example.com?", "Don't allow"))).not.toContain("kelso-reading");
  });

  it("shows the deadline as a time a person reads", () => {
    const html = shown(asked("Allow?", "Don't allow"));
    expect(html).toContain(`>${new Date(1800000000000).toLocaleString()}</time>`);
    expect(html).toContain("in\u00a02\u00a0h");
    expect(html.replaceAll(/dateTime="[^"]*"/gi, "")).not.toContain("2027-01-15T");
  });

  it("calls a response an answer and names it, whatever it says", () => {
    const a = { kind: "service" as const, service_question: asked("Allow?", "Don't allow") };
    const d = { by: "usr_a", at: "2027-01-01T00:00:00Z", verdict: "answer" as const, service_answers: [{ action: "accept" as const, choice: 1 }] };
    expect(renderToStaticMarkup(<GivenAnswers a={a} d={d} />).replaceAll(/<[^>]*>/g, "")).toBe("2. “Don&#x27;t allow”");
    expect(renderToStaticMarkup(<GivenAnswers a={{}} d={d} />)).toContain("choice 2");
    expect(verdictText(a, "answer")).toBe("answered");
    expect(verdictText(a, "deny")).toBe("declined");
    expect([statusText({ kind: "service", status: "executed" }), statusText({ kind: "service", status: "denied" }), statusText({ status: "executed" })]).toEqual(["answered", "declined", "executed"]);
    expect(callText("completed")).not.toMatch(/approved|completed/i);
  });

  it("says that you answered only where you did", () => {
    const by = (who: string, choice: number) => ({ by: who, at: "2027-01-01T00:00:00Z", verdict: "answer" as const, service_answers: [{ action: "accept" as const, choice }] });
    const deny = { by: "usr_b", at: "2027-01-01T00:00:00Z", verdict: "deny" as const };
    const said = (me: string, ...decisions: NonNullable<Schemas["Approval"]["decisions"]>) =>
      renderToStaticMarkup(<SaidToService a={{ kind: "service", service_question: asked("Allow?", "Don't allow"), decisions }} me={me} />).replaceAll(/<[^>]*>/g, "");
    expect(said("usr_a", by("usr_a", 1), by("usr_b", 0))).toMatch(/^You answered: 2\./);
    expect(said("usr_c", by("usr_a", 1), by("usr_b", 0))).toMatch(/^Answered: 1\./);
    expect(said("usr_b", deny)).toBe("You declined the service&#x27;s request. ");
    expect(said("usr_a", deny)).toBe("The service&#x27;s request was declined. ");
  });
});
