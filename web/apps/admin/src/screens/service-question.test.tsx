import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { Schemas } from "@kelso/sdk-ts";
import { ServiceQuestion } from "./service-question";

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
    const html = renderToStaticMarkup(<ServiceQuestion question={question} selected={{}} onChoice={() => {}} />);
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
});
