import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { Requester } from "./approvals";

describe("approval requester", () => {
  it("quotes registered names as text, reveals hidden characters, and keeps ids beneath", () => {
    const html = renderToStaticMarkup(<Requester a={{ requester: {
      leaf: "dev_chosen\u202e", root: "usr_chosen", chain: ["usr_chosen", "dev_chosen\u202e"], app: "app_chosen",
      leaf_name: "laptop\\u{202E}", root_name: "<em>Ann</em>", app_name: "<b>Example</b>",
    } }} apps={new Map()} />);
    expect(html.match(/<q>/g)).toHaveLength(3);
    expect(html).toContain("&lt;em&gt;Ann&lt;/em&gt;");
    expect(html).toContain("&lt;b&gt;Example&lt;/b&gt;");
    expect(html).not.toContain("<em>");
    expect(html).not.toContain("<b>");
    expect(html).not.toContain("\u202e");
    expect(html).toContain('data-escape="\\u{202E}"');
    const beneath = html.slice(html.indexOf('data-testid="requester-ids"'));
    for (const id of ["dev_chosen", "usr_chosen", "app_chosen"]) expect(beneath).toContain(id);
  });

  it("keeps ids when names are missing and safely quotes the registered app fallback", () => {
    const html = renderToStaticMarkup(<Requester a={{ requester: { leaf: "dev_chosen", root: "usr_chosen", chain: [], app: "app_chosen" } }} apps={new Map([["app_chosen", "<b>Example</b>"]])} />);
    expect(html).toContain("dev_chosen");
    expect(html).toContain("usr_chosen");
    expect(html).toContain("app_chosen");
    expect(html).toContain("&lt;b&gt;Example&lt;/b&gt;");
    expect(html).not.toContain("<b>");
  });
});
