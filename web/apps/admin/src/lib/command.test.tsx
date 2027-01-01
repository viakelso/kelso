import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { Command, HostCode } from "./ui";

describe("host commands before install details arrive", () => {
  it.each(["kelso-broker manage show", "kelso-gateway recovery-key new"])("offers both forms of %s", (command) => {
    const html = renderToStaticMarkup(<Command command={command} label="Run" />);
    expect(html).toContain(command);
    expect(html).toContain(`./${command}`);
    expect(html.match(/data-command=""/g)).toHaveLength(2);
    expect(html).toContain("Docker Compose, run in the install folder");
    const inline = renderToStaticMarkup(<HostCode command={command} />);
    expect(inline).toContain(`./${command}`);
    expect(inline).toContain("Docker Compose, in the install folder");
  });

  it("keeps CLI and remote join commands single and refuses unsafe input", () => {
    for (const command of ["kelso connections list", "kelso-broker join --gateway https://kelso.example.org"]) {
      const html = renderToStaticMarkup(<Command command={command} label="Run" />);
      expect(html.match(/data-command=""/g)).toHaveLength(1);
    }
    const html = renderToStaticMarkup(<Command command="kelso-broker manage show; echo unsafe" label="Run" />);
    expect(html).not.toContain("data-command");
    expect(html).toContain("not safe to paste");
  });
});
