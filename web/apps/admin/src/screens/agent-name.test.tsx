import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { agentName } from "../lib/agent-login";
import { AgentNameField } from "./agent-name";

const shown = (value: string) => renderToStaticMarkup(<AgentNameField id="n" value={value} onChange={() => {}} hint="Shown on Devices." />).replace(/<[^>]*>/g, "");

describe("agent names", () => {
  it("keeps a name that the gateway takes", () => {
    for (const n of ["my-agent", "a", "A.b_c-9", "--help", "-helper", "x-", "a".repeat(64)]) expect(agentName(n)).toBe(n);
  });

  it("makes a usable one from anything else", () => {
    for (const [typed, name] of [["My agent", "My-agent"], ["  nightly  ", "nightly"], ["Café №1!", "Cafe-No1"], ["Ann's / bot", "Ann-s-bot"], ["<b>x</b>", "b-x-b"], ["a".repeat(63) + " b", "a".repeat(63)]] as const) {
      expect(agentName(typed)).toBe(name);
      expect(name).toMatch(/^[A-Za-z0-9._-]{1,64}$/);
    }
    for (const typed of ["", "  ", "агент", "!!!"]) expect(agentName(typed)).toBe("");
  });

  it("shows the rule with an example, and the made name only when it differs", () => {
    expect(shown("")).toContain("Letters, digits, dots, hyphens and underscores, at most 64, for example my-agent.");
    expect(shown("My agent")).toContain("The agent will be called My-agent.");
    expect(shown("my-agent")).not.toContain("will be called");
    expect(shown("агент")).toContain("no letter or digit that can be used");
  });
});
