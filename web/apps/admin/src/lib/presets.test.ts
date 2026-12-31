import { describe, expect, it } from "vitest";

import { categories, defaultShortcut, fullReach, sendAsYouImplied, shortcutFour, strictReach, text } from "./permissions";
import { defaultPreset, presetOutcomes, presets, sendAsYouOutcome, workspaceOutcomes } from "./presets";

describe("the default shortcut", () => {
  it("is one: the forms' default is the settings page's, Balanced, which is trusted-writes", () => {
    expect(defaultPreset).toBe(defaultShortcut);
    expect(defaultPreset).toBe("trusted-writes");
    expect(text.en.shortcut[defaultPreset]).toBe("Balanced");
  });

  it("means the same four permissions on the connection forms as on the settings page", () => {
    // ask_person and ask_reviewer are asks: who decides is the settings' confirm_by, not a fifth value.
    const asPerm = (o: string) => (o.startsWith("ask") ? "ask" : o);
    for (const p of presets) for (const c of categories) expect([p, c, asPerm(presetOutcomes[p][c])]).toEqual([p, c, shortcutFour[p][c]]);
  });

});

describe("what a connection that follows the workspace does", () => {
  it("is what each shortcut says when the workspace is set to it", () => {
    for (const p of presets) {
      const confirm_by = p === "reviewer-assisted" ? { write: ["person", "reviewer"], outward: ["person", "reviewer"] } : undefined;
      expect([p, workspaceOutcomes({ shortcut: p, ...shortcutFour[p], ...(p === "full-access" ? fullReach : strictReach), confirm_by })]).toEqual([p, presetOutcomes[p]]);
    }
  });
});

describe("Send as you on the connection page", () => {
  it("is what the settings page implies for each shortcut, and its asks are a person's", () => {
    for (const p of presets) {
      const o = sendAsYouOutcome(p);
      expect([p, o.startsWith("ask") ? "ask" : o]).toEqual([p, sendAsYouImplied(shortcutFour[p])]);
      if (o.startsWith("ask")) expect([p, o]).toEqual([p, "ask_person"]);
    }
  });
});
