import { describe, expect, it } from "vitest";

import { categories, defaultShortcut, sendAsYouImplied, shortcutFour, text } from "./permissions";
import { defaultPreset, presetOutcomes, presets, sendAsYouOutcome } from "./presets";

describe("the default shortcut", () => {
  it("is one: the forms' preset is the settings page's default, Balanced, which is trusted-writes", () => {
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

describe("Send as you on the connection page", () => {
  it("is what the settings page implies for each shortcut, and its asks are a person's", () => {
    for (const p of presets) {
      const o = sendAsYouOutcome(p);
      expect([p, o.startsWith("ask") ? "ask" : o]).toEqual([p, sendAsYouImplied(shortcutFour[p])]);
      if (o.startsWith("ask")) expect([p, o]).toEqual([p, "ask_person"]);
    }
  });
});
