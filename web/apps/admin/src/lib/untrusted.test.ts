import { describe, expect, it } from "vitest";

import { untrustedText } from "./untrusted";

describe("untrustedText", () => {
  it("unwraps the gateway's delimiters", () => {
    expect(untrustedText("⟦untrusted:Ab3dE6gH⟧Create an issue.\nIn a repo.⟦/untrusted:Ab3dE6gH⟧")).toEqual({ text: "Create an issue.\nIn a repo.", untrusted: true });
    expect(untrustedText("plain")).toEqual({ text: "plain", untrusted: false });
    // A mismatched key or a marker inside the text is not a wrapping.
    expect(untrustedText("⟦untrusted:Ab3dE6gH⟧x⟦/untrusted:Zz3dE6gH⟧").untrusted).toBe(false);
    expect(untrustedText("before ⟦untrusted:Ab3dE6gH⟧x⟦/untrusted:Ab3dE6gH⟧").untrusted).toBe(false);
  });
});
