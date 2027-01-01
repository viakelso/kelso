import { describe, expect, it } from "vitest";

import { roleWords } from "../screens/users";
import { text } from "./permissions";

describe("who decides an approval", () => {
  it("distinguishes an Approver role named by policy from the owner and a reviewer agent", () => {
    expect(roleWords.approver).toContain("only");
    expect(roleWords.approver).toContain("policy rule");
    expect(roleWords.approver).toContain("owner");
    const hint = text.en.whoConfirmsHint;
    expect(hint).toContain("owner");
    expect(hint).toContain("reviewer agent");
    expect(hint).toContain("policy rule");
  });
});
