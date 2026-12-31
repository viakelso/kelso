import { describe, expect, it } from "vitest";
import { accessChoices, endText, soonFirst } from "./access-end-i18n";

const now = Date.parse("2026-01-01T00:00:00Z");
const a = { ends_at: "2026-01-04T00:00:00Z", unless_used: true, soon: true, until_ended: false };

describe("endText", () => {
  it("tells an end that use moves from one that it doesn't", () => {
    expect(endText(a, "en", now)).toMatch(/\(in\s3\s*d\), unless it is used before$/);
    expect(endText({ ...a, unless_used: false }, "en", now)).toMatch(/, used or not$/);
  });
  it("names no date for an access without an end", () => {
    expect(endText({ unless_used: false, soon: false, until_ended: true }, "en", now)).toBe("When you end it");
  });
});

describe("soonFirst", () => {
  it("puts the nearest end on top and leaves the others where they were", () => {
    const at = (id: string, ends_at: string, soon: boolean) => ({ id, access: { ...a, ends_at, soon } });
    const items: { id: string; access?: typeof a }[] = [{ id: "lent" }, at("far", "2026-01-30T00:00:00Z", false), at("later", "2026-01-06T00:00:00Z", true), at("next", "2026-01-02T00:00:00Z", true)];
    expect(soonFirst(items).map((x) => x.id)).toEqual(["next", "later", "lent", "far"]);
  });
});

describe("accessChoices", () => {
  it("offers to keep an access only where that moves its end", () => {
    expect(accessChoices(a)).toEqual({ keep: true, untilEnded: true, whileUsed: false, removeEnd: false });
    expect(accessChoices({ ...a, soon: false })).toEqual({ keep: false, untilEnded: true, whileUsed: false, removeEnd: false });
    expect(accessChoices({ ...a, unless_used: false })).toEqual({ keep: false, untilEnded: false, whileUsed: false, removeEnd: false });
  });
  it("offers to take an end off only where its person chose it, not under a maximum", () => {
    expect(accessChoices({ ...a, unless_used: false, chosen: true })).toEqual({ keep: false, untilEnded: false, whileUsed: false, removeEnd: true });
  });
  it("offers the way back for one that is kept, also under a maximum", () => {
    expect(accessChoices({ unless_used: false, soon: false, until_ended: true })).toEqual({ keep: false, untilEnded: false, whileUsed: true, removeEnd: false });
    expect(accessChoices({ ...a, until_ended: true })).toEqual({ keep: true, untilEnded: false, whileUsed: true, removeEnd: false });
  });
});
