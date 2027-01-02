import { describe, expect, it } from "vitest";

import { profileName } from "./profile-name";

describe("browser profile names", () => {
  it("keeps a name that the gateway takes", () => {
    for (const n of ["shop", "my-shop", "a", "9", "a--b", "x-", "a".repeat(63)]) expect(profileName(n)).toBe(n);
  });

  it("makes a usable one from anything else", () => {
    for (const [typed, name] of [["Shop", "shop"], ["my shop", "my-shop"], ["  Trial shop ", "trial-shop"], ["Café №1!", "cafe-no1"], ["-shop", "shop"], ["my_shop.example", "my-shop-example"], ["a".repeat(62) + " b", "a".repeat(62)], ["a".repeat(70), "a".repeat(63)]] as const) {
      expect(profileName(typed)).toBe(name);
      expect(name).toMatch(/^[a-z0-9][a-z0-9-]{0,62}$/);
    }
    for (const typed of ["", "  ", "магазин", "!!!", "-"]) expect(profileName(typed)).toBe("");
  });
});
