import { expect, it } from "vitest";

import { healthText } from "./health-i18n";

// A count can get lost, so a day without one is never shown as zero calls.
it("doesn't show a missing count as zero", () => {
  const { estimate } = healthText.en.usage;
  expect(estimate(undefined, undefined, 100)).toBe("kelso has counted no calls today; the limit is 100");
  expect(estimate(undefined, 40, 100)).toBe("kelso has counted no calls today; the limit is 100, about 40 with the workspace's other connections to this service");
  expect(estimate(39, 39, 100)).toBe("about 39 of 100 calls today");
});
