import { describe, expect, it } from "vitest";

import { namesOf, showNames } from "./connection-names";

const id = "con_" + "b".repeat(26);
const gone = "con_" + "c".repeat(26);

describe("showNames", () => {
  const names = namesOf([{ id, label: "work-chat", connector: "slack" }]);
  it("writes a connection by its name wherever its id stands", () => {
    expect(showNames(names, `connections.${id}.own, ${id}`)).toBe("connections.slack@work-chat.own, slack@work-chat");
  });
  it("leaves the id of a connection it doesn't know", () => {
    expect(showNames(names, `permissions for ${gone}`)).toBe(`permissions for ${gone}`);
  });
});
