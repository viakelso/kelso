import { describe, expect, it } from "vitest";
import { agentOrigin } from "./devices";

describe("agentOrigin", () => {
  const cli = { id: "dev_laptoplaptoplaptoplaptop", name: "laptop" };
  it("names the CLI an agent was registered under", () => {
    expect(agentOrigin("dev_laptoplaptoplaptoplaptop", [cli])).toBe("under laptop");
  });
  it("names a CLI without a name by its id, never as the web", () => {
    expect(agentOrigin("dev_laptoplaptoplaptoplaptop", [{ ...cli, name: "" }])).toBe("under dev_laptoplaptoplaptoplaptop");
    expect(agentOrigin("dev_gonegonegonegonegonegone", [cli])).toBe("under dev_gonegonegonegonegonegone");
  });
  it("says the web for an agent registered by the person", () => {
    expect(agentOrigin("usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", [cli])).toBe("registered from the web");
    expect(agentOrigin(undefined, [cli])).toBe("registered from the web");
  });
});
