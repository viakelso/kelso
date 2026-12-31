import { describe, expect, it } from "vitest";
import { agentOrigin } from "./devices";

describe("agentOrigin", () => {
  const cli = { id: "dev_laptoplaptoplaptoplaptop", name: "laptop" };
  it("names the CLI an agent was registered under", () => {
    expect(agentOrigin({ parent: "dev_laptoplaptoplaptoplaptop" }, [cli])).toBe("under laptop");
  });
  it("names a CLI without a name by its id, never as the web", () => {
    expect(agentOrigin({ parent: "dev_laptoplaptoplaptoplaptop" }, [{ ...cli, name: "" }])).toBe("under dev_laptoplaptoplaptoplaptop");
    expect(agentOrigin({ parent: "dev_gonegonegonegonegonegone" }, [cli])).toBe("under dev_gonegonegonegonegonegone");
  });
  it("names the app that made it, which acted as the person", () => {
    expect(agentOrigin({ parent: "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", app_name: "Board" }, [cli])).toBe("made by the app Board");
  });
  it("says the web for an agent registered by the person", () => {
    expect(agentOrigin({ parent: "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa" }, [cli])).toBe("registered from the web");
    expect(agentOrigin({}, [cli])).toBe("registered from the web");
  });
});
