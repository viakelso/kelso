import { describe, expect, it } from "vitest";

import { browserSetupCommand, hostCommand, loginCommand, onlyThisComputer } from "./install";

const compose = { compose: true, private_ca: false };
const binary = { compose: false, private_ca: false };

describe("hostCommand", () => {
  it("names the install folder's script with Compose, and the program itself elsewhere", () => {
    expect(hostCommand("kelso-broker manage show", compose)).toBe("./kelso-broker manage show");
    expect(hostCommand("kelso-gateway recovery-key new", compose)).toBe("./kelso-gateway recovery-key new");
    expect(hostCommand("kelso-broker manage show", binary)).toBe("kelso-broker manage show");
    expect(hostCommand("kelso-broker manage show", undefined)).toBe("kelso-broker manage show");
  });
  it("leaves the CLI's commands, and the join of a broker on another host", () => {
    expect(hostCommand("kelso connections list", compose)).toBe("kelso connections list");
    expect(hostCommand("kelso-broker join --gateway https://kelso.example.org", compose)).toBe("kelso-broker join --gateway https://kelso.example.org");
  });
});

describe("loginCommand", () => {
  const id = "kelso-gw:" + "a".repeat(52);
  it("skips the authority check only for a private CA, and never without the identity", () => {
    expect(loginCommand("https://kelso.example.org", id, { compose: false, private_ca: true })).toBe(`kelso login --gateway https://kelso.example.org --gateway-identity ${id} --tls-binding-only`);
    expect(loginCommand("https://kelso.example.org", id, binary)).toBe(`kelso login --gateway https://kelso.example.org --gateway-identity ${id}`);
    expect(loginCommand("https://kelso.example.org", undefined, { compose: false, private_ca: true })).toBe("kelso login --gateway https://kelso.example.org");
  });
});

describe("onlyThisComputer", () => {
  it("is loopback in every spelling, and no name that only looks like it", () => {
    for (const h of ["localhost", "LOCALHOST", "kelso.localhost", "127.0.0.1", "127.1.2.3", "[::1]"]) expect(onlyThisComputer(h), h).toBe(true);
    for (const h of ["kelso.example.org", "localhost.example.org", "127.0.0.1.example.org", "192.0.2.7"]) expect(onlyThisComputer(h), h).toBe(false);
  });
});


describe("browser setup command", () => {
  const id = "kelso-gw:" + "a".repeat(52);
  it("carries public identity and the private-CA policy without a separate login command", () => {
    expect(browserSetupCommand("https://kelso.example.org", id, { compose: true, private_ca: true })).toBe(`kelso browser setup --gateway https://kelso.example.org --gateway-identity ${id} --tls-binding-only`);
    expect(browserSetupCommand("https://kelso.example.org", id, binary)).toBe(`kelso browser setup --gateway https://kelso.example.org --gateway-identity ${id}`);
    expect(browserSetupCommand("https://kelso.example.org", undefined, binary)).toBe("kelso browser setup --gateway https://kelso.example.org");
  });
});
