import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

import { describe, expect, it } from "vitest";

import { browserSetupCommand, hostCommand, importCommand, keyCommand, loginCommand, onlyThisComputer, pairCommand, withCLI } from "./install";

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

describe("withCLI", () => {
  it("names the CLI by the path the gateway gives, and leaves every other command", () => {
    const local = { compose: true, private_ca: true, cli: "/home/me/kelso/kelso" };
    expect(withCLI("kelso login --gateway x", local)).toBe("/home/me/kelso/kelso login --gateway x");
    expect(withCLI("KELSO_CONFIG_DIR=~/.config/a kelso mcp", local)).toBe("KELSO_CONFIG_DIR=~/.config/a /home/me/kelso/kelso mcp");
    for (const other of ["kelso-broker manage show", "./kelso-broker manage show", "claude mcp remove kelso"]) expect(withCLI(other, local)).toBe(other);
    for (const install of [compose, undefined]) expect(withCLI("kelso login", install)).toBe("kelso login");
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

describe("pairCommand", () => {
  const o = { origin: "https://localhost:8443", identity: "kelso-gw:" + "a".repeat(52), name: "my-agent", directory: '"$HOME/.config/kelso-agent-my-agent"' };
  it("names a connection only when one is given, and skips the authority check only for a private CA", () => {
    expect(pairCommand(o, binary)).toBe(`kelso agent pair --out ${o.directory} --gateway https://localhost:8443 --gateway-identity ${o.identity} -- my-agent`);
    expect(pairCommand({ ...o, connection: "con_a" }, { compose: true, private_ca: true })).toBe(`kelso agent pair --out ${o.directory} --gateway https://localhost:8443 --gateway-identity ${o.identity} --tls-binding-only --connection con_a -- my-agent`);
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

// The copied command must reach kelso with the bracketed origin as one argument even in a glob-refusing shell.
describe("IPv6 setup arguments", () => {
  for (const origin of ["https://[::1]", "https://[2001:db8::1]:8443"]) {
    it(`quotes ${origin} for login and setup`, () => {
      for (const command of [loginCommand(origin, undefined, binary), browserSetupCommand(origin, undefined, binary)]) {
        const args = execFileSync("bash", ["-O", "failglob", "-c", `set -- ${command}; printf '%s\\n' "$@"`], { encoding: "utf8" }).trim().split("\n");
        expect(args.at(-1)).toBe(origin);
      }
    });
  }
});

// Run the installer's real final handoff with its display and state dependencies stubbed.
it("the installer also gives IPv6 login and setup arguments to the shell intact", () => {
  const installer = readFileSync(new URL("../../../../../deploy/install.sh", import.meta.url), "utf8");
  const quoted = installer.match(/^quoted\(\).*$/m)![0];
  const cli = installer.match(/^cli_command\(\) \{[\s\S]*?^\}/m)![0] + "\n" + installer.match(/^cli_file\(\).*$/m)![0];
  const finish = installer.match(/^finish\(\) \{[\s\S]*?^\}/m)![0];
  for (const origin of ["https://[::1]", "https://[2001:db8::1]:8443"]) {
    const output = execFileSync("sh", ["-c", `${quoted}
${cli}
${finish}
section() { :; }; note() { :; }; half_made() { :; }; state_get() { :; }
copy_block() { case "$2" in 'kelso '*) printf '%s\\n' "$2" ;; esac; }
finish`], { encoding: "utf8", env: { ...process.env, ORIGIN: origin, GID: "kelso-gw:" + "a".repeat(52), DIR: "/nonexistent", BR_ETC: "/nonexistent", MODE: "binary", PREFIX: "/nonexistent", TLS: "public", UPGRADE: "1", HOST: "[::1]" } });
    const commands = output.trim().split("\n");
    expect(commands).toHaveLength(2);
    for (const command of commands) {
      const args = execFileSync("bash", ["-O", "failglob", "-c", `set -- ${command}; printf '%s\\n' "$@"`], { encoding: "utf8" }).trim().split("\n");
      expect(args[args.indexOf("--gateway") + 1]).toBe(origin);
    }
  }
});

it("an agent's new key trusts a private CA's gateway by its identity, and any other by its certificate", () => {
  const id = "kelso-gw:" + "a".repeat(52);
  const line = "kelso agent key agt_a --out ~/.config/a --gateway https://kelso.example.org";
  const command = (identity: string | undefined, private_ca: boolean) => keyCommand("https://kelso.example.org", "agt_a", "~/.config/a", identity, { compose: true, private_ca });
  expect(command(id, true)).toBe(`${line} --gateway-identity ${id} --tls-binding-only`);
  expect(command(id, false)).toBe(`${line} --gateway-identity ${id}`);
  expect(command(undefined, true)).toBe(line);
});

it("the import of an agent's login trusts a private CA's gateway by its identity, and any other by its certificate", () => {
  const line = "kelso agent import a.json --out ~/.config/a";
  expect(importCommand("https://kelso.example.org", "a.json", "~/.config/a", { compose: true, private_ca: true })).toBe(`${line} --tls-binding-only`);
  expect(importCommand("https://kelso.example.org", "a.json", "~/.config/a", { compose: true, private_ca: false })).toBe(line);
  expect(importCommand("http://localhost:8080", "a.json", "~/.config/a", { compose: true, private_ca: true })).toBe(line);
  expect(importCommand("https://kelso.example.org", "a.json", "~/.config/a", undefined)).toBe(line);
});
