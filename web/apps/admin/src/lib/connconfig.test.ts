import { describe, expect, it } from "vitest";

import { type ConfigField, configBody, fenceFields, fillFence, matchWellKnown, needed, valueValid, wellKnown } from "./connconfig";

const hostPattern = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+";
const jira: ConfigField[] = [{ name: "host", pattern: hostPattern, well_known: ["*.atlassian.net"] }];
const fence = ["https://{config.host}/rest/api/2/"];

describe("connection config", () => {
  it("fills the fence with the typed values", () => {
    expect(fillFence(fence, { host: "jira.example.com" })).toEqual(["https://jira.example.com/rest/api/2/"]);
    expect(fillFence(fence, {})).toEqual(["https://<host>/rest/api/2/"]);
    expect(fenceFields([...fence, "https://{config.host}:{config.port}/"])).toEqual(["host", "port"]);
  });

  it("matches well-known patterns as pkg/manifest does", () => {
    expect(matchWellKnown("*.atlassian.net", "acme.atlassian.net")).toBe(true);
    expect(matchWellKnown("*.atlassian.net", "a.b.atlassian.net")).toBe(false);
    expect(matchWellKnown("*.atlassian.net", "atlassian.net")).toBe(false);
    expect(matchWellKnown("*.atlassian.net", "evilatlassian.net")).toBe(false);
    expect(matchWellKnown("gitlab.com", "gitlab.com")).toBe(true);
    expect(matchWellKnown("gitlab.com", "x.gitlab.com")).toBe(false);
  });

  it("tells a provider's site from a self-hosted one", () => {
    expect(wellKnown(jira, fence, { host: "acme.atlassian.net" })).toBe(true);
    expect(wellKnown(jira, fence, { host: "jira.example.com" })).toBe(false);
    expect(wellKnown(jira, fence, { host: "" })).toBe(false);
    expect(wellKnown([{ name: "host", pattern: hostPattern }], fence, { host: "acme.atlassian.net" })).toBe(false);
    expect(wellKnown(jira, [], { host: "acme.atlassian.net" })).toBe(false);
  });

  it("checks values against the whole pattern", () => {
    expect(valueValid(jira[0]!, "jira.example.com")).toBe(true);
    expect(valueValid(jira[0]!, "Jira.example.com")).toBe(false);
    expect(valueValid(jira[0]!, "jira.example.com/x")).toBe(false);
    expect(valueValid(jira[0]!, "")).toBe(false);
    expect(valueValid({ name: "x" }, "anything")).toBe(true);
  });

  // A mail-shaped connector: a required host, a port with a default, an optional submission host, a count setting.
  const mail: ConfigField[] = [
    { name: "imap_host", pattern: hostPattern },
    { name: "imap_port", pattern: "^[1-9][0-9]{0,4}$", default: "993" },
    { name: "smtp_host", pattern: hostPattern, optional: true },
    { name: "smtp_port", pattern: "^[1-9][0-9]{0,4}$", default: "465" },
    { name: "max_items", pattern: "^[1-9][0-9]*$", default: "100" },
  ];
  const mailFence = ["imap://{config.imap_host}:{config.imap_port}", "submission://{config.smtp_host}:{config.smtp_port}"];

  it("fills defaults and leaves out an empty optional field's entry", () => {
    expect(fillFence(mailFence, { imap_host: "imap.example.com" }, mail)).toEqual(["imap://imap.example.com:993"]);
    expect(fillFence(mailFence, { imap_host: "imap.example.com", smtp_host: "smtp.example.com", smtp_port: "587" }, mail)).toEqual([
      "imap://imap.example.com:993",
      "submission://smtp.example.com:587",
    ]);
    expect(fillFence(mailFence, {}, mail)).toEqual(["imap://<imap_host>:993"]);
  });

  it("lets a field with a default or an optional one stay empty, and sends only what was filled in", () => {
    expect(mail.map(needed)).toEqual([true, false, false, false, false]);
    expect(valueValid(mail[0]!, "")).toBe(false);
    expect(valueValid(mail[1]!, "")).toBe(true);
    expect(valueValid(mail[2]!, "")).toBe(true);
    expect(valueValid(mail[4]!, "")).toBe(true);
    expect(valueValid(mail[4]!, "0")).toBe(false);
    expect(valueValid(mail[4]!, "-5")).toBe(false);
    expect(valueValid(mail[4]!, "100000000")).toBe(true);
    expect(configBody({ imap_host: "imap.example.com", imap_port: "", smtp_host: "", max_items: "500" })).toEqual({ imap_host: "imap.example.com", max_items: "500" });
  });
});
