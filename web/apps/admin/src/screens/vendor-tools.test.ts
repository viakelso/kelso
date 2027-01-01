import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { expect, it } from "vitest";

import { missingServers, toolsNeedCredential } from "./vendor-tools";

// The page offers to pin "all" tools: a server whose tools aren't in the list has to be named, with why.
it("names the servers whose tools are missing", () => {
  const list = {
    connection: "con_1", complete: false, tools: [],
    servers: [
      { id: "mail", url: "https://mail.example.com/mcp" },
      { id: "files", url: "https://files.example.com/mcp", error: "transient", reason: "timeout" },
      { id: "docs", url: "https://docs.example.com/mcp", error: "source_forbidden" },
    ],
  } satisfies Schemas["MCPToolList"];
  const why = { timeout: "no answer in time", too_large: "too large" };
  expect(missingServers(list, why)).toEqual(["files (no answer in time)", "docs (source_forbidden)"]);
  expect(missingServers(undefined, why)).toEqual([]);
});

// Only the expected empty credential of a connection with no account becomes setup guidance.
it("keeps existing-account and unrelated tool failures as errors", () => {
  const problem = { type: "about:blank", title: "Broker refused", code: "broker_refused", status: 403, refusal: "credential_missing" } as const;
  expect(toolsNeedCredential({}, new ApiError(403, problem))).toBe(true);
  expect(toolsNeedCredential({ account_id: "1" }, new ApiError(403, problem))).toBe(false);
  expect(toolsNeedCredential({}, new ApiError(403, { ...problem, refusal: "ceiling_denied" }))).toBe(false);
  expect(toolsNeedCredential({}, new ApiError(503, { ...problem, code: "broker_unavailable" }))).toBe(false);
  expect(toolsNeedCredential({}, new Error("Unavailable"))).toBe(false);
  expect(toolsNeedCredential({}, undefined)).toBe(false);
});
