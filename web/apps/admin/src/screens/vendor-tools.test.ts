import { type Schemas } from "@kelso/sdk-ts";
import { expect, it } from "vitest";

import { missingServers } from "./vendor-tools";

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
