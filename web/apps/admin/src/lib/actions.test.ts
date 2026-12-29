import { describe, expect, it } from "vitest";

import { matchesPattern, opTitle, serviceName, serviceOf, titlesOf, withinCeiling } from "./actions";

describe("plain action names", () => {
  it("takes the catalog's title, else makes one from the id, verb first", () => {
    const titles = titlesOf([{ broker_group: "g", connector: "github", versions: ["1.0.0"], ops: [{ id: "github.pull.merge", title: "Merge a pull request", kind: "write", risk: 4, critical: true, categories: ["high_risk"] }] }]);
    expect(opTitle("github.pull.merge@1", titles)).toBe("Merge a pull request");
    expect(opTitle("github.pull.merge@1")).toBe("Merge pull request");
    expect(opTitle("github.issue.comment")).toBe("Comment on issue");
    expect(opTitle("github.repo.delete_branch@1")).toBe("Delete branch");
    expect(opTitle("slack.chat.post@1")).toBe("Post in chat");
    expect(opTitle("odd")).toBe("odd");
  });
  it("names services", () => {
    expect(serviceName(serviceOf("github.pull.merge"))).toBe("GitHub");
    expect(serviceName("acme")).toBe("acme");
    // One Atlassian connection serves Jira and Confluence: the service is atlassian, the product its op's surface.
    expect(serviceName(serviceOf("atlassian.confluence.page.update"))).toBe("Atlassian");
    expect(serviceName("jira")).toBe("jira");
  });
  it("lets an op through the ceiling by access and pattern", () => {
    expect(matchesPattern("github.issue.close", "github.issue.*")).toBe(true);
    expect(matchesPattern("github.issues.list", "github.issue.*")).toBe(false);
    expect(matchesPattern("github.pull.merge", "*")).toBe(true);
    expect(withinCeiling({ id: "github.issue.close", kind: "write" }, { access: "read", ops: ["*"] })).toBe(false);
    expect(withinCeiling({ id: "github.issue.list", kind: "read" }, { access: "read", ops: ["github.issue.*"] })).toBe(true);
    expect(withinCeiling({ id: "github.pull.list", kind: "read" }, { access: "read_write", ops: ["github.issue.*"] })).toBe(false);
  });
});
