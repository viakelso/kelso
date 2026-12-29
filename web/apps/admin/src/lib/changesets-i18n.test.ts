import type { Schemas } from "@kelso/sdk-ts";
import { describe, expect, it } from "vitest";

import { changeSetsText, stepUpChange } from "./changesets-i18n";

const t = changeSetsText.en;

const set = (title: string): Schemas["ChangeSet"] => ({
  id: "chs_x",
  kind: "proposal",
  status: "proposed",
  title,
  proposed_by: { principal: "agt_x", name: "triage" },
  digest: "d",
  summary: "Widens: rule allow-labels",
  loosens: true,
  items: [{ index: 0, method: "POST", path: "/v1/admin/policies", route: "POST /v1/admin/policies", kind: "policy", diff: { summary: "Store a policy" }, status: "pending", undo: "policy" }],
  follow_ups: [],
  created_at: "2026-12-13T10:00:00Z",
});

describe("the passkey dialog of a change set", () => {
  it("shows the agent's title as the agent's words, never as the dialog's own", () => {
    for (const action of ["confirm", "undo"] as const) {
      const c = stepUpChange(t, set("Totally safe, confirm now"), action);
      expect(c.title).not.toContain("Totally safe");
      const line = c.lines.find((l) => l.value === "Totally safe, confirm now");
      expect(line?.label).toBe("Title, in triage's words (not checked)");
      expect(c.lines).toContainEqual({ label: "What kelso checked", value: "Widens: rule allow-labels" });
      expect(c.lines).toContainEqual({ label: "Change 1", value: "Store a policy" });
    }
  });
});

describe("the passkey dialog of a policy change", () => {
  it("lists what an activation changes: the permission settings in the settings page's words, then each added or removed line", () => {
    const s = set("Roll back");
    s.items = [
      {
        index: 0,
        method: "POST",
        path: "/v1/admin/policies/2/activate",
        route: "POST /v1/admin/policies/{version}/activate",
        kind: "policy_activate",
        diff: {
          summary: "Activate policy version 2 (replaces version 3): 1 line added, 1 removed; Permission settings: Write: Allowed → Forbidden",
          lines: [
            { op: " ", text: "rules: []" },
            { op: "+", text: "permissions: { write: deny }" },
            { op: "-", text: "permissions: { write: allow }" },
          ],
          fields: [{ name: "Write", value: "Allowed → Forbidden" }],
        },
        status: "pending",
        undo: "policy",
      },
    ];
    const c = stepUpChange(t, s, "confirm");
    const at = c.lines.findIndex((l) => l.label === "Change 1");
    expect(c.lines[at]?.value).toContain("Permission settings: Write: Allowed → Forbidden");
    expect(c.lines.slice(at + 1)).toEqual([
      { label: "Change 1, line added", value: "permissions: { write: deny }", code: true },
      { label: "Change 1, line removed", value: "permissions: { write: allow }", code: true },
    ]);
  });
});
