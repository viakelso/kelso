// The CLI's passkey step through the browser (05 Step-up, hand-off): a command prints <origin>/step-up/<id>; the page
// shows the bound request, checks its hash and deposits the assertion.
import { axe, expect, go, origin, test } from "./fixtures";

const request = { workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", method: "POST", route: "/v1/admin/policies/{version}/activate", params: { version: "3" }, body: null, expected_version: '"v2"' };

async function cliStepUp(page: import("@playwright/test").Page, tamper = false, over: Record<string, unknown> = {}): Promise<string> {
  const r = await page.request.post(`${origin()}/__mock/cli-step-up`, { data: { request, summary: "Activate policy version 3", tamper, ...over }, headers: { "Kelso-Client": "web-admin" } });
  return ((await r.json()) as { challenge_id: string }).challenge_id;
}

test("a CLI step-up is confirmed with the passkey in the browser", async ({ signedIn: page }) => {
  const id = await cliStepUp(page);
  await go(page, `/step-up/${id}`);
  const card = page.getByTestId("step-up-hand-off");
  await expect(card).toContainText("Activate policy version 3");
  await expect(card).toContainText("POST /v1/admin/policies/{version}/activate");
  await expect(card).toContainText("version");
  // What the activation replaces: the mock's active version 2 (ETag "v2", the bound If-Match) and the widening 3.
  const policy = card.getByTestId("step-up-policy");
  await expect(policy).toContainText("Replaces policy version 2 with version 3");
  await expect(policy).toContainText("widens the active policy");
  await expect(policy.getByTestId("step-up-widening-reasons")).toContainText("rule allow-github.search.issues (allow) is new or less restrictive");
  await expect(policy).not.toContainText("changed after the command read it");
  await expect(card).toContainText('Only over"v2"');
  await expect(card.getByTestId("step-up-requester")).toHaveCount(0);
  await axe(page, "step-up hand-off");
  await card.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(page.getByTestId("step-up-done")).toBeVisible();
  await expect(page.getByRole("button", { name: "Deny" })).toHaveCount(0);
  const st = await page.request.get(`${origin()}/__mock/cli-step-up/${id}`);
  expect(((await st.json()) as { deposited: boolean }).deposited).toBe(true);
});

test("a hand-off shows a write-only value as its digest, and the request still matches", async ({ signedIn: page }) => {
  const secret = "s3cr3t-provider-client-secret-7Hq2";
  const idp = { workspace: request.workspace, method: "PUT", route: "/v1/admin/identity-providers/{idp}", params: { idp: "idp_aaaaaaaaaaaaaaaaaaaaaaaaaa" }, body: { issuer: "https://login.example.com", client_id: "kelso", client_secret: secret }, expected_version: null };
  const id = await cliStepUp(page, false, { request: idp, summary: "Change identity provider idp_aaaaaaaaaaaaaaaaaaaaaaaaaa" });
  await go(page, `/step-up/${id}`);
  const card = page.getByTestId("step-up-hand-off");
  await expect(card).toContainText('"client_secret": "sha256:');
  await expect(card).not.toContainText(secret);
  await expect(page.getByText("doesn't match the one the passkey would confirm")).toHaveCount(0);
  await expect(card.getByRole("button", { name: "Confirm with passkey" })).toBeEnabled();
});

test("a hand-off whose request doesn't match its hash can't be confirmed", async ({ signedIn: page }) => {
  const id = await cliStepUp(page, true);
  await go(page, `/step-up/${id}`);
  await expect(page.getByText("doesn't match the one the passkey would confirm")).toBeVisible();
  await expect(page.getByRole("button", { name: "Confirm with passkey" })).toBeDisabled();
});

test("an activation over a version that is no longer active is flagged", async ({ signedIn: page }) => {
  const id = await cliStepUp(page, false, { request: { ...request, expected_version: '"v1"' } });
  await go(page, `/step-up/${id}`);
  await expect(page.getByTestId("step-up-policy")).toContainText("The active policy changed after the command read it");
});

test("a request from a kelso login --admin sign-in is not flagged", async ({ signedIn: page }) => {
  const id = await cliStepUp(page, false, { requested_by: { principal: "usr_eeeeeeeeeeeeeeeeeeeeeeeeee", kind: "user", via: "cli" } });
  await go(page, `/step-up/${id}`);
  await expect(page.getByTestId("step-up-hand-off")).toContainText("CLI admin sign-in, from kelso login --admin or kelso browser setup");
  await expect(page.getByTestId("step-up-requester")).toHaveCount(0);
});

test("a request not from the CLI is flagged, and it can be denied", async ({ signedIn: page, mockLog }) => {
  const id = await cliStepUp(page, false, { requested_by: { principal: "usr_eeeeeeeeeeeeeeeeeeeeeeeeee", kind: "user", via: "web" } });
  await go(page, `/step-up/${id}`);
  await expect(page.getByTestId("step-up-requester")).toBeVisible();
  await page.getByRole("button", { name: "Deny" }).click();
  // The page then shows the denied state, with nothing left to confirm or deny.
  await expect(page.getByTestId("step-up-denied")).toContainText("the command in the terminal stops");
  await expect(page.getByRole("button", { name: "Confirm with passkey" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Deny" })).toHaveCount(0);
  const { log } = await mockLog();
  expect(log.filter((e) => e.method === "POST" && e.path === `/v1/auth/step-up/${id}/deny` && e.status === 204)).toHaveLength(1);
  const st = await page.request.get(`${origin()}/__mock/cli-step-up/${id}`);
  expect((await st.json()) as { deposited: boolean; denied: boolean }).toEqual({ deposited: false, denied: true });
  // The link has nothing to confirm any more.
  await go(page, "/");
  await go(page, `/step-up/${id}`);
  await expect(page.getByTestId("step-up-missing")).toBeVisible();
});

test("a long body is shown in full", async ({ signedIn: page }) => {
  const tail = "END-OF-BODY";
  const body = { note: "x".repeat(6000) + tail };
  const id = await cliStepUp(page, false, { request: { workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", method: "POST", route: "/v1/admin/broker-groups/{group}/join-tokens", params: { group: "bgr_homehomehomehomehomehome" }, body, expected_version: null } });
  await go(page, `/step-up/${id}`);
  await expect(page.getByTestId("step-up-hand-off")).toContainText(tail);
  await expect(page.getByTestId("step-up-policy")).toHaveCount(0);
});

test("a body's lines break as lines, not as escapes", async ({ signedIn: page }) => {
  const id = await cliStepUp(page, false, { request: { workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", method: "POST", route: "/v1/admin/connections/{connection}/oauth", params: { connection: "con_x" }, body: { slot: "mcp", note: "a\nb" }, expected_version: null } });
  await go(page, `/step-up/${id}`);
  const shown = page.getByTestId("step-up-body");
  await expect(shown).toContainText('"slot": "mcp"');
  await expect(shown).not.toContainText("u{000A}");
  expect(await shown.innerText()).toContain('{\n  "slot": "mcp"');
  // A newline inside a value stays JSON's escape, its backslash shown once: only a backslash that could read as an
  // escape (before a backslash, u{ or x{) is doubled.
  await expect(shown).toContainText('"a\\nb"');
  await expect(shown).not.toContainText('"a\\\\nb"');
});

test("every line of what a change loosens is shown in full", async ({ signedIn: page }) => {
  const lines = Array.from({ length: 30 }, (_, i) => `- permissions for conn-${String(i).padStart(2, "0")}: the override of ${"x".repeat(90)}.op-${i} is looser`);
  const summary = ["Change what agents may do", "This loosens what agents may do:", ...lines].join("\n");
  const id = await cliStepUp(page, false, {
    summary,
    request: { workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", method: "PUT", route: "/v1/admin/permissions", params: {}, body: { shortcut: "full-access" }, expected_version: '"v2"' },
  });
  await go(page, `/step-up/${id}`);
  const card = page.getByTestId("step-up-hand-off");
  await expect(card.getByRole("heading", { name: "Change what agents may do", exact: true })).toBeVisible();
  const details = card.getByTestId("step-up-details");
  await expect(details.getByRole("listitem")).toHaveCount(31);
  for (const l of lines) await expect(details).toContainText(l);
  await axe(page, "step-up details");
});

test("a confirmed or unknown hand-off says why there is nothing to confirm", async ({ signedIn: page }) => {
  await go(page, "/step-up/cch_aaaaaaaaaaaaaaaaaaaaaaaaaa");
  await expect(page.getByTestId("step-up-missing")).toContainText("confirmed or denied already, it expired, or another user's command opened it");
});
