// Content and team approvals (08 Withheld-content release, Team mode): release requests in the inbox with
// the original masked by the approver's profile, quorum progress, the read-only data rules, and the member-scoped
// audit. Against the mock with the production CSP and Trusted Types, at phone and desktop width, axe clean.
import { axe, expect, go, origin, test } from "./fixtures";

const control = (page: import("@playwright/test").Page, b: Record<string, unknown>) => page.request.post(`${origin()}/__mock/team`, { data: b, headers: { "Kelso-Client": "web-admin" } });
const release = "apr_releasereleasereleaserelea";
const quorum = "apr_quorumquorumquorumquorumqu";

test("a release request shows the value masked by the approver's profile, and is approved on its own", async ({ signedIn: page }) => {
  await control(page, { approvals: true });
  await go(page, "/approvals");
  const row = page.getByTestId(`approval-${release}`);
  await expect(row).toContainText("Release a withheld value");
  await expect(row).toContainText("a content release");
  await axe(page, "inbox with a release");
  await row.getByRole("link", { name: "Review and approve" }).click();
  const card = page.getByTestId("release");
  await expect(card).toContainText("masked by your own profile");
  await expect(card).toContainText("DE89 •••• •••• •••• •••• 00");
  await expect(card).toContainText("once");
  await axe(page, "release approval");
  await page.getByRole("button", { name: "Approve with passkey" }).scrollIntoViewIfNeeded();
  await expect(page.getByRole("button", { name: "Approve with passkey" })).toBeEnabled();
  await page.getByRole("button", { name: "Approve with passkey" }).click();
  await expect(page.getByTestId("approval").getByText("approved").or(page.getByTestId("approval").getByText("executed")).first()).toBeVisible();
});

test("an approval that needs two people shows its progress, in the list and on its page", async ({ signedIn: page }) => {
  await control(page, { approvals: true });
  await go(page, "/approvals");
  const row = page.getByTestId(`approval-${quorum}`);
  await expect(row.getByTestId("quorum")).toHaveText(/1 of 2 approvals/);
  await go(page, `/approvals/${quorum}`);
  await expect(page.getByTestId("quorum")).toHaveText(/1 of 2 approvals/);
  await expect(page.getByTestId("pending-reason")).toContainText("more approvals");
  await axe(page, "quorum approval");
});

test("the content page lists release requests; data rules and locks are read-only", async ({ signedIn: page }) => {
  await control(page, { approvals: true, dataRules: true });
  // Reached from the inbox, where the release requests wait.
  await go(page, "/approvals");
  await page.getByRole("link", { name: "Withheld content" }).click();
  await expect(page).toHaveURL(/\/content$/);
  await expect(page.getByRole("heading", { name: "Withheld content" })).toBeVisible();
  await expect(page.getByTestId("release-request")).toHaveCount(1);
  await axe(page, "content");
  await page.getByRole("link", { name: "Data rules" }).click();
  const rules = page.getByTestId("data-rule");
  await expect(rules).toHaveCount(2);
  await expect(rules.first()).toContainText("drop-newsletters");
  await expect(page.getByTestId("data-lock")).toContainText("otp");
  await expect(page.getByRole("button", { name: /Save|Add|Remove|Delete/ })).toHaveCount(0);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await axe(page, "data rules");
});

test("an admin sees a member's personal-connection entries as metadata only", async ({ signedIn: page }) => {
  await page.request.post(`${origin()}/__mock/audit`, {
    data: { entries: [{ kind: "call", entry: { event: "op.called", connection: "con_bobmailbobmailbobmailbobma", op: "google.message.list@1", outcome: "ok", redacted: true } }] },
    headers: { "Kelso-Client": "web-admin" },
  });
  await go(page, "/audit");
  await expect(page.getByTestId("audit-scope")).toContainText("metadata only");
  const entry = page.getByTestId("audit-entries").locator("li").filter({ hasText: "op.called" });
  await expect(entry.getByTestId("redacted")).toContainText("Metadata only");
  await axe(page, "audit with a redacted entry");
});
