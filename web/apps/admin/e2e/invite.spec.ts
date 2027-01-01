// The invite page (29 Invitations): the token in the URL fragment, what the invite offers, and the three
// ways to join: an existing account with its passkey, a new account with its first passkey, and a new
// account through the workspace's identity provider. Against the mock with the production CSP and Trusted Types, at
// phone and desktop width, with zero violations and axe clean.
import { axe, enrol, expect, origin, test } from "./fixtures";

const control = (page: import("@playwright/test").Page, b: Record<string, unknown>) => page.request.post(`${origin()}/__mock/team`, { data: b, headers: { "Kelso-Client": "web-admin" } });
const invite = async (page: import("@playwright/test").Page, role = "member", extra: Record<string, unknown> = {}) => {
  const r = await control(page, { invite: role, ...extra });
  return ((await r.json()) as { token: string }).token;
};
const noTokenInPaths = async (page: import("@playwright/test").Page, token: string) => {
  const { log } = (await (await page.request.get(`${origin()}/__mock/log`)).json()) as { log: { path: string }[] };
  expect(log.some((x) => x.path.includes(token))).toBe(false);
  // Nor kept in the browser: the page holds it in memory only.
  const stored = await page.evaluate(() => {
    const all = (st: Storage) => Array.from({ length: st.length }, (_, i) => `${st.key(i)}=${st.getItem(st.key(i)!)}`).join("\n");
    return all(localStorage) + "\n" + all(sessionStorage);
  });
  expect(stored).not.toContain(token);
};

test("a new account joins with its first passkey", async ({ page, violations, authenticator }) => {
  void violations;
  void authenticator;
  await page.goto("/");
  await expect(page.getByLabel("Enrol code")).toBeVisible();
  const token = await invite(page, "approver");
  await page.goto(`/invite#${token}`);
  const offer = page.getByTestId("invite-offer");
  await expect(offer).toContainText("Mock workspace");
  await expect(offer).toContainText("approver");
  await expect(page.getByTestId("invite-bearer")).toContainText("Anyone with this link");
  await expect(page.getByTestId("invite-localhost")).toContainText("only this computer reaches");
  await axe(page, "invite page");
  await page.getByRole("radio", { name: /I'm new here/ }).check();
  await page.getByLabel("Your name").fill("Nia New");
  await page.getByRole("button", { name: "Join with a new passkey" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  // The fragment is gone from the address bar once used.
  expect(page.url()).not.toContain(token);
  await page.goto("/team");
  await expect(page.getByTestId("my-membership")).toContainText("Nia New");
  await expect(page.getByTestId("my-membership")).toContainText("approver");
  await noTokenInPaths(page, token);
});

test("an existing account joins with one of its passkeys", async ({ page, violations, authenticator }) => {
  void violations;
  void authenticator;
  await page.goto("/");
  await enrol(page);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByLabel("Enrol code")).toBeVisible();
  const token = await invite(page);
  await page.goto(`/invite#${token}`);
  await page.getByRole("radio", { name: /I have a kelso account/ }).check();
  await axe(page, "invite page, existing account");
  await page.getByRole("button", { name: "Join with my passkey" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  const { log } = (await (await page.request.get(`${origin()}/__mock/log`)).json()) as { log: { method: string; path: string; status: number }[] };
  expect(log.filter((x) => x.method === "POST" && x.path === "/v1/invites/accept").map((x) => x.status)).toEqual([200]);
  await noTokenInPaths(page, token);
});

test("a new account joins through the identity provider; a provider-only workspace offers no passkey way", async ({ page, violations, authenticator }) => {
  void violations;
  void authenticator;
  await page.goto("/");
  await expect(page.getByLabel("Enrol code")).toBeVisible();
  const token = await invite(page, "member", { idpRequired: true });
  await page.goto(`/invite#${token}`);
  await expect(page.getByTestId("invite-offer")).toContainText("identity provider");
  await expect(page.getByRole("radio")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /passkey/ })).toHaveCount(0);
  await axe(page, "invite page, provider only");
  await page.getByLabel("Your name").fill("Pat Provider");
  await page.getByRole("button", { name: "Continue at your identity provider" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await page.goto("/team");
  await expect(page.getByTestId("my-membership")).toContainText("Pat Provider");
  const { log } = (await (await page.request.get(`${origin()}/__mock/log`)).json()) as { log: { method: string; path: string; requestBody: string }[] };
  const begin = log.find((x) => x.method === "POST" && x.path === "/v1/auth/upstream/begin");
  expect(JSON.parse(begin!.requestBody)).toMatchObject({ purpose: "link", invite: token, display_name: "Pat Provider" });
  await noTokenInPaths(page, token);
});

test("a used, revoked or unknown invite says it can't be used, and a missing token says where to get one", async ({ page, violations }) => {
  void violations;
  await page.goto("/");
  await expect(page.getByLabel("Enrol code")).toBeVisible();
  await page.goto(`/invite#kelso_inv_inv_aaaaaaaaaaaaaaaaaaaaaaaaaa_${"A".repeat(43)}`);
  await expect(page.getByRole("alert")).toContainText("can't be used");
  await axe(page, "invalid invite");
  await page.goto("/invite");
  await expect(page.getByText("This page needs the whole invite link")).toBeVisible();
});

test("a signed-in visitor is told to sign out first, and can't join over their session", async ({ signedIn: page }) => {
  const token = await invite(page, "member");
  await page.goto(`/invite#${token}`);
  await expect(page.getByTestId("invite-offer")).toContainText("Mock workspace");
  await expect(page.getByText("sign out first")).toBeVisible();
  await expect(page.getByRole("button", { name: /^Join|^Continue/ })).toBeDisabled();
  await noTokenInPaths(page, token);
});
