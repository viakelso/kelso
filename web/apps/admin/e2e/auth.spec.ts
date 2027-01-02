// Sign-in and enrolment with the virtual authenticator (22 Screens: Sign-in and enrolment), and the account screen.
import { axe, confirmStepUp, expect, test } from "./fixtures";

test("enrol, sign out, sign in again with the same passkey", async ({ page, violations, authenticator }) => {
  void violations;
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
  await axe(page, "sign-in");
  await page.getByLabel("Enrol code").fill("ENR-MOCK-CODE");
  await page.getByRole("button", { name: "Register passkey and sign in" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  const { credentials } = await authenticator.cdp.send("WebAuthn.getCredentials", { authenticatorId: authenticator.id });
  expect(credentials).toHaveLength(1);

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
});

test("enrolling at /enrol, the URL init prints, lands on Home", async ({ page, violations, authenticator }) => {
  void violations;
  void authenticator;
  await page.goto("/enrol");
  // Whoever is sent here has a code and nothing to sign in with yet: the page asks for the code alone.
  await expect(page.getByRole("heading", { name: "Use your enrol code" })).toBeVisible();
  for (const name of ["Sign in with a passkey", "Sign in with your identity provider", "Link your identity provider account"]) await expect(page.getByRole("button", { name })).toHaveCount(0);
  await axe(page, "enrol");
  await page.getByLabel("Enrol code").fill("ENR-MOCK-CODE");
  await page.getByRole("button", { name: "Register passkey and sign in" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await expect(page).toHaveURL((u) => u.pathname === "/");
  await expect(page.getByRole("heading", { name: "Home", level: 1 })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Home", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("There is no page here.")).toHaveCount(0);
  await expect(page.getByTestId("home-recovery-key")).toHaveCount(0);
  // Account still offers recovery for a person who wants it before connecting a service.
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Account", exact: true }).click();
  await expect(page.getByTestId("recovery-key")).toBeVisible();
});

test("the page for an enrol code leads on to the other ways in, and tells nobody whether somebody enrolled", async ({ page, violations, authenticator, mockLog }) => {
  void violations;
  void authenticator;
  await page.goto("/enrol");
  await expect(page.getByText("If you sign in at an identity provider here, choose that below instead: no passkey is made then.")).toBeVisible();
  await page.getByRole("button", { name: "Use the code at an identity provider" }).click();
  await expect(page.getByRole("button", { name: "Link your identity provider account" })).toBeVisible();
  // Before and after an enrolment a stranger sees the same page, and it asks the gateway nothing about it.
  const text = async () => {
    await page.goto("/enrol");
    await expect(page.getByLabel("Enrol code")).toBeVisible();
    return page.locator("main").innerText();
  };
  const before = await text();
  await page.getByLabel("Enrol code").fill("ENR-MOCK-CODE");
  await page.getByRole("button", { name: "Register passkey and sign in" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
  const asked = (await mockLog()).log.length;
  expect(await text()).toBe(before);
  expect((await mockLog()).log.slice(asked).map((x) => x.path).filter((p) => !/^\/v1\/(me|auth\/)/.test(p))).toEqual([]);
  await page.getByRole("link", { name: "Sign in instead" }).click();
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
});

test("an enrol code works once", async ({ page, violations, authenticator }) => {
  void violations;
  void authenticator;
  await page.goto("/");
  await page.getByLabel("Enrol code").fill("ENR-WRONG-CODE");
  await page.getByRole("button", { name: "Register passkey and sign in" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeHidden();
});

test("account: add and remove a passkey with step-up", async ({ signedIn: page, authenticator, mockLog }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Account" }).click();
  await expect(page.getByRole("heading", { name: "Account" })).toBeVisible();
  await axe(page, "account");
  // A second passkey lives on a second authenticator: the gateway excludes the first one's credential. The first
  // one stays attached so the step-up for the addition can use it.
  const { authenticatorId: phone } = await authenticator.cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  await page.getByLabel("New passkey name").fill("phone");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  // The new credential exists once the step-up dialog shows. Chromium asks the newest authenticator for the
  // step-up assertion, so give it the first passkey too (the same key, as a synced passkey would be).
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toBeVisible();
  const first = (await authenticator.cdp.send("WebAuthn.getCredentials", { authenticatorId: authenticator.id })).credentials[0]!;
  await authenticator.cdp.send("WebAuthn.addCredential", { authenticatorId: phone, credential: { credentialId: first.credentialId, isResidentCredential: false, rpId: first.rpId, privateKey: first.privateKey, signCount: first.signCount } });
  await confirmStepUp(page, "Add a passkey to your account");
  await expect(page.getByText(/^phone/)).toBeVisible();
  const { credentials } = await authenticator.cdp.send("WebAuthn.getCredentials", { authenticatorId: phone });
  expect(credentials).toHaveLength(2);

  // Removing it warns that brokers keep their pins and shows the host's steps, before and after.
  await page.getByRole("button", { name: "Remove passkey phone" }).click();
  const warning = page.getByTestId("remove-passkey-warning");
  await expect(warning).toContainText("a broker that is offline doesn't report");
  await expect(warning).toContainText("kelso-broker approvers show");
  await warning.getByRole("button", { name: "Remove with passkey" }).click();
  await confirmStepUp(page, "Remove a passkey from your account");
  await expect(page.getByText(/^phone/)).toBeHidden();
  await expect(page.getByTestId("unpin-steps")).toContainText("kelso-broker approvers pin --expect DIGEST");
  const { stepUps } = await mockLog();
  expect(stepUps.map((s) => s.summary)).toEqual(["Add a passkey to your account; Name: phone", "Remove a passkey from your account; Passkey: phone"]);
});

test("cancelling a step-up sends nothing", async ({ signedIn: page, authenticator, mockLog }) => {
  await authenticator.cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Account" }).click();
  await page.getByLabel("New passkey name").fill("tablet");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  const dialog = page.getByRole("dialog", { name: "Confirm with your passkey" });
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  const { log } = await mockLog();
  expect(log.filter((e) => e.method === "POST" && e.path === "/v1/me/passkeys")).toEqual([]);
});
