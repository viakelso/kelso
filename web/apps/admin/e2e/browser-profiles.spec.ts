import { axe, confirmStepUp, expect, go, origin, test } from "./fixtures";

test("make a profile with one worker, manage it and see unconfirmed deletion", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections");
  await page.getByRole("link", { name: "Website", exact: true }).click();
  await page.getByLabel("Name", { exact: true }).fill("shop");
  await expect(page.getByText("Worker: home")).toBeVisible();
  await expect(page.getByText(/Sign-ins stay on that machine/)).toBeVisible();
  await axe(page, "new browser profile");
  await page.getByRole("button", { name: "Connect website", exact: true }).click();
  await confirmStepUp(page, "Create a browser profile");
  await expect(page.getByRole("heading", { level: 1, name: "shop" })).toBeVisible();
  await expect(page.getByText(/kelso browser open shop --purpose browse -- npx @playwright\/mcp/)).toBeVisible();
  let log = await mockLog();
  const made = log.log.find((r) => r.method === "POST" && r.path === "/v1/browser-profiles" && r.status === 201);
  expect(JSON.parse(made!.requestBody)).toEqual({ label: "shop", shared: false, worker: "brh_homehomehomehomehomehomeho" });
  expect(JSON.parse(made!.responseBody).hosts).toEqual(["*"]);
  const touches = log.stepUps.length;
  await page.getByRole("button", { name: "Pause", exact: true }).click();
  await expect(page.getByRole("button", { name: "Resume", exact: true })).toBeVisible();
  expect((await mockLog()).stepUps).toHaveLength(touches);
  await page.getByRole("button", { name: "Resume", exact: true }).click();
  await confirmStepUp(page, "Change browser profile");
  await expect(page.getByRole("button", { name: "Pause", exact: true })).toBeVisible();
  await page.getByLabel("Name", { exact: true }).fill("store");
  await page.getByRole("button", { name: "Rename", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "store" })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await axe(page, "browser profile on a phone");
  await page.getByRole("button", { name: "Delete profile", exact: true }).click();
  await expect(page.getByTestId("step-up-review")).toContainText("This cannot be undone");
  await expect(page.getByTestId("step-up-review")).toContainText("Cookies and site storage");
  log = await mockLog();
  expect(log.log.filter((r) => r.method === "DELETE" && r.path.startsWith("/v1/browser-profiles/"))).toHaveLength(0);
  await confirmStepUp(page, "Delete browser profile");
  await expect(page.getByRole("status").filter({ hasText: "Data deletion is unconfirmed" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry data deletion", exact: true })).toBeVisible();
});

test("an ordinary name becomes a usable one that shows before the passkey, when making and when renaming", async ({ signedIn: page, mockLog }) => {
  await go(page, "/browser-profiles");
  const name = page.getByLabel("Name", { exact: true });
  await expect(page.getByText("Lowercase letters, digits and hyphens, at most 63, for example my-shop.")).toBeVisible();
  await name.fill("магазин");
  await expect(page.getByText("This name has no letter or digit that can be used.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Create profile", exact: true })).toBeDisabled();
  await name.fill("my shop");
  await expect(page.getByText("It will be called my-shop.")).toBeVisible();
  await page.getByRole("button", { name: "Create profile", exact: true }).click();
  await expect(page.getByTestId("step-up-review")).toContainText("my-shop");
  await confirmStepUp(page, "Create a browser profile");
  await expect(page.getByRole("heading", { level: 1, name: "my-shop" })).toBeVisible();
  await name.fill("My-Shop");
  await expect(page.getByRole("button", { name: "Rename", exact: true })).toBeDisabled();
  await name.fill("Shop");
  await expect(page.getByText("It will be called shop.")).toBeVisible();
  await page.getByRole("button", { name: "Rename", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "shop", exact: true })).toBeVisible();
  expect((await mockLog()).log.filter((r) => r.path.startsWith("/v1/browser-profiles") && r.status >= 400)).toHaveLength(0);
});

test("the list and the profile's page say when its worker is paused", async ({ signedIn: page }) => {
  const profile = { scope: "personal", worker_name: "home", status: "active", hosts: ["*"], can_manage: true, can_release: true, deletion_failed: false, uncertain: [] };
  await page.request.post("/__mock/browser-profiles", { data: { items: [
    { ...profile, id: "con_shopshopshopshopshopshopsh", label: "shop", worker: "brh_homehomehomehomehomehomeho" },
    { ...profile, id: "con_bankbankbankbankbankbankba", label: "bank", worker: "brh_officeofficeofficeofficeof" },
  ], hosts: [
    { id: "brh_homehomehomehomehomehomeho", name: "home", scope: "shared", status: "paused", last_connection: 3, created_at: "2027-01-01T00:00:00Z" },
    { id: "brh_officeofficeofficeofficeof", name: "office", scope: "shared", status: "active", last_connection: 3, created_at: "2027-01-01T00:00:00Z" },
  ] } });
  await go(page, "/browser-profiles");
  await expect(page.getByRole("listitem").filter({ hasText: "shop" })).toHaveText("shop · Its worker is paused");
  await expect(page.getByRole("listitem").filter({ hasText: "bank" })).toHaveText("bank · Ready to use");
  await page.getByRole("link", { name: "shop", exact: true }).click();
  await expect(page.getByText(/Yours|A personal profile/)).toContainText("Its worker is paused. Runs on home.");
  await expect(page.getByText(/Ready to use/)).toHaveCount(0);
  await expect(page.getByText(/until the worker is resumed on Browser profiles/)).toBeVisible();
  const start = page.getByRole("button", { name: "Start sign-in", exact: true });
  await expect(start).toBeDisabled();
  await expect(start).toHaveAccessibleDescription("Its worker is paused.");
  await go(page, "/browser-profiles/con_bankbankbankbankbankbankba");
  await expect(page.getByText(/Ready to use/)).toBeVisible();
});

test("a profile whose worker was withdrawn needs a new one, and one whose worker waits says so", async ({ signedIn: page }) => {
  const id = "con_shopshopshopshopshopshopsh", host = { id: "brh_homehomehomehomehomehomeho", name: "home", scope: "shared", last_connection: 3, created_at: "2027-01-01T00:00:00Z" };
  for (const [status, state] of [["removed", "Its worker was withdrawn"], ["gone", "Its worker was withdrawn"], ["pending", "Its worker waits for approval"]] as const) {
    await page.request.post("/__mock/browser-profiles", { data: { items: [{ id, label: "shop", scope: "personal", worker: host.id, worker_name: "home", status: "active", hosts: ["*"], can_manage: true, can_release: true, deletion_failed: false, uncertain: [] }], hosts: [{ ...host, status }] } });
    await go(page, "/");
    await go(page, `/browser-profiles/${id}`);
    await expect(page.getByText(/Runs on home/)).toContainText(state);
    await expect(page.getByText(/Make a new one on an active worker/)).toHaveCount(status === "pending" ? 0 : 1);
    await expect(page.getByText(/browser setup/)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Start sign-in", exact: true })).toBeDisabled();
  }
});

test("an absent worker names the setup that exists and makes nothing", async ({ signedIn: page, mockLog }) => {
  await page.request.post("/__mock/browser-profiles", { data: { workers: [] } });
  await go(page, "/browser-profiles");
  await expect(page.locator("[data-command]")).toContainText(/^kelso browser setup --gateway https?:\/\/\S+ --gateway-identity kelso-gw:[a-z2-7]{52}/);
  await page.getByLabel("Name", { exact: true }).fill("shop");
  await expect(page.getByRole("button", { name: "Create profile", exact: true })).toBeDisabled();
  expect((await mockLog()).stepUps).toHaveLength(0);
});

test("an uncertain provider browser requires the shown run and a warning before release", async ({ signedIn: page, mockLog }) => {
  const id = "con_uncertainuncertainuncertai";
  await page.request.post("/__mock/browser-profiles", { data: { items: [{ id, label: "shop", scope: "personal", worker: "", worker_name: "", status: "active", hosts: [], can_manage: true, can_release: true, deletion_failed: false, uncertain: [{ run: "run_one", since: "2027-01-01T00:00:00Z", reason: "provider did not answer" }] }] } });
  await go(page, `/browser-profiles/${id}`);
  await page.getByRole("button", { name: "Release uncertain browser", exact: true }).click();
  await expect(page.getByTestId("step-up-review")).toContainText("Two browsers can overwrite or mix");
  expect((await mockLog()).log.some((r) => r.path.endsWith("/release"))).toBe(false);
  await confirmStepUp(page, "Release uncertain browser profile");
  await expect(page.getByText(/Already released by/)).toBeVisible();
  const r = (await mockLog()).log.find((r) => r.path.endsWith("/release") && r.status === 200);
  expect(JSON.parse(r!.requestBody)).toEqual({ run: "run_one", accept_risk: true });
});


test("an owner can create a shared profile on the shared worker from the same short form", async ({ signedIn: page, mockLog }) => {
  await page.request.post("/__mock/browser-profiles", { data: { workers: [
    { id: "brh_home", name: "home", scope: "personal" },
    { id: "brh_team", name: "team machine", scope: "shared", operator: "Other owner" },
  ] } });
  await go(page, "/browser-profiles");
  await page.getByLabel("Name", { exact: true }).fill("team-browser");
  await page.getByLabel("Who it belongs to", { exact: true }).selectOption("shared");
  await expect(page.getByText("Worker: team machine")).toBeVisible();
  await expect(page.getByText("Other owner", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Create profile", exact: true }).click();
  await confirmStepUp(page, "Create a browser profile");
  await expect(page.getByRole("heading", { level: 1, name: "team-browser" })).toBeVisible();
  await expect(page.getByText(/Shared with your workspace. Ready to use. Runs on team machine/)).toBeVisible();
  const r = (await mockLog()).log.find((r) => r.method === "POST" && r.path === "/v1/browser-profiles" && r.status === 201);
  expect(JSON.parse(r!.requestBody)).toEqual({ label: "team-browser", shared: true, worker: "brh_team" });
});

test("putting away unconfirmed deletion hides the profile without confirming destruction", async ({ signedIn: page, mockLog }) => {
  const id = "con_putawayputawayputawayputa";
  await page.request.post("/__mock/browser-profiles", { data: { items: [{ id, label: "old-browser", scope: "personal", worker: "brh_home", worker_name: "home", status: "removed", hosts: ["*"], can_manage: true, can_release: true, deletion_failed: false, deletion_requested_at: "2027-01-01T00:00:00Z", uncertain: [] }] } });
  await go(page, `/browser-profiles/${id}`);
  const before = (await mockLog()).stepUps.length;
  await page.getByRole("button", { name: "Put away this removed profile", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Browser profiles", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "old-browser", exact: true })).toHaveCount(0);
  const log = await mockLog();
  expect(log.stepUps).toHaveLength(before);
  const r = log.log.find((r) => r.method === "POST" && r.path.endsWith("/settings"));
  expect(JSON.parse(r!.responseBody).dismissed_at).toBeTruthy();
  expect(JSON.parse(r!.responseBody).deleted_at).toBeUndefined();
  await go(page, `/browser-profiles/${id}`);
  await expect(page.getByText(/This removed profile was put away/)).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "Data deletion is unconfirmed" })).toBeVisible();
});


test("sign in immediately after creating a profile, review destruction once and wait for saved confirmation", async ({ signedIn: page, mockLog }) => {
  await go(page, "/browser-profiles");
  await page.getByLabel("Name", { exact: true }).fill("personal");
  await page.getByRole("button", { name: "Create profile", exact: true }).click();
  await confirmStepUp(page, "Create a browser profile");
  await expect(page.getByRole("heading", { name: "Sign in to your accounts" })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByLabel("Session length (minutes)").fill("20");
  await page.getByRole("button", { name: "Start sign-in", exact: true }).click();
  await expect(page.getByTestId("step-up-review")).toContainText("None: no browser has run on this profile yet.");
  await confirmStepUp(page, "Sign in to browser profile");
  await expect(page.getByRole("button", { name: "Go on with it", exact: true })).toBeVisible();
  await expect(page.getByText(/Closing the live view does not end it/)).toBeVisible();
  await axe(page, "phone sign-in controls");
  const touches = (await mockLog()).stepUps.length;
  await page.reload();
  await expect(page.getByRole("button", { name: "Go on with it", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Finish it", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "The worker confirmed your sign-ins are saved" })).toBeVisible();
  expect((await mockLog()).stepUps).toHaveLength(touches);
});

test("once a browser ran on the profile, nothing is preselected and sign-in waits for the choice", async ({ signedIn: page, mockLog }) => {
  await go(page, "/browser-profiles");
  await page.getByLabel("Name", { exact: true }).fill("personal");
  await page.getByRole("button", { name: "Create profile", exact: true }).click();
  await confirmStepUp(page, "Create a browser profile");
  const start = page.getByRole("button", { name: "Start sign-in", exact: true });
  const empty = page.getByRole("radio", { name: /Start empty/ });
  const keep = page.getByRole("radio", { name: /Keep current sign-ins/ });
  await expect(start).toBeEnabled();
  await expect(page.getByRole("radio")).toHaveCount(0);
  const sent = async () => JSON.parse((await mockLog()).log.filter((r) => r.method === "POST" && r.path.endsWith("/sign-in") && r.status === 200).at(-1)!.requestBody);
  const finish = async () => {
    await confirmStepUp(page, "Sign in to browser profile");
    await page.getByRole("button", { name: "Finish it", exact: true }).click();
  };
  await start.click();
  await finish();
  expect(await sent()).toEqual({ length_s: 900 });

  await expect(page.getByRole("status").filter({ hasText: "sign-ins are saved" })).toBeVisible();
  await page.reload();
  await expect(empty).not.toBeChecked();
  await expect(keep).not.toBeChecked();
  await expect(page.getByText("Ends the saved sign-ins for all sites.")).toBeVisible();
  await expect(page.getByText("What an agent left behind in the browser stays too, and may read what you type.")).toBeVisible();
  await expect(start).toBeDisabled();
  await expect(start).toHaveAccessibleDescription("First choose what happens to the existing sign-ins.");
  await axe(page, "sign-in choice");
  await keep.check();
  await expect(page.getByText("First choose what happens")).toHaveCount(0);
  await start.click();
  await expect(page.getByTestId("step-up-review")).toContainText("Keep existing cookies and site storage");
  await finish();
  expect(await sent()).toEqual({ length_s: 900, clean: false });

  // The choice before isn't the default of the next.
  await expect(start).toBeDisabled();
  await empty.check();
  await start.click();
  await expect(page.getByTestId("step-up-review")).toContainText("Destroy existing cookies and site storage");
  await finish();
  expect(await sent()).toEqual({ length_s: 900, clean: true });
});

test("a changed start racing another page offers continuing or finishing the running sign-in", async ({ signedIn: page }) => {
  await go(page, "/browser-profiles");
  await page.getByLabel("Name", { exact: true }).fill("personal");
  await page.getByRole("button", { name: "Create profile", exact: true }).click();
  await confirmStepUp(page, "Create a browser profile");
  let raced = false;
  await page.route("**/v1/browser-profiles/*/sign-in", async (route) => {
    const profile = new URL(route.request().url()).pathname.split("/").at(-2)!;
    if (route.request().method() === "POST") {
      raced = true;
      await route.fulfill({ status: 409, contentType: "application/problem+json", body: JSON.stringify({ type: "https://viakelso.com/errors/conflict", title: "conflict", status: 409, code: "conflict", detail: "finish the running sign-in first before changing its clean start or length" }) });
    } else if (raced) {
      await route.fulfill({ status: 200, json: { profile, session: "brs_otherpage", state: "person", ends_at: "2030-01-01T00:15:00Z", saved: false, busy: false } });
    } else await route.continue();
  });
  await page.getByRole("button", { name: "Start sign-in", exact: true }).click();
  await confirmStepUp(page, "Sign in to browser profile");
  await expect(page.getByText(/Finish the running sign-in first/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Go on with it", exact: true })).toBeEnabled();
  await expect(page.getByRole("button", { name: "Finish it", exact: true })).toBeEnabled();
});


test("the setup handoff preselects its eligible worker among several", async ({ signedIn: page, mockLog }) => {
  const worker = "brh_secondsecondsecondsecondse";
  await page.request.post("/__mock/browser-profiles", { data: { workers: [
    { id: "brh_homehomehomehomehomehomeho", name: "home", scope: "personal" },
    { id: worker, name: "office", scope: "shared", operator: "colleague" },
  ] } });
  await go(page, `/browser-profiles?worker=${worker}`);
  await expect(page.getByLabel("Worker", { exact: true })).toHaveValue(worker);
  await expect(page.getByText(/Recorded worker operator: colleague/)).toBeVisible();
  await page.getByLabel("Name", { exact: true }).fill("shop");
  await page.getByRole("button", { name: "Create profile", exact: true }).click();
  await confirmStepUp(page, "Create a browser profile");
  const made = (await mockLog()).log.find((x) => x.method === "POST" && x.path === "/v1/browser-profiles");
  expect(JSON.parse(made!.requestBody).worker).toBe(worker);
});

test("a worker is paused and resumed as a whole, apart from a profile's own Pause", async ({ signedIn: page, mockLog }) => {
  await page.request.post("/__mock/browser-profiles", { data: { hosts: [
    { id: "brh_homehomehomehomehomehomeho", name: "home", scope: "shared", status: "active", last_connection: 3, created_at: "2027-01-01T00:00:00Z" },
  ] } });
  await go(page, "/browser-profiles");
  const card = page.getByTestId("worker-pause");
  await expect(card).toContainText("Pausing a worker stops every profile on it. To stop one account only, open its page and pause it there.");
  await axe(page, "worker pause");
  await card.getByRole("button", { name: "Pause worker home", exact: true }).click();
  await confirmStepUp(page, "Pause browser worker");
  await expect(page.getByText(/home: Paused/)).toBeVisible();
  await expect(card).toHaveCount(0);
  const { log, stepUps } = await mockLog();
  expect(log.filter((r) => r.method === "POST" && r.path === "/v1/admin/browser-hosts/brh_homehomehomehomehomehomeho/pause")).not.toHaveLength(0);
  expect(stepUps).toHaveLength(1);
  await page.getByRole("button", { name: "Resume home", exact: true }).click();
  await confirmStepUp(page, "Resume browser worker");
  await expect(card.getByRole("button", { name: "Pause worker home", exact: true })).toBeVisible();
});

test("among several workers the button pauses its own, and the wait for the gateway shows only while that one is paused", async ({ signedIn: page, mockLog }) => {
  const office = "brh_officeofficeofficeofficeof";
  await page.request.post("/__mock/browser-profiles", { data: { hosts: [
    { id: "brh_homehomehomehomehomehomeho", name: "home", scope: "shared", status: "active", last_connection: 3, created_at: "2027-01-01T00:00:00Z" },
    { id: office, name: "office", scope: "shared", status: "active", last_connection: 3, created_at: "2027-01-01T00:00:00Z" },
  ] } });
  await page.route("**/v1/admin/browser-hosts/*/pause", async (route) => {
    const r = await route.fetch();
    await route.fulfill({ response: r, json: r.ok() ? { ...((await r.json()) as object), unreached: ["gateway-2"] } : await r.json() });
  });
  await go(page, "/browser-profiles");
  const card = page.getByTestId("worker-pause");
  await card.getByRole("button", { name: "Pause worker office", exact: true }).click();
  await confirmStepUp(page, "Pause browser worker");
  await expect(card.getByRole("status")).toContainText("office is paused. A part of the gateway has not confirmed it yet");
  await expect(card.getByRole("button", { name: "Pause worker home", exact: true })).toBeVisible();
  await expect(card.getByRole("button", { name: "Pause worker office", exact: true })).toHaveCount(0);
  const { log } = await mockLog();
  expect([...new Set(log.filter((r) => r.path.endsWith("/pause")).map((r) => r.path))]).toEqual([`/v1/admin/browser-hosts/${office}/pause`]);
  await page.getByRole("button", { name: "Resume office", exact: true }).click();
  await confirmStepUp(page, "Resume browser worker");
  await expect(card.getByRole("button", { name: "Pause worker office", exact: true })).toBeVisible();
  await expect(page.getByText(/is paused/)).toHaveCount(0);
});

test("a member isn't offered to pause a shared worker", async ({ signedIn: page }) => {
  await page.request.post(`${origin()}/__mock/team`, { data: { viewer: "member" }, headers: { "Kelso-Client": "web-admin" } });
  await page.reload(); // the page reads its session once
  await page.request.post("/__mock/browser-profiles", { data: { hosts: [
    { id: "brh_team", name: "team", scope: "shared", status: "active", last_connection: 3, created_at: "2027-01-01T00:00:00Z" },
  ] } });
  await go(page, "/browser-profiles");
  await expect(page.getByLabel("Name", { exact: true })).toBeVisible();
  await expect(page.getByTestId("worker-pause")).toHaveCount(0);
});

for (const local of [true, false]) {
  test(`the open command ${local ? "names" : "doesn't name"} the certificate file with a ${local ? "local" : "public"} certificate`, async ({ signedIn: page }) => {
    if (local) {
      await page.route("**/v1/me", async (route) => {
        const r = await route.fetch();
        await route.fulfill({ response: r, json: { ...((await r.json()) as object), install: { compose: true, private_ca: true } } });
      });
      await page.reload(); // the page reads its session once
    }
    await page.request.post("/__mock/browser-profiles", { data: { items: [{ id: "con_shopshopshopshopshopshopsh", label: "shop", scope: "personal", worker: "brh_home", worker_name: "home", status: "active", hosts: ["*"], can_manage: true, can_release: true, deletion_failed: false, uncertain: [] }] } });
    await go(page, "/browser-profiles/con_shopshopshopshopshopshopsh");
    await expect(page.getByText(/kelso browser open shop/)).toBeVisible();
    await expect(page.getByText("NODE_EXTRA_CA_CERTS=FILE")).toHaveCount(local ? 1 : 0);
    await expect(page.getByText("For a certificate of your own, take your authority's certificate, or the gateway's certificate itself if it is self-signed.")).toHaveCount(local ? 1 : 0);
  });
}
