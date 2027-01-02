// A product that runs, for docs/setup/product.md: one customer with one person, who connects a GitHub account and has an
// issue read in their name. Start it with the folder of info.json, cert.pem and key.pem:
//
//	pnpm sample-product /path/to/folder
//
// What a real product has to replace is called test: the sign-in and the two stores, which forget everything at a restart.

import { readFileSync } from "node:fs";
import { type IncomingMessage, type ServerResponse } from "node:http";
import { createServer } from "node:https";
import { join } from "node:path";

// MemoryStore is a store for tests: a real one is a table in the product's database.
import { MemoryStore } from "../test/examples/memory-store";
import { type Access, type BrowserSession, Refused } from "./managed-product";
import { productFromInfo } from "./managed-product-config";

const testCustomer = "customer-1";
const testPerson = "person-1";

interface Account {
  connection: string;
  label: string;
}

/** testPeople is what a real product has in its database: kelso's ids of its people and their accounts. */
const testPeople = new Map<string, { access: Access; account?: Account }>();
/** testSessions are the sessions of the browsers that are signed in to the product, by their cookie. */
const testSessions = new Map<string, BrowserSession>();

const cookieName = "__Host-product";
const escape = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const button = (path: string, label: string, fields = "") => `<form method="post" action="${path}">${fields}<button>${label}</button></form>`;
const field = (name: string, value: string) => `<label>${name} <input name="${name}" value="${value}" required></label> `;

function home(browser: BrowserSession | undefined): string {
  if (!browser) return button("/sign-in", `Sign in as ${testPerson} (test)`);
  const account = testPeople.get(browser.user)?.account;
  if (!account) return button("/connect", "Connect GitHub");
  // The label is text from the service: escape it like everything that others wrote.
  return `<p>Connected: ${escape(account.label)}</p>` + button("/call", "Read the issue", field("owner", "octocat") + field("name", "Hello-World") + field("number", "1"));
}

async function main(dir: string): Promise<void> {
  const product = await productFromInfo(join(dir, "info.json"), new MemoryStore({ generation: "new", reconciled: true }));
  const { return_url } = JSON.parse(readFileSync(join(dir, "info.json"), "utf8")) as { return_url: string };
  const back = new URL(return_url);

  /** signIn stands for the product's own sign-in, and makes the customer's workspace and the person in it. */
  async function signIn(): Promise<string> {
    const workspace = await product.openWorkspace(testCustomer);
    const user = await product.addUser(workspace.id, testPerson);
    const known = testPeople.get(testPerson);
    // The same kelso user keeps the account. A new one under the same name has none.
    if (known?.access.id !== user.id) testPeople.set(testPerson, { access: { workspace: workspace.id, user: testPerson, id: user.id } });
    const id = crypto.randomUUID(); // a new one at every sign-in
    testSessions.set(id, { user: testPerson, workspace: workspace.id });
    return id;
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const u = new URL(req.url ?? "/", back.origin);
    const cookie = new RegExp(`(?:^|; )${cookieName}=([\\w-]+)`).exec(req.headers.cookie ?? "")?.[1];
    const browser = cookie === undefined ? undefined : testSessions.get(cookie);
    const person = browser && testPeople.get(browser.user);
    const page = (status: number, body: string) => void res.writeHead(status, { "Content-Type": "text/html; charset=utf-8" }).end(`<!doctype html><title>Test product</title><h1>Test product</h1>${body}`);
    const go = (to: string) => void res.writeHead(303, { Location: to }).end();

    // The address of this page has carried a code: keep it out of caches and away from other sites.
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "same-origin");
    res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
    // Another site must not be able to press the buttons for the person.
    if (req.method === "POST" && req.headers.origin !== back.origin) return page(403, "<p>This didn't come from the product's page.</p>");

    const route = `${req.method} ${u.pathname}`;
    if (route === "GET /") return page(200, home(browser));
    if (route === "POST /sign-in") {
      // Lax, not Strict: the browser comes back from kelso, which is another site, and has to bring the cookie.
      res.setHeader("Set-Cookie", `${cookieName}=${await signIn()}; Path=/; Secure; HttpOnly; SameSite=Lax`);
      return go("/");
    }
    if (!browser || !person) return page(403, `<p>Sign in first.</p>${button("/sign-in", `Sign in as ${testPerson} (test)`)}`);
    if (route === "POST /connect") return go(await product.connect(browser, "github"));
    if (route === `GET ${back.pathname}`) {
      const s = await product.connected(browser, u);
      if (s.state !== "completed") return page(200, `<p>Not connected: ${escape("reason" in s ? `${s.state}, ${s.reason}` : s.state)}</p>${home(browser)}`);
      person.account = { connection: s.connection!.id, label: s.connection!.account_label ?? s.connection!.account_id };
      return go("/"); // also takes the code out of the browser's address bar
    }
    if (route === "POST /call" && person.account) {
      const form = new URLSearchParams(await read(req));
      const input = { owner: form.get("owner") ?? "", name: form.get("name") ?? "", number: Number(form.get("number")) };
      // A real product stores this key before it calls: with it, it can ask later what became of a call whose answer was lost.
      const key = crypto.randomUUID();
      const result = await product.call(person.access, person.account.connection, "github.issue.get", input, key);
      return page(200, `<pre>${escape(JSON.stringify(result, null, 2))}</pre>${home(browser)}`);
    }
    return page(404, "<p>Nothing here.</p>");
  }

  const tls = { cert: readFileSync(join(dir, "cert.pem")), key: readFileSync(join(dir, "key.pem")) };
  const server = createServer(tls, (req, res) => {
    handle(req, res).catch((e: unknown) => {
      // Never the address or the headers: they hold codes, cookies and tokens.
      const what = e instanceof Error ? e.message : "failed";
      console.error(`${req.method} failed: ${what}`);
      res.writeHead(e instanceof Refused ? 502 : 500, { "Content-Type": "text/plain; charset=utf-8" }).end(`It didn't work: ${what}\n`);
    });
  });
  server.listen(Number(back.port || 443), "127.0.0.1", () => console.log(`open ${back.origin}`));
}

async function read(req: IncomingMessage): Promise<string> {
  let body = "";
  for await (const part of req) {
    body += String(part);
    if (body.length > 10_000) throw new Error("too much was sent");
  }
  return body;
}

const dir = process.argv[2];
if (!dir) {
  console.error("usage: pnpm sample-product FOLDER (with info.json, cert.pem and key.pem)");
  process.exit(2);
}
main(dir).catch((e: unknown) => {
  console.error(e instanceof Error ? e.message : "failed");
  process.exit(1);
});
