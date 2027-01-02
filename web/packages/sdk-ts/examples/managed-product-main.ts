// A product that runs, for docs/setup/product.md: one customer with one person, who connects a GitHub account and has an
// issue read in their name. Start it with the folder of info.json, cert.pem and key.pem:
//
//	pnpm sample-product /path/to/folder
//
// What a real product has to replace is called test: the sign-in, and everything it stores, which is gone at a restart.

import { readFileSync } from "node:fs";
import { type IncomingMessage, type ServerResponse } from "node:http";
import { createServer } from "node:https";
import { join } from "node:path";

// MemoryStore is a store for tests: a real one is a table in the product's database.
import { MemoryStore } from "../test/examples/memory-store";
import { type Access, type BrowserSession, NotActive, type Product, Refused } from "./managed-product";
import { productFromInfo } from "./managed-product-config";

// kelso knows a customer and a person by these ids for good. A real product takes random ones of its own, never an e-mail
// address, and never gives one to somebody else.
const testCustomer = "customer-1";
const testPerson = "person-1";

interface Person {
  access: Access;
  account?: { connection: string; label: string };
  /** The one call whose end isn't known, stored before it is made. waiting: this process still waits for the answer. */
  openCall?: OpenCall | undefined;
}

interface OpenCall {
  key: string;
  waiting: boolean;
}

/** close ends a call, unless another one is open by now. */
function close(person: Person, call: OpenCall): void {
  if (person.openCall === call) person.openCall = undefined;
}

/** testPeople is what a real product has in its database: kelso's ids of its people, their accounts and their calls. */
const testPeople = new Map<string, Person>();

/** Session is one browser that is signed in to the product. notice is what its next page says once. */
type Session = BrowserSession & { ends: number; notice?: string };

/** testSessions are the sessions by their cookie. One that has ended leaves memory only when its cookie comes back. */
const testSessions = new Map<string, Session>();
const sessionSeconds = 8 * 60 * 60;

const cookieName = "__Host-product";
const escape = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const button = (path: string, label: string, fields = "") => `<form method="post" action="${path}">${fields}<button>${label}</button></form>`;
const field = (name: string, value: string) => `<label>${name} <input name="${name}" value="${value}" required></label> `;
const signInButton = button("/sign-in", `Sign in as ${testPerson} (test)`);

function home(browser: Session | undefined): string {
  const person = browser && testPeople.get(browser.user);
  if (!person) return signInButton;
  const notice = browser.notice ? `<p>${escape(browser.notice)}</p>` : "";
  delete browser.notice;
  const open = person.openCall ? button("/outcome", "What became of the last call?") : "";
  if (!person.account) return notice + button("/connect", "Connect GitHub");
  // The label is text from the service: escape it like everything that others wrote.
  return `${notice}<p>Connected: ${escape(person.account.label)}</p>${open}` + button("/call", "Read the issue", field("owner", "octocat") + field("name", "Hello-World") + field("number", "1"));
}

/** log is for whoever runs the product. It never gets an address or headers: they hold codes, cookies and tokens. */
function log(what: string, e: unknown): void {
  console.error(`${what}: ${e instanceof Refused && e.detail ? `${e.message} (${e.detail})` : e instanceof Error ? e.message : "failed"}`);
}

async function main(dir: string): Promise<void> {
  const { product, back, gateway } = await open(join(dir, "info.json"));

  /** signIn stands for the product's own sign-in, and makes the customer's workspace and the person in it. */
  async function signIn(): Promise<string> {
    const workspace = await product.openWorkspace(testCustomer);
    const user = await product.addUser(workspace.id, testPerson);
    const known = testPeople.get(testPerson);
    // The same kelso user keeps the account. A new one under the same name has none.
    if (known?.access.id !== user.id) testPeople.set(testPerson, { access: { workspace: workspace.id, user: testPerson, id: user.id } });
    const id = crypto.randomUUID(); // a new one at every sign-in
    testSessions.set(id, { user: testPerson, workspace: workspace.id, ends: Date.now() + sessionSeconds * 1000 });
    return id;
  }

  /** whyNot tells the operator what to look at when GitHub can't be connected. */
  async function whyNot(workspace: string): Promise<void> {
    const github = (await product.connectors(workspace)).find((c) => c.connector === "github");
    console.error(`GitHub can't be connected: ${github?.not_offered ?? "not known yet"}. Look at the pool (host-list show, oauth-app list, status) and at the app's connectors (managing-apps show, connect-settings).`);
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const u = new URL(req.url ?? "/", back.origin);
    const cookie = new RegExp(`(?:^|; )${cookieName}=([\\w-]+)`).exec(req.headers.cookie ?? "")?.[1] ?? "";
    let browser = testSessions.get(cookie);
    if (browser && browser.ends < Date.now()) {
      testSessions.delete(cookie);
      browser = undefined;
    }
    // Whose workspace, user and account this is comes from the session, never from what the browser sends.
    const person = browser && testPeople.get(browser.user);
    const page = (status: number, body: string) => void res.writeHead(status, { "Content-Type": "text/html; charset=utf-8" }).end(`<!doctype html><title>Test product</title><h1>Test product</h1>${body}`);
    const go = (to: string, notice?: string) => {
      if (browser && notice) browser.notice = notice;
      res.writeHead(303, { Location: to }).end();
    };

    // The address of this page has carried a code: keep it out of caches and away from other sites.
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "same-origin");
    // A browser applies form-action also to where the answer to a form leads, and /connect leads to kelso.
    res.setHeader("Content-Security-Policy", `default-src 'none'; form-action 'self' ${gateway}; frame-ancestors 'none'; base-uri 'none'`);
    // Another site must not be able to press the buttons for the person.
    if (req.method === "POST" && req.headers.origin !== back.origin) return page(403, "<p>This didn't come from the product's page.</p>");

    const route = `${req.method} ${u.pathname}`;
    if (route === "GET /") return page(200, home(browser));
    if (route === "POST /sign-in") {
      let id: string;
      try {
        id = await signIn();
      } catch (e) {
        if (!(e instanceof NotActive)) throw e;
        log("sign-in", e);
        if (e.workspace.state === "creating") console.error("The workspace waits for its store in the pool. Look at the pool (status: is it connected, and is this app in managing_apps?); managing-app allow lets the app in, and a restart of the pool makes it ask for this workspace again.");
        return page(503, `<p>Your space isn't ready yet. Try again in a minute.</p>${signInButton}`);
      }
      testSessions.delete(cookie); // the old cookie ends here
      // Lax, not Strict: the browser comes back from kelso, which is another site, and has to bring the cookie.
      res.setHeader("Set-Cookie", `${cookieName}=${id}; Path=/; Max-Age=${sessionSeconds}; Secure; HttpOnly; SameSite=Lax`);
      return go("/");
    }
    if (route === `GET ${back.pathname}`) {
      // Whatever happens, the answer is a redirect: it takes the session, the state and the code out of the address bar.
      if (!browser || !person) return go("/");
      try {
        const s = await product.connected(browser, u).catch((e: unknown) => {
          // A lost answer may have connected the account, and the redirect takes the address away. So complete it once more
          // now, which is safe. Not after kelso's refusal, nor where this browser connects nothing.
          if (!browser.connecting || (e instanceof Refused && e.status < 500)) throw e;
          log("connecting, once more", e);
          return product.connected(browser, u);
        });
        if (s.state !== "completed") return go("/", `Not connected: ${"reason" in s ? `${s.state}, ${s.reason}` : s.state}`);
        person.account = { connection: s.connection!.id, label: s.connection!.account_label ?? s.connection!.account_id };
        return go("/");
      } catch (e) {
        log("connecting", e);
        return go("/", "That didn't work. Connect the account again.");
      }
    }
    if (!browser || !person) return page(403, `<p>Sign in first.</p>${signInButton}`);
    if (route === "POST /connect") {
      try {
        return go(await product.connect(browser, "github"));
      } catch (e) {
        if (!(e instanceof Refused && e.code === "ceiling_denied")) throw e;
        log("connect", e);
        await whyNot(browser.workspace).catch((why: unknown) => log("asking why", why));
        return go("/", "GitHub can't be connected at the moment.");
      }
    }
    if (route === "POST /call" && person.account) {
      const form = new URLSearchParams(await read(req));
      const input = { owner: form.get("owner") ?? "", name: form.get("name") ?? "", number: Number(form.get("number")) };
      // The same work under a new key could be done twice, so nothing new starts while it isn't known what became of the last call.
      if (person.openCall) return go("/", "First ask what became of the last call.");
      // Stored before the call: with it the product can ask what became of a call whose answer was lost.
      const call: OpenCall = { key: crypto.randomUUID(), waiting: true };
      person.openCall = call;
      try {
        const result = await product.call(person.access, person.account.connection, "github.issue.get", input, call.key);
        if (result.status !== "approval_required") close(person, call); // one that waits for an approval isn't over
        return page(200, `<pre>${escape(JSON.stringify(result, null, 2))}</pre>${home(browser)}`);
      } catch (e) {
        log("call", e);
        // Only a refusal with kelso's code is its last word. conflict says that the key is in use.
        if (!(e instanceof Refused && e.code && e.code !== "conflict" && e.status < 500)) return go("/", "No final answer came.");
        close(person, call);
        return go("/", "kelso refused the call.");
      } finally {
        call.waiting = false;
      }
    }
    if (route === "POST /outcome") {
      const call = person.openCall;
      if (!call) return go("/", "No call is open.");
      // kelso may not have seen it yet, and would say that it doesn't know the key.
      if (call.waiting) return go("/", "That call is still running.");
      try {
        const outcome = await product.outcome(person.access.workspace, person.access.id, call.key);
        // in_progress and held go on. unknown_outcome stays unknown: look at the service before doing it again.
        if (outcome.state === "done" || outcome.state === "unknown_outcome") close(person, call);
        return page(200, `<pre>${escape(JSON.stringify(outcome, null, 2))}</pre>${home(browser)}`);
      } catch (e) {
        log("outcome", e);
        if (!(e instanceof Refused && e.code === "not_found")) return go("/", "kelso can't say now. Ask again later.");
        // Before repeating a write after a stop of the app or a restore of the gateway, look at the service as well.
        close(person, call);
        return go("/", "kelso knows nothing of that call. You can make it again.");
      }
    }
    return page(404, "<p>Nothing here.</p>");
  }

  const tls = { cert: readFileSync(join(dir, "cert.pem")), key: readFileSync(join(dir, "key.pem")) };
  const server = createServer(tls, (req, res) => {
    handle(req, res).catch((e: unknown) => {
      log(String(req.method), e);
      // What went wrong is for the log, not for the browser.
      res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" }).end("That didn't work. The product's log says why.\n");
    });
  });
  server.listen(Number(back.port || 443), "127.0.0.1", () => console.log(`open ${back.origin}`));
}

/** open reads info.json. It holds private keys, and an error of the parser can quote it: so its message isn't passed on. */
async function open(file: string): Promise<{ product: Product; back: URL; gateway: string }> {
  const text = readFileSync(file, "utf8");
  try {
    const info = JSON.parse(text) as { gateway: string; return_url: string };
    const store = new MemoryStore({ generation: "new", reconciled: true });
    return { product: await productFromInfo(file, store, { poll: 1000, wait: 15_000 }), back: new URL(info.return_url), gateway: new URL(info.gateway).origin };
  } catch {
    throw new Error(`${file} can't be used: it isn't JSON, or an address or a key in it is missing or wrong`);
  }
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
