// The sample behind the test routes of conformance/managed/README.md, so that the product suite can check it.
// conformance/cmd/kelso-fake-managed's TestSampleProduct starts it with KELSO_FAKE_INFO, the info file of the fake, and
// ends it. Without KELSO_FAKE_INFO it is skipped.

import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage } from "node:http";

import { describe, it } from "vitest";

import { type BrowserSession, Product, Refused } from "../../examples/managed-product";
import { importClientKey, type PrivateJWK } from "../../src/app";
import { createDPoPKey } from "../../src/dpop";
import { MemoryStore } from "./memory-store";

const infoPath = process.env.KELSO_FAKE_INFO;

/** What the product stores of a person: each has a workspace of their own. */
interface Person {
  workspace: string;
  id: string;
  connections: string[];
  closed: boolean;
}

async function newProduct(store: MemoryStore): Promise<{ product: Product; port: number }> {
  const info = JSON.parse(readFileSync(infoPath!, "utf8")) as { gateway: string; client_id: string; manage_key: PrivateJWK; act_key: PrivateJWK; return_url: string };
  const product = new Product({
    issuer: info.gateway, clientId: info.client_id, returnUrl: info.return_url, poll: 50, store,
    manageKey: await importClientKey(info.manage_key), actKey: await importClientKey(info.act_key),
    manageDPoP: await createDPoPKey(), actDPoP: await createDPoPKey(),
  });
  return { product, port: Number(new URL(info.return_url).port) };
}

describe.skipIf(!infoPath)("the sample as a product under test", () => {
  it("serves until it is told to stop", async () => {
    const store = new MemoryStore({ generation: "new", reconciled: true });
    const { product, port } = await newProduct(store);
    const ended = (p: Person) => store.ended.some((e) => e.workspace === p.workspace && (e.id === undefined || e.id === p.id));
    const people = new Map<string, Person>();
    const browsers = new Map<string, BrowserSession>();

    const open = async (user: string): Promise<Person> => {
      const ws = await product.openWorkspace(`customer-${user}`);
      const u = await product.addUser(ws.id, user);
      const p: Person = { workspace: ws.id, id: u.id, connections: [], closed: false };
      people.set(user, p);
      return p;
    };

    const call = async (p: Person, user: string): Promise<void> => {
      const connection = p.connections[0];
      if (ended(p) || !connection) throw new Error("not connected");
      const key = crypto.randomUUID();
      const send = () => product.call({ workspace: p.workspace, user, id: p.id }, connection, "github.issue.update", { title: "x" }, key);
      try {
        await send();
      } catch (e) {
        if (e instanceof Refused) throw e;
        // The answer is lost: ask what became of the call, and send it again only if nothing did.
        const state = await product.outcome(p.workspace, p.id, key).then((o) => o.state, (x: unknown) => (x instanceof Refused && x.code === "not_found" ? undefined : Promise.reject(x as Error)));
        if (state === undefined) await send();
      }
    };

    const reconcile = () =>
      product.reconcile(async () => {
        for (const [user, p] of people) {
          if (p.closed) await product.closeWorkspace(p.workspace);
          else
            await product.workspace(p.workspace).catch(async (e: unknown) => {
              if (!(e instanceof Refused) || e.code !== "workspace_unknown") throw e;
              await open(user); // lost with the backup
            });
        }
      });

    /** handle returns a status, a JSON body or an address to go to. */
    const handle = async (req: IncomingMessage, u: URL, browser: BrowserSession): Promise<number | object | URL> => {
      const [route, user = "", action] = u.pathname.slice(1).split("/");
      const person = people.get(user);
      switch (`${req.method} ${route}${action ? `/${action}` : ""}`) {
        case "GET ready":
          return 204;
        case "POST people":
          await open(user);
          return 204;
        case "GET people":
          return { kept: !ended(person!), connections: person!.connections };
        case "DELETE people":
          person!.closed = true;
          await product.closeWorkspace(person!.workspace);
          return 204;
        case "POST people/call":
          await call(person!, user);
          return 204;
        case "POST reconcile":
          await reconcile();
          return 204;
        case "GET sign-in":
          browser.user = user;
          browser.workspace = people.get(user)!.workspace;
          return 204;
        case "GET connect":
          return new URL(await product.connect(browser, "github"));
        case "GET connected": {
          const s = await product.connected(browser, u);
          if (s.state === "completed") people.get(browser.user)!.connections.push(s.connection!.id);
          return 204;
        }
        default:
          return 404;
      }
    };

    await new Promise<void>((resolve) => {
      const server = createServer((req, res) => {
        const u = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);
        if (u.pathname === "/stop") {
          res.writeHead(204).end();
          server.close(() => resolve());
          server.closeIdleConnections();
          return;
        }
        let cookie = /(?:^|; )product=([\w-]+)/.exec(req.headers.cookie ?? "")?.[1];
        if (!cookie || !browsers.has(cookie)) {
          cookie = crypto.randomUUID();
          browsers.set(cookie, { user: "", workspace: "" });
        }
        res.setHeader("Set-Cookie", `product=${cookie}; Path=/; HttpOnly; SameSite=Lax`);
        res.setHeader("Connection", "close");
        handle(req, u, browsers.get(cookie)!).then(
          (r) => {
            if (typeof r === "number") res.writeHead(r).end();
            else if (r instanceof URL) res.writeHead(303, { Location: r.href }).end();
            else res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(r));
          },
          (e: unknown) => res.writeHead(502, { "Content-Type": "text/plain" }).end(e instanceof Error ? e.message : "failed"),
        );
      });
      server.listen(port, "127.0.0.1");
    });
  });
});
