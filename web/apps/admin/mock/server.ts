// A loopback server for the end-to-end tests: the production build from dist/ with the production security headers
// (the gateway sends the same set, 22 Security requirements), and the mock API for /v1, /.well-known and /__mock.
// A second loopback server plays the workspace's identity provider on another origin, so a popup sent
// there loses its opener under the admin's COOP as it does at a real provider.

import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { extname, join, normalize } from "node:path";

import { getResponse } from "msw";

import { providerPage } from "./identity";
import { handlers, World } from "./world";

type Handlers = ReturnType<typeof handlers>;

/** handleNode answers req from the MSW handlers; false when none matched. */
export async function handleNode(req: IncomingMessage, res: ServerResponse, hs: Handlers, origin: string): Promise<boolean> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) if (typeof v === "string") headers.set(k, v);
  const request = new Request(new URL(req.url ?? "/", origin), { method: req.method ?? "GET", headers, ...(chunks.length && req.method !== "GET" ? { body: Buffer.concat(chunks) } : {}) });
  const r = await getResponse(hs, request);
  if (!r) return false;
  const out: Record<string, string | string[]> = {};
  r.headers.forEach((v, k) => {
    if (k !== "set-cookie") out[k] = v;
  });
  const cookies = r.headers.getSetCookie();
  if (cookies.length) out["set-cookie"] = cookies;
  res.writeHead(r.status, out);
  res.end(Buffer.from(await r.arrayBuffer()));
  return true;
}

const types: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".json": "application/json", ".webmanifest": "application/manifest+json", ".png": "image/png", ".ico": "image/x-icon" };

/** startProvider serves the fake identity provider's pages for world on 127.0.0.1 (another origin than localhost). */
export async function startProvider(world: World): Promise<Server> {
  const server = createServer((req, res) => {
    void (async () => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const url = new URL(req.url ?? "/", world.identity.providerOrigin);
      // The sign-in page's forms post their state; the answer is the same as for a query.
      for (const [k, v] of new URLSearchParams(Buffer.concat(chunks).toString())) url.searchParams.set(k, v);
      const r = providerPage(world.identity, url);
      res.writeHead(r.status, { ...r.headers, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
      res.end(r.body);
    })().catch((e: unknown) => {
      console.error(e);
      res.writeHead(500);
      res.end();
    });
  });
  server.keepAliveTimeout = 0;
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  world.identity.providerOrigin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return server;
}

export async function startMockServer(dist: string, port = 0): Promise<{ server: Server; origin: string; world: World }> {
  const security = JSON.parse(readFileSync(new URL("../security-headers.json", import.meta.url), "utf8")) as Record<string, string>;
  delete security["//"];
  const ref: { hs?: Handlers; origin: string } = { origin: "" };
  const server = createServer((req, res) => {
    void (async () => {
      const path = (req.url ?? "/").split("?")[0]!;
      if (path.startsWith("/browser-view/")) {
        const source = new URL("../../../../gateway/internal/browsers/", import.meta.url);
        const script = readFileSync(new URL("viewer.js", source), "utf8");
        const style = readFileSync(new URL("viewer.css", source), "utf8");
        const socket = ref.origin.replace(/^http/, "ws") + "/v1/browser-viewers/" + path.slice("/browser-view/".length) + "/socket";
        const hash = (value: string) => createHash("sha256").update(value).digest("base64");
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": `sandbox allow-scripts; default-src 'none'; script-src 'sha256-${hash(script)}'; style-src 'sha256-${hash(style)}'; connect-src ${socket}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`,
        });
        res.end(readFileSync(new URL("viewer.html", source), "utf8").replace("{{STYLE}}", style).replace("{{SCRIPT}}", script).replace("{{.Socket}}", socket));
        return;
      }
      if (path.startsWith("/v1/") || path.startsWith("/__mock/") || path.startsWith("/auth/upstream/") || path.startsWith("/oauth/") || path.startsWith("/oauth2/") || path.startsWith("/.well-known/")) {
        if (!(await handleNode(req, res, ref.hs!, ref.origin))) {
          res.writeHead(404, { "Content-Type": "application/problem+json" });
          res.end(JSON.stringify({ type: "https://viakelso.com/errors/not_found", title: "not found", status: 404, code: "not_found" }));
        }
        return;
      }
      let file = normalize(join(dist, path));
      if (!file.startsWith(dist) || !statSync(file, { throwIfNoEntry: false })?.isFile()) file = join(dist, "index.html");
      res.writeHead(200, { ...security, "Content-Type": types[extname(file)] ?? "application/octet-stream", "Cache-Control": file.endsWith("index.html") ? "no-store" : "public, max-age=31536000, immutable" });
      res.end(readFileSync(file));
    })().catch((e: unknown) => {
      console.error(e);
      res.writeHead(500);
      res.end();
    });
  });
  // No idle timeout on kept-alive connections. Playwright's request client (page.request, which the tests and their
  // fixtures use) keeps idle sockets with no timeout of its own, and Node's agent then ignores the server's
  // Keep-Alive hint. With Node's default 5 s the server closed an idle socket just as a request reused it: one
  // test's requests a few seconds apart failed with ECONNRESET on a busy machine, whose late event loop runs the
  // server's timer and the next request in the same turn. The worker closes the server when it is done.
  server.keepAliveTimeout = 0;
  await new Promise<void>((r) => server.listen(port, "127.0.0.1", r));
  // localhost (not 127.0.0.1): a secure context and a valid WebAuthn RP ID.
  const origin = `http://localhost:${(server.address() as AddressInfo).port}`;
  const world = new World(origin);
  ref.origin = origin;
  ref.hs = handlers(world);
  const provider = await startProvider(world);
  server.on("close", () => provider.close());
  return { server, origin, world };
}
