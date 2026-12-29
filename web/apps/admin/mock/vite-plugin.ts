// The dev server's mock API: `pnpm dev` serves the admin with the mock gateway on the same origin. Loaded through
// Vite's SSR module loader, so the mock stays out of the production bundle and its config.

import type { Plugin, ViteDevServer } from "vite";

export function mockApi(): Plugin {
  return {
    name: "kelso-mock-api",
    apply: "serve",
    configureServer(server: ViteDevServer) {
      let ready: Promise<{ handle: (req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) => Promise<boolean> }> | undefined;
      server.middlewares.use((req, res, next) => {
        const path = (req.url ?? "/").split("?")[0]!;
        if (!path.startsWith("/v1/") && !path.startsWith("/__mock/") && !path.startsWith("/.well-known/") && !path.startsWith("/auth/upstream/")) return next();
        ready ??= (async () => {
          const world = (await server.ssrLoadModule("/mock/world.ts")) as typeof import("./world");
          const node = (await server.ssrLoadModule("/mock/server.ts")) as typeof import("./server");
          const origin = `http://localhost:${server.config.server.port ?? 5173}`;
          const w = new world.World(origin);
          const hs = world.handlers(w);
          await node.startProvider(w);
          console.log(`kelso mock API on ${origin}: enrol code ENR-MOCK-CODE`);
          return { handle: (rq, rs) => node.handleNode(rq, rs, hs, origin) };
        })();
        void ready.then((r) => r.handle(req, res)).then((ok) => (ok ? undefined : next()), next);
      });
    },
  };
}
