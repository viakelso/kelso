import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

import { mockApi } from "./mock/vite-plugin.ts";

const headers = JSON.parse(readFileSync(new URL("./security-headers.json", import.meta.url), "utf8")) as Record<string, string>;
const csp = headers["Content-Security-Policy"] ?? "";
// frame-ancestors, report-uri and sandbox only work as a header; in a meta tag the browser ignores them and logs an
// error. The header (security-headers.json) carries the full policy.
export const metaCSP = (policy: string) =>
  policy
    .split(";")
    .map((d) => d.trim())
    .filter((d) => d && !/^(frame-ancestors|report-uri|sandbox)\b/.test(d))
    .join("; ");

// cspMeta writes the production CSP into the built index.html. Only at build: the dev server injects inline
// scripts (React refresh) that a strict CSP would block. The gateway also sends the CSP as a header.
function cspMeta(): Plugin {
  return {
    name: "kelso-csp-meta",
    apply: "build",
    transformIndexHtml: {
      order: "post",
      handler: () => [{ tag: "meta", attrs: { "http-equiv": "Content-Security-Policy", content: metaCSP(csp) }, injectTo: "head-prepend" }],
    },
  };
}

// sri adds Subresource Integrity hashes to the scripts and stylesheets index.html loads (22 Security requirements).
function sri(): Plugin {
  return {
    name: "kelso-sri",
    apply: "build",
    transformIndexHtml: {
      order: "post",
      handler(html, ctx) {
        const bundle = ctx.bundle ?? {};
        return html.replace(/<(script|link)\b([^>]*?)\s(src|href)="\/([^"]+)"([^>]*)>/g, (tag, el: string, pre: string, attr: string, file: string, post: string) => {
          const out = bundle[file];
          if (!out || /\bintegrity=/.test(tag)) return tag;
          const data = out.type === "chunk" ? out.code : out.source;
          const hash = createHash("sha384").update(data).digest("base64");
          return `<${el}${pre} ${attr}="/${file}" integrity="sha384-${hash}"${post}>`;
        });
      },
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), cspMeta(), sri(), mockApi()],
  build: {
    target: "es2022",
    modulePreload: { polyfill: false }, // no inline polyfill
    assetsInlineLimit: 0, // no data: scripts or styles
    sourcemap: false,
    // react-dom gets its own chunk: it carries React's resource hoisting (<style precedence>, <script async>), which
    // scripts/check-build.mjs exempts by chunk name. Our code cannot reach it: lint bans those JSX elements.
    rolldownOptions: {
      output: { codeSplitting: { groups: [{ name: "react-dom", test: /node_modules[\\/](\.pnpm[\\/])?(react-dom|scheduler)/ }] } },
    },
  },
  test: { environment: "node", include: ["src/**/*.test.{ts,tsx}"] },
});
