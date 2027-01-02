import { fileURLToPath } from "node:url";

import { defineConfig } from "vite";

// The connect page's script (src/connect-page), which the gateway embeds and serves inside its own page: one file, readable, with
// nothing in it that isn't used.
export default defineConfig({
  publicDir: false,
  build: {
    target: "es2023",
    minify: false,
    emptyOutDir: false,
    outDir: fileURLToPath(new URL("../../../gateway/internal/httpapi", import.meta.url)),
    lib: { entry: fileURLToPath(new URL("src/connect-page/index.ts", import.meta.url)), formats: ["iife"], name: "kelsoConnect", fileName: () => "connect_page.js" },
    rolldownOptions: { treeshake: { moduleSideEffects: false } },
  },
});
