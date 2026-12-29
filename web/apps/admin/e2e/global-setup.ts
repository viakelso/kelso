// Checks that the production build is there: each worker serves it with its own mock server (fixtures.ts, mockServer).
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

export default function globalSetup(): void {
  const dist = fileURLToPath(new URL("../dist", import.meta.url));
  if (!existsSync(`${dist}/index.html`)) throw new Error("dist/ is missing: run `pnpm build` before the e2e tests");
}
