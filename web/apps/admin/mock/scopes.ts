// The scopes the gateway enforces on each route, from the document's x-kelso-scopes (the gateway reads them there too),
// so a page that a member's session can't load fails here as it does in production. Not shipped: the build includes
// only src/.

import { readFileSync } from "node:fs";

const shape = (template: string) => template.replace(/\{[^}]*\}/g, "{}");

/** routeScopes maps "GET /v1/connections/{}" to the scopes, any of which the route needs; empty: any session. */
const routeScopes = ((): Map<string, string[]> => {
  const out = new Map<string, string[]>();
  let path = "";
  let method = "";
  for (const line of readFileSync(new URL("../../../../api/openapi/kelso.v1.yaml", import.meta.url), "utf8").split("\n")) {
    path = /^ {2}(\/\S+):$/.exec(line)?.[1] ?? path;
    method = /^ {4}(get|post|put|patch|delete):$/.exec(line)?.[1] ?? method;
    const scopes = /^ {6}x-kelso-scopes: \[(.*)\]$/.exec(line)?.[1];
    if (scopes !== undefined) out.set(`${method.toUpperCase()} ${shape(path)}`, scopes.split(",").map((s) => s.trim()).filter(Boolean));
  }
  if (!out.get("GET /v1/admin/brokers")?.length) throw new Error("no x-kelso-scopes read from the OpenAPI document");
  return out;
})();

/** missingScope is the scope a session with these scopes lacks for the route, or undefined when it may call it. */
export function missingScope(method: string, template: string, scopes: readonly string[]): string | undefined {
  const need = routeScopes.get(`${method} ${shape(template)}`) ?? [];
  return need.length && !need.some((s) => scopes.includes(s)) ? need[0] : undefined;
}
