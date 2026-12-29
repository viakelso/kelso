// The web admin's only Trusted Types policy. The CSP allows exactly this policy name ("trusted-types kelso") and
// requires Trusted Types for every script sink, so any innerHTML, eval-like or script-URL assignment that doesn't go
// through here throws. The admin renders with React and needs no HTML sinks: createHTML and createScript always
// refuse; createScriptURL allows only same-origin /assets/ URLs (Vite's lazy chunks).

export const policyName = "kelso";

export interface KelsoPolicy {
  createHTML(input: string): never;
  createScript(input: string): never;
  createScriptURL(input: string): string;
}

export function scriptURL(input: string, origin: string): string {
  const u = new URL(input, origin);
  if (u.origin !== origin || !u.pathname.startsWith("/assets/")) {
    throw new TypeError(`kelso: script URL refused: ${u.pathname}`);
  }
  return u.href;
}

export function rules(origin: string): KelsoPolicy {
  return {
    createHTML: () => {
      throw new TypeError("kelso: HTML sinks are not allowed");
    },
    createScript: () => {
      throw new TypeError("kelso: script sinks are not allowed");
    },
    createScriptURL: (input) => scriptURL(input, origin),
  };
}

interface TrustedTypesFactory {
  createPolicy(name: string, rules: KelsoPolicy): unknown;
}

/** installPolicy registers the policy once, when the browser supports Trusted Types. */
export function installPolicy(w: { trustedTypes?: TrustedTypesFactory; location: { origin: string } }): unknown {
  return w.trustedTypes?.createPolicy(policyName, rules(w.location.origin));
}
