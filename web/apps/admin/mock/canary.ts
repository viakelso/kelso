// Canary secrets for the admin's tests, derived the same way as conformance/testkit/canary (Go): every value contains
// KELSOCANARY, so a test finds any leak by searching for one string.

import { createHash } from "node:crypto";

export const marker = "KELSOCANARY";

function tail(name: string, n: number): string {
  let h = createHash("sha256").update(`kelso-canary\u0000${name}`).digest();
  let s = h.toString("hex");
  while (s.length < n) {
    h = createHash("sha256").update(h).digest();
    s += h.toString("hex");
  }
  return s.slice(0, n);
}

/** canary returns "KELSOCANARY_<name>_<24 hex>" (canary.New). */
export const canary = (name: string) => `${marker}_${name}_${tail(name, 24)}`;
/** githubPAT returns a canary shaped like a GitHub classic token (canary.GitHubPAT). */
export const githubPAT = (name: string) => "ghp_" + marker + tail("gh:" + name, 36 - marker.length);
