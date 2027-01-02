import type { Schemas } from "@kelso/sdk-ts";

import type { Ctx } from "./apps";
import { MockError } from "./verify";

type Profile = Schemas["BrowserProfile"];
type Route = (method: "GET" | "POST" | "DELETE", template: string, opts: { stepUp?: boolean; status?: number; stepUpExcept?: (body: unknown, params: Record<string, string>) => boolean }, fn: (c: Ctx) => unknown) => void;

export class BrowserProfilesWorld {
  items = new Map<string, Profile>();
  signIns = new Map<string, Schemas["BrowserPersonSession"]>();
  workers: Schemas["BrowserProfileWorker"][] = [];
  hosts: Schemas["BrowserHost"][] = [];
  seed() {
    this.hosts = [];
    this.items.clear();
    this.signIns.clear();
    this.workers = [{ id: "brh_homehomehomehomehomehomeho", name: "home", scope: "personal" }];
  }
}

/** Profile metadata only: no cookies, browser addresses or image data in the mock. */
export function browserProfileRoutes(w: BrowserProfilesWorld, user: () => string, route: Route) {
  const shown = (v: Profile): Profile => ({ ...v, ...(v.worker ? { worker_status: w.hosts.find((h) => h.id === v.worker)?.status ?? "active" } : {}) });
  const get = (ref: string) => {
    const v = w.items.get(ref) ?? [...w.items.values()].find((x) => x.label === ref);
    if (!v) throw new MockError(404, "not_found", "browser profile");
    return v;
  };
  route("GET", "/v1/browser-profiles/{profile}/sign-in", {}, (c) => {
    const v = get(c.params.profile!);
    return w.signIns.get(v.id) ?? { profile: v.id, busy: false, saved: false, used: false };
  });
  route("POST", "/v1/browser-profiles/{profile}/sign-in", { stepUp: true }, (c) => {
    const v = get(c.params.profile!);
    const b = c.body as { length_s?: number; clean?: boolean };
    const before = w.signIns.get(v.id);
    if (b.clean === undefined && before?.used && (!before.state || before.state === "ended")) throw new MockError(400, "invalid_input", "clean");
    const s: Schemas["BrowserPersonSession"] = { profile: v.id, session: "brs_person", state: "person", ends_at: new Date(Date.now() + (b.length_s ?? 900) * 1000).toISOString(), busy: false, saved: false, used: true };
    w.signIns.set(v.id, s);
    return s;
  });
  route("POST", "/v1/browser-profiles/{profile}/sign-in/end", {}, (c) => {
    const v = get(c.params.profile!);
    const s = w.signIns.get(v.id);
    if (!s) throw new MockError(404, "not_found");
    s.state = "ended"; s.saved = true;
    return s;
  });
  route("GET", "/v1/admin/browser-hosts", {}, () => ({ items: w.hosts, complete: true }));
  route("POST", "/v1/admin/browser-hosts/{host}/pause", { stepUp: true }, (c) => {
    const h = w.hosts.find((h) => h.id === c.params.host);
    if (!h) throw new MockError(404, "not_found", "worker");
    h.status = "paused";
    w.workers = w.workers.filter((x) => x.id !== h.id);
    return { host: h, unreached: [] };
  });
  route("POST", "/v1/admin/browser-hosts/{host}/resume", { stepUp: true }, (c) => {
    const h = w.hosts.find((h) => h.id === c.params.host);
    if (!h) throw new MockError(404, "not_found", "worker");
    h.status = "active";
    w.workers.push({ id: h.id, name: h.name, scope: h.scope });
    return h;
  });
  route("GET", "/v1/browser-profiles", {}, () => ({ items: [...w.items.values()].filter((v) => !v.deleted_at && !v.dismissed_at).map(shown), workers: w.workers }));
  route("GET", "/v1/browser-profiles/{profile}", {}, (c) => shown(get(c.params.profile!)));
  route("POST", "/v1/browser-profiles", { stepUp: true, status: 201 }, (c) => {
    const b = c.body as Schemas["BrowserProfileCreate"];
    if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(b.label)) throw new MockError(400, "invalid_input", "label");
    if ([...w.items.values()].some((v) => v.label === b.label)) throw new MockError(409, "conflict", "the label is used");
    const worker = b.worker ? w.workers.find((h) => h.id === b.worker || h.name === b.worker) : w.workers.length === 1 ? w.workers[0] : undefined;
    if (!worker) throw new MockError(404, "not_found", "browser worker");
    const id = "con_" + crypto.randomUUID().replaceAll("-", "").slice(0, 26);
    const v: Profile = { id, label: b.label, scope: b.shared ? "shared" : "personal", ...(b.shared ? {} : { owner: user() }), worker: worker.id, worker_name:worker.name, operator:worker.operator, status: "active", hosts: b.hosts ?? ["*"], can_manage: true, can_release: true, uncertain: [], deletion_failed: false };
    w.items.set(id, v);
    return v;
  });
  route("POST", "/v1/browser-profiles/{profile}/settings", { stepUp: true, stepUpExcept: (body, params) => {
    const b = body as { paused?: boolean; hosts?: string[] };
    const v = get(params.profile!);
    return b.paused !== false && (!b.hosts || b.hosts.every((h) => v.hosts.includes(h)));
  } }, (c) => {
    const v = get(c.params.profile!);
    const b = c.body as { label?: string; paused?: boolean; hosts?: string[]; dismiss?: boolean };
    if (!v.can_manage) throw new MockError(403, "policy_denied");
    if (b.dismiss) {
      if (v.status !== "removed") throw new MockError(409, "conflict");
      v.dismissed_at ??= new Date().toISOString();
      return v;
    }
    if (v.status === "removed") throw new MockError(409, "conflict");
    if (b.label && !/^[a-z0-9][a-z0-9-]{0,62}$/.test(b.label)) throw new MockError(400, "invalid_input", "label");
    if (b.label) v.label = b.label;
    if (b.hosts) v.hosts = b.hosts;
    if (b.paused !== undefined) v.status = b.paused ? "disabled" : "active";
    return v;
  });
  route("DELETE", "/v1/browser-profiles/{profile}", { stepUp: true }, (c) => {
    const v = get(c.params.profile!);
    if (!v.can_manage) throw new MockError(403, "policy_denied");
    v.status = "removed";
    if (v.worker) v.deletion_requested_at ??= new Date().toISOString();
    return v;
  });
  route("GET", "/v1/browser-profiles/{profile}/uncertain", {}, (c) => ({ uncertain: get(c.params.profile!).uncertain }));
  route("POST", "/v1/browser-profiles/{profile}/release", { stepUp: true }, (c) => {
    const v = get(c.params.profile!);
    const b = c.body as { run: string; accept_risk: boolean };
    if (!v.can_release) throw new MockError(403, "policy_denied");
    if (!b.accept_risk) throw new MockError(400, "invalid_input", "the old browser may still run");
    const u = v.uncertain.find((u) => u.run && u.run === b.run && !u.released_by);
    if (!u) throw new MockError(409, "conflict", "the uncertain run changed");
    u.released_by = user();
    return { uncertain: v.uncertain };
  });
}
