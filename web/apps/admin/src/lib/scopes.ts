// Plain-language descriptions of the token scopes (05 Scopes), for the screens that grant or show them: the device
// confirm page, the Devices list and the agent login form. A scope the admin doesn't know is shown by name only.

import type { Lang } from "./permissions";

export interface ScopeInfo {
  /** Short title. */
  title: string;
  /** What a token with the scope can do, in a sentence. */
  detail: string;
  /** admin: changes how kelso itself is set up; decide: answers approvals. Both need more care before granting. */
  tier: "use" | "decide" | "admin";
}

export const scopeInfo: Record<string, ScopeInfo> = {
  "ops:read": { title: "Read through connections", detail: "Call operations that only read, such as listing issues or messages.", tier: "use" },
  "ops:write": { title: "Change things through connections", detail: "Ask for operations that change something. Policy still decides each one, and asks for approval where it says so.", tier: "use" },
  "catalog:read": { title: "See connections and operations", detail: "List the connections and the operations they offer.", tier: "use" },
  "approvals:wait": { title: "Wait for its own approvals", detail: "Follow the approvals its requests asked for. It can't decide them.", tier: "use" },
  "http:raw": { title: "Raw HTTP calls", detail: "Send HTTP requests a connection allows outside the catalog's operations. Only those that read, unless it may also change things.", tier: "use" },
  "graphql:raw": { title: "Raw GraphQL queries", detail: "Send GraphQL documents a connection allows outside the catalog's operations. Only those that read, unless it may also change things.", tier: "use" },
  "events:read": { title: "Read events", detail: "Read the events of the subscriptions it created.", tier: "use" },
  "events:watch": { title: "Create watches", detail: "Watch connections it may read for new events.", tier: "use" },
  "approvals:read": { title: "List approvals", detail: "List the approvals you may see, for apps that show them.", tier: "use" },
  "agents:mint": { title: "Give agents tokens", detail: "Hand narrower tokens to agents it runs (apps only).", tier: "use" },
  "content:release": { title: "Ask to release held content", detail: "Ask for items content screening withheld to be released.", tier: "use" },
  "approvals:read_all": { title: "See all your approvals", detail: "See every approval you may decide, with what it would do, not only the app's own requests, so the app can ask you to decide them. Only for an app your admin trusts with signed approval decisions.", tier: "decide" },
  "approvals:decide": { title: "Decide approvals", detail: "Approve or deny requests for you: with your passkey on kelso's page, or, for an app your admin trusts with signed approval decisions, after the app's own check.", tier: "decide" },
  "audit:read": { title: "Read the audit log", detail: "Read and verify the audit log, and list the connections it is about.", tier: "use" },
  "admin:policy": { title: "Change policy", detail: "Write and activate policy versions (each activation needs your passkey).", tier: "admin" },
  "admin:connections": { title: "Manage connections", detail: "Create, change and remove connections and their credentials.", tier: "admin" },
  "admin:personal_connections": { title: "Manage your personal connections", detail: "Create, change and remove your own personal connections and their credentials.", tier: "admin" },
  "admin:brokers": { title: "Manage brokers", detail: "Approve, move and revoke brokers and their groups.", tier: "admin" },
  "admin:users": { title: "Manage users", detail: "Invite users and change their roles.", tier: "admin" },
  "admin:apps": { title: "Manage apps", detail: "Register and remove apps that act for people.", tier: "admin" },
  "admin:audit": { title: "Erase audit content", detail: "Erase the content of audit entries (their hashes stay).", tier: "admin" },
  "admin:propose": { title: "Propose setup changes", detail: "Propose changes to policy, permissions, connections and brokers for you to review and confirm with your passkey. It changes nothing by itself.", tier: "admin" },
};

/** scopeTitle is a scope's short title, or the scope itself when unknown. */
export const scopeTitle = (s: string) => scopeInfo[s]?.title ?? s;

/** The scopes' titles and details per locale, for the screens that speak the browser's language (the Apps pages);
 * the tiers are English's. */
const scopeTexts: Record<Lang, Record<string, Pick<ScopeInfo, "title" | "detail">>> = { en: scopeInfo };

/** scopeIn is a scope's title and detail in lang, or undefined for a scope the admin doesn't know. */
export const scopeIn = (s: string, lang: Lang): Pick<ScopeInfo, "title" | "detail"> | undefined => scopeTexts[lang][s];

/** scopeTitleIn is scopeTitle in lang. */
export const scopeTitleIn = (s: string, lang: Lang) => scopeIn(s, lang)?.title ?? s;
