// Sign-in and confirmations (ADR-0026, ADR-0027): the workspace's identity provider and how step-ups and
// approvals are confirmed. Every change here is a step-up in the current method, and the floor passkey's too under
// floor_passkey.
//
//   - The method (passkey, a fresh sign-in at the provider, or per person: a passkey from anyone who has one, the
//     provider from anyone without, each confirmation there proving acr_any/amr_any itself) changes only with a second
//     owner or admin: an owner asks,
//     the gateway holds the change (202, kelso.settings.confirmations@1) and another owner or admin approves it in
//     their inbox. A workspace with one owner or admin changes it on the gateway host (host_only).
//   - Switching to a method that confirms at the provider (upstream, per_person) shows every trade-off of ADR-0027 §6 first, each with a stable key (data-tradeoff),
//     and asks for the floor passkey choice; nothing is preselected.
//   - Accepting providers whose sign-in may be a password alone needs a typed acknowledgement (refused by default).
//   - The provider: its pinned hosts, what it must prove, and a warning before a client change at a provider with
//     pairwise subjects. In the provider method its issuer and client change only on the host. A change that weakens
//     what the provider must prove is held for a second owner or admin (202, kelso.settings.idp@1).
//
// English only, as the other identity pages.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, Dialog, Field, Input, PlainText, Select, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { type ReactNode, useId, useState } from "react";

import { Link } from "../lib/router";
import { useSession } from "../lib/session";
import { BackLink, Command, ErrorAlert, HostCode, Loading, Page, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";

type Settings = Schemas["ConfirmationSettings"];
type Provider = Schemas["IdentityProvider"];
type Approval = Schemas["Approval"];

/**
 * tradeOffs are what an admin is told before switching to the provider (ADR-0027 §6), one line each, by a stable key
 * the tests and translations name.
 */
export const tradeOffs: { key: string; text: string }[] = [
  { key: "provider_acts_as_user", text: "Anyone who can complete a fresh sign-in at the provider as a user can approve and widen as that user: the person, the provider's administrators, and anyone who takes over the provider or the user's provider credentials." },
  { key: "phishing", text: "A confirmation is only as phishing-resistant as the provider's sign-in. By default kelso refuses providers whose sign-in it can't tell from a password alone: what the provider must prove (acr or amr) has to be set, and a sign-in by password alone is refused." },
  { key: "provider_page", text: "The provider's page doesn't show what is being approved; kelso's page does, as with passkeys." },
  { key: "quorum", text: "A quorum and the second person of the two-person rule count linked users, whom the provider can impersonate together: without the floor passkey, two people confirming is no defence against the provider." },
  { key: "silent_sso", text: "A provider that signs users in without asking them (single sign-on that ignores prompt=login) gives a fresh sign-in without the person: require interactive methods in amr and make the provider re-authenticate." },
  { key: "outage", text: "While the provider can't be reached, every approval and step-up stops. Nothing falls back; recovery is the host command." },
  { key: "evidence", text: "A decision verifies offline only as long as the provider's signing key wasn't compromised, and only against the key the gateway recorded." },
  { key: "floor_choice", text: "Choose whether floor actions (risky ops, widening policy, the two-person rule, these settings, passkeys) also need a passkey. Recommended wherever the approvers of floor ops have passkeys." },
];

/** ackPhrase is what an owner types to accept providers whose sign-in may be a password alone. */
export const ackPhrase = "accept password-only sign-ins";

/** settingName is a confirmation setting as the page names it. */
export function settingName(m: Schemas["ConfirmSetting"] | undefined): string {
  switch (m) {
    case "passkey":
      return "passkey";
    case "upstream":
      return "identity provider";
    default:
      return "each person's strongest";
  }
}

/** hostsOf reads the hosts an upstream_hosts_changed refusal names (its detail lists them after the last colon). */
export function hostsOf(e: unknown): string[] | null {
  if (!(e instanceof ApiError) || e.code !== "upstream_hosts_changed") return null;
  const d = e.problem?.detail ?? "";
  const i = d.lastIndexOf(":");
  if (i < 0) return [];
  return d
    .slice(i + 1)
    .split(",")
    .map((h) => h.trim())
    .filter(Boolean);
}

/** list turns "a, b c" into ["a", "b", "c"], and back. */
const list = (s: string) => s.split(/[\s,]+/).filter(Boolean);
const unlist = (v: readonly string[] | undefined) => (v ?? []).join(", ");

/** Held tells the requester who decides a held change. */
function Held({ a, what }: { a: Approval; what: string }) {
  return (
    <Alert data-testid="held" data-approval={a.id}>
      <div className="flex flex-col gap-1">
        <p className="font-medium">Waiting for a second owner or admin</p>
        <p>
          {what} is held as <Code>{a.id}</Code> until another owner or admin approves it in their inbox; you can't approve your own request. Nothing changes until then.
        </p>
        <p>
          <Link to={`/approvals/${a.id}`} className="font-medium underline underline-offset-4">
            Open the approval
          </Link>
        </p>
      </div>
    </Alert>
  );
}

/** Choice is one radio option shown as a card: a title and what it means. */
function Choice({ name, value, checked, onChange, title, children, testid }: { name: string; value: string; checked: boolean; onChange: (v: string) => void; title: string; children: ReactNode; testid?: string }) {
  const id = useId();
  return (
    <label
      htmlFor={id}
      data-testid={testid}
      className="flex cursor-pointer gap-3 rounded-lg border p-3 text-sm transition-colors hover:bg-accent/50 has-[:checked]:border-primary has-[:checked]:bg-accent/40 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-ring"
    >
      <input id={id} type="radio" name={name} value={value} checked={checked} onChange={() => onChange(value)} className="mt-0.5 size-4 shrink-0 accent-primary" />
      <span className="flex min-w-0 flex-col gap-0.5">
        <span className="font-medium">{title}</span>
        <span className="text-muted-foreground">{children}</span>
      </span>
    </label>
  );
}

function hostOnly(e: unknown): boolean {
  return e instanceof ApiError && e.code === "host_only";
}

/** ConfirmationsCard shows and changes how the workspace confirms; cur is the page's one load of the settings. */
export function ConfirmationsCard({ provider, cur }: { provider: Provider | undefined; cur: ReturnType<typeof useLoad<Settings>> }) {
  const { api, me } = useSession();
  const stepUp = useStepUp();
  const c = cur.data;
  const [method, setMethod] = useState<Schemas["ConfirmSetting"] | undefined>(undefined);
  const [floor, setFloor] = useState<"on" | "off" | undefined>(undefined);
  const [pwd, setPwd] = useState<boolean | undefined>(undefined);
  const [typed, setTyped] = useState("");
  const [read, setRead] = useState(false);
  const [held, setHeld] = useState<Approval | null>(null);
  const [same, setSame] = useState(false);
  // The form starts from the settings in force; a switch to the provider asks for the floor choice afresh.
  const m = method ?? c?.method ?? "per_person";
  const switching = c !== undefined && m !== c.method;
  const f = floor ?? (c !== undefined && c.method !== "passkey" && !switching ? (c.floor_passkey ? "on" : "off") : undefined);
  const p = pwd ?? c?.allow_password_only ?? false;
  // upstream: the settings that confirm at the provider (upstream for everyone, per_person for whoever proves it).
  const upstream = m !== "passkey";
  const newPwd = upstream && p && !c?.allow_password_only;
  const acked = !newPwd || typed.trim().toLowerCase() === ackPhrase;
  // Nothing to ask while the form says what is in force: a step-up (at the provider, a round trip) for no change.
  const changed = c !== undefined && (switching || (upstream && ((f === "on") !== (c.floor_passkey ?? false) || p !== (c.allow_password_only ?? false))));
  const ready = c !== undefined && changed && (!upstream || (f !== undefined && (read || !switching))) && acked;
  const isOwner = me?.roles.includes("owner") ?? false;
  const save = useAction(async () => {
    setHeld(null);
    setSame(false);
    const next: Settings = { method: m, floor_passkey: upstream ? f === "on" : false, allow_password_only: upstream ? p : false, ...(newPwd ? { acknowledged: true } : {}) };
    const lines = [
      { label: "Method", value: `${settingName(c?.method)} → ${settingName(m)}` },
      ...(upstream ? [{ label: "Floor passkey", value: next.floor_passkey ? "on" : "off" }] : []),
      ...(upstream ? [{ label: "Password-only providers", value: next.allow_password_only ? "accepted" : "refused" }] : []),
    ];
    const r = await api.putConfirmationSettings(next, stepUp({ title: "Change how confirmations work", lines }));
    if ("held" in r) setHeld(r.held);
    else setSame(true);
    cur.reload();
  });
  return (
    <Card data-testid="confirmations-card">
      <CardHeader>
        <CardTitle>How confirmations work</CardTitle>
        <CardDescription>
          Step-ups, approvals, device sign-ins and app consents are confirmed with a passkey, at the identity provider, or for each person by the strongest they have. A passkey is taken from
          anyone who has one unless the workspace confirms at the provider only.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {cur.loading && !c ? <Loading what="the confirmation settings" /> : null}
        <ErrorAlert error={cur.error} />
        {c ? (
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm" data-testid="confirmations-now">
            <dt className="text-muted-foreground">Now</dt>
            <dd>
              <Badge variant={c.method === "upstream" ? "warning" : "secondary"}>{settingName(c.method)}</Badge>
            </dd>
            {c.method !== "passkey" ? (
              <>
                <dt className="text-muted-foreground">Floor passkey</dt>
                <dd>{c.floor_passkey ? "on: floor actions need a passkey as well" : "off: the provider alone confirms floor actions"}</dd>
                <dt className="text-muted-foreground">Password-only</dt>
                <dd>{c.allow_password_only ? "accepted" : "refused"}</dd>
              </>
            ) : null}
            <dt className="text-muted-foreground">Changed</dt>
            <dd>{c.method_changed_at ? when(c.method_changed_at) : "never"}</dd>
          </dl>
        ) : null}
        {c !== undefined && c.method !== "passkey" && c.allow_password_only ? (
          <Alert variant="warning" data-testid="password-only-holds">
            Providers whose sign-in may be a password alone are accepted: a stolen password confirms approvals and changes. Refuse them again here.
          </Alert>
        ) : null}
        {c ? (
          <form
            className="flex flex-col gap-4"
            onSubmit={(e) => {
              e.preventDefault();
              void save.run();
            }}
          >
            <fieldset className="flex flex-col gap-2">
              <legend className="mb-2 text-sm font-medium">Confirm with</legend>
              <div className="grid gap-2 sm:grid-cols-3">
                <Choice name="method" value="per_person" checked={m === "per_person"} onChange={() => setMethod("per_person")} title="Each person's strongest" testid="method-per_person">
                  A passkey from anyone who has one; anyone without confirms at the provider, and each confirmation there must carry what it must (acr or amr below) itself. The default; with nothing set at the provider, the same as passkeys.
                </Choice>
                <Choice name="method" value="passkey" checked={m === "passkey"} onChange={() => setMethod("passkey")} title="A passkey" testid="method-passkey">
                  Bound to the exact request, phishing-resistant, and verified by kelso alone, for everyone.
                </Choice>
                <Choice name="method" value="upstream" checked={m === "upstream"} onChange={() => setMethod("upstream")} title="The identity provider" testid="method-upstream">
                  A fresh sign-in at the provider for everyone, bound to the exact request. For people and browsers without passkeys.
                </Choice>
              </div>
            </fieldset>
            {m === "upstream" && !provider ? (
              <Alert variant="destructive">There is no identity provider yet. Add one below before switching to it.</Alert>
            ) : null}
            {upstream ? (
              <div className="flex flex-col gap-3 rounded-lg border p-3" data-testid="tradeoffs">
                <p className="text-sm font-medium">What changes with the identity provider</p>
                <ul className="flex list-disc flex-col gap-1.5 pl-5 text-sm">
                  {tradeOffs.map((t) => (
                    <li key={t.key} data-tradeoff={t.key}>
                      {t.text}
                    </li>
                  ))}
                </ul>
                {switching ? (
                  <label className="flex items-start gap-2 text-sm">
                    <input type="checkbox" className="mt-0.5 size-4 accent-primary" checked={read} onChange={(e) => setRead(e.target.checked)} data-key="tradeoffs-read" />
                    <span>I have read what changes.</span>
                  </label>
                ) : null}
              </div>
            ) : null}
            {upstream ? (
              <fieldset className="flex flex-col gap-2" data-testid="floor-choice">
                <legend className="mb-2 text-sm font-medium">Floor actions</legend>
                <div className="grid gap-2 sm:grid-cols-2">
                  <Choice name="floor" value="on" checked={f === "on"} onChange={() => setFloor("on")} title="Provider, then a passkey" testid="floor-on">
                    Recommended where the approvers of floor ops have passkeys: whoever controls the provider still lacks the passkeys.
                  </Choice>
                  <Choice name="floor" value="off" checked={f === "off"} onChange={() => setFloor("off")} title="The provider alone" testid="floor-off">
                    For workspaces without passkeys. The provider can then confirm everything, floor actions too.
                  </Choice>
                </div>
              </fieldset>
            ) : null}
            {upstream ? (
              <div className="flex flex-col gap-2">
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-0.5 size-4 accent-primary" checked={p} onChange={(e) => setPwd(e.target.checked)} data-key="allow-password-only" />
                  <span>Accept providers whose sign-in may be a password alone (refused by default).</span>
                </label>
                {newPwd ? (
                  <Field label={`Type “${ackPhrase}” to confirm`} htmlFor="pwd-ack" hint="A stolen password would then approve and widen as its user.">
                    <Input id="pwd-ack" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
                  </Field>
                ) : null}
              </div>
            ) : null}
            <p className="text-xs text-muted-foreground">
              A change of these settings ends every open confirmation and unsigned approval statement. A change of the method shows every user a notice for 7 days.
              {m === "passkey" && switching ? " Switching to passkeys needs a passkey of your own; people without one get an enrol code on the gateway host (kelso-gateway admin enrol-code)." : ""}
            </p>
            {!isOwner ? <p className="text-sm text-muted-foreground">Only an owner asks for this change; another owner or admin approves it.</p> : null}
            <div className="flex flex-wrap gap-2">
              <Button type="submit" disabled={!ready || save.busy || !isOwner}>
                {save.busy ? "Asking…" : "Ask for this change"}
              </Button>
            </div>
            {held ? <Held a={held} what="The change" /> : null}
            {same ? <Alert>These are the settings in force: nothing changed.</Alert> : null}
            {hostOnly(save.error) ? (
              <Alert variant="warning" data-testid="host-only">
                <div className="flex flex-col gap-2">
                  <p>This workspace has one owner or admin, so nobody else can approve the change. Make it on the gateway host:</p>
                  <Command label="On the gateway host:" command={upstream ? `kelso-gateway admin confirmations set upstream --floor-passkey ${f ?? "on"}` : "kelso-gateway admin confirmations set passkey"} />
                </div>
              </Alert>
            ) : (
              <ErrorAlert error={save.error} />
            )}
          </form>
        ) : null}
      </CardContent>
    </Card>
  );
}

interface Form {
  display_name: string;
  issuer: string;
  client_id: string;
  client_auth: Provider["client_auth"];
  client_secret: string;
  acr_values: string;
  extra_scopes: string;
  acr_any: string;
  amr_any: string;
  skew_seconds: string;
  recheck_interval_seconds: string;
  reauth_interval_seconds: string;
  signin_prompt_login: boolean;
  offline_access: boolean;
  allow_private_network: boolean;
  events_secret: string;
  events_secret_clear: boolean;
  events_jwt: boolean;
  events_subject: string;
  events_type: string;
}

function formOf(p: Provider | undefined): Form {
  return {
    display_name: p?.display_name ?? "",
    issuer: p?.issuer ?? "",
    client_id: p?.client_id ?? "",
    client_auth: p?.client_auth ?? "client_secret_basic",
    client_secret: "",
    acr_values: unlist(p?.acr_values),
    extra_scopes: unlist(p?.extra_scopes),
    acr_any: unlist(p?.acr_any),
    amr_any: unlist(p?.amr_any),
    skew_seconds: String(p?.skew_seconds ?? 60),
    recheck_interval_seconds: String(p?.recheck_interval_seconds ?? 3600),
    reauth_interval_seconds: String(p?.reauth_interval_seconds ?? 604800),
    signin_prompt_login: p?.signin_prompt_login ?? false,
    offline_access: p?.offline_access ?? false,
    allow_private_network: p?.allow_private_network ?? false,
    events_secret: "",
    events_secret_clear: false,
    events_jwt: p?.events_jwt ?? false,
    events_subject: p?.events_subject && p.events_subject !== "/sub" ? p.events_subject : "",
    events_type: p?.events_type && p.events_type !== "/type" ? p.events_type : "",
  };
}

function inputOf(f: Form, accept?: string[]): Schemas["IdentityProviderInput"] {
  return {
    ...(f.display_name.trim() ? { display_name: f.display_name.trim() } : {}),
    issuer: f.issuer.trim(),
    client_id: f.client_id.trim(),
    client_auth: f.client_auth,
    ...(f.client_secret ? { client_secret: f.client_secret } : {}),
    acr_values: list(f.acr_values),
    extra_scopes: list(f.extra_scopes),
    acr_any: list(f.acr_any),
    amr_any: list(f.amr_any),
    skew_seconds: Number(f.skew_seconds),
    recheck_interval_seconds: Number(f.recheck_interval_seconds),
    reauth_interval_seconds: Number(f.reauth_interval_seconds),
    signin_prompt_login: f.signin_prompt_login,
    offline_access: f.offline_access,
    allow_private_network: f.allow_private_network,
    ...(f.events_secret ? { events_secret: f.events_secret } : f.events_secret_clear ? { events_secret: "" } : {}),
    events_jwt: f.events_jwt,
    events_subject: f.events_subject.trim(),
    events_type: f.events_type.trim(),
    ...(accept ? { accept_hosts: accept } : {}),
  };
}

/** acceptsMore is the gateway's: a claim list that required something accepts more when emptied or widened. */
function acceptsMore(cur: readonly string[] | undefined, next: readonly string[] | undefined): boolean {
  const c = cur ?? [];
  const n = next ?? [];
  return c.length !== 0 && (n.length === 0 || n.some((x) => !c.includes(x)));
}

type Held = Pick<Provider, "issuer" | "client_id" | "client_auth" | "extra_scopes" | "acr_any" | "amr_any" | "skew_seconds">;

/** sameScopes compares two scope lists as sets, as the gateway does. */
function sameScopes(a: readonly string[] | undefined, b: readonly string[] | undefined): boolean {
  const x = [...new Set(a ?? [])].sort();
  const y = [...new Set(b ?? [])].sort();
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

/**
 * heldReasons says why a change of cur (absent: an addition) waits for a second owner or admin, as the gateway's
 * upstream.heldOf does (ADR-0027 §4): an addition; a new issuer, client or client authentication; other extra scopes
 * (a scope may pick whom the provider signs in); accepting more acr or amr; a larger skew; new hosts. A held change carries no secret: it is set by a change of its own once it ran.
 */
export function heldReasons(cur: Held | undefined, next: Schemas["IdentityProviderInput"], acceptHosts?: readonly string[]): string[] {
  if (!cur) return ["create"];
  const out: string[] = [];
  if (next.issuer !== cur.issuer) out.push("issuer");
  if (next.client_id !== cur.client_id) out.push("client_id");
  if (next.client_auth !== cur.client_auth) out.push("client_auth");
  if (!sameScopes(cur.extra_scopes, next.extra_scopes)) out.push("extra_scopes");
  if (acceptsMore(cur.acr_any, next.acr_any)) out.push("acr_any");
  if (acceptsMore(cur.amr_any, next.amr_any)) out.push("amr_any");
  if (next.skew_seconds > (cur.skew_seconds ?? 0)) out.push("skew_seconds");
  if (acceptHosts?.length) out.push("accept_hosts");
  return out;
}

/** ProviderForm adds the provider or changes it. */
function ProviderForm({ p, etag, method, onDone, onCancel }: { p: Provider | undefined; etag: string | undefined; method: Schemas["ConfirmSetting"]; onDone: (r: { provider?: Provider; held?: Approval }) => void; onCancel?: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [f, setF] = useState<Form>(() => formOf(p));
  const set = <K extends keyof Form>(k: K, v: Form[K]) => setF((x) => ({ ...x, [k]: v }));
  const [hosts, setHosts] = useState<string[] | null>(null);
  // In the provider method the issuer and client change only on the host: whoever controls the provider would
  // otherwise confirm a switch to a provider they also control (ADR-0027 §4).
  const locked = p !== undefined && method !== "passkey";
  const newClient = p !== undefined && (f.client_id.trim() !== p.client_id || f.client_auth !== p.client_auth) && f.issuer.trim() === p.issuer;
  const newIssuer = p !== undefined && f.issuer.trim() !== p.issuer;
  const skew = Number(f.skew_seconds);
  const positive = (v: string) => Number.isInteger(Number(v)) && Number(v) >= 1;
  // The gateway checks every value again; the page only keeps a form it would refuse from being sent.
  const valid =
    f.issuer.trim().startsWith("https://") &&
    f.client_id.trim() !== "" &&
    Number.isInteger(skew) &&
    skew >= 0 &&
    skew <= 120 &&
    positive(f.recheck_interval_seconds) &&
    positive(f.reauth_interval_seconds);
  // A change that waits for a second owner or admin carries no secret: the field gives way to saying so.
  const held = heldReasons(p, inputOf(f)).length > 0;
  const save = useAction(async (accept?: string[]) => {
    setHosts(null);
    const willHold = heldReasons(p, inputOf(f), accept).length > 0;
    const body = inputOf(willHold ? { ...f, client_secret: "", events_secret: "", events_secret_clear: false } : f, accept);
    const lines = [
      { label: "Issuer", value: body.issuer },
      { label: "Client", value: `${body.client_id} (${body.client_auth})` },
      ...(body.extra_scopes?.length ? [{ label: "Extra scopes", value: unlist(body.extra_scopes) }] : []),
      ...(body.acr_any?.length ? [{ label: "acr must be one of", value: unlist(body.acr_any) }] : []),
      ...(body.amr_any?.length ? [{ label: "amr must include one of", value: unlist(body.amr_any) }] : []),
      { label: "Clock skew", value: `${body.skew_seconds ?? 60} s` },
      ...(body.events_secret !== undefined ? [{ label: "Deprovisioning events secret", value: body.events_secret ? "set" : "removed" }] : []),
      ...(body.events_jwt && !p?.events_jwt ? [{ label: "Deprovisioning events", value: "also Security Event Tokens signed by the provider's keys" }] : []),
      ...((body.events_subject || "/sub") !== (p?.events_subject ?? "/sub") ? [{ label: "Subject in an event", value: body.events_subject || "/sub" }] : []),
      ...(accept ? [{ label: "Accept hosts", value: accept.join(", ") }] : []),
    ];
    try {
      if (!p) {
        onDone(await api.createIdentityProvider(body, crypto.randomUUID(), stepUp({ title: "Add an identity provider", lines })));
      } else {
        const r = await api.updateIdentityProvider(p.id, body, etag, stepUp({ title: `Change identity provider ${p.display_name ?? p.issuer}`, lines }));
        onDone("held" in r ? { held: r.held } : { provider: r.provider });
      }
    } catch (e) {
      const h = hostsOf(e);
      if (h) setHosts(h);
      throw e;
    }
  });
  const text = (k: keyof Form, label: string, hint?: string, disabled?: boolean, extra?: Partial<Parameters<typeof Input>[0]>) => (
    <Field label={label} htmlFor={`idp-${k}`} {...(hint ? { hint } : {})}>
      <Input id={`idp-${k}`} value={f[k] as string} onChange={(e) => set(k, e.target.value as never)} disabled={disabled} autoComplete="off" spellCheck={false} {...extra} />
    </Field>
  );
  return (
    <form
      className="flex flex-col gap-3"
      data-testid="provider-form"
      onSubmit={(e) => {
        e.preventDefault();
        void save.run();
      }}
    >
      {text("display_name", "Name (optional)", "Shown on the sign-in button and in the audit log.", false, { maxLength: 64 })}
      {text("issuer", "Issuer", "The provider's https issuer URL; its discovery document must name exactly this issuer.", locked, { inputMode: "url" })}
      <div className="grid gap-3 sm:grid-cols-2">
        {text("client_id", "Client id", undefined, locked)}
        <Field label="Client authentication" htmlFor="idp-client_auth">
          <Select id="idp-client_auth" value={f.client_auth} onChange={(e) => set("client_auth", e.target.value as Form["client_auth"])} disabled={locked}>
            <option value="client_secret_basic">Client secret</option>
            <option value="private_key_jwt">Private key (kelso makes one of a type the provider takes)</option>
          </Select>
        </Field>
      </div>
      {locked ? (
        <p className="text-xs text-muted-foreground" data-testid="host-only-client">
          While confirmations use the provider, its issuer and client change only on the gateway host: <HostCode command="kelso-gateway admin upstream set" />.
        </p>
      ) : null}
      {f.client_auth === "client_secret_basic" && !held
        ? text("client_secret", p?.client_secret_set === false ? "Client secret (not set yet)" : "Client secret (empty keeps it)", "Write-only: sealed under the workspace key, never shown again.", false, { type: "password", autoComplete: "new-password" })
        : null}
      {f.client_auth === "client_secret_basic" && held ? (
        <p className="text-xs text-muted-foreground" data-testid="secret-held">
          {p ? "This change waits for a second owner or admin and carries no client secret" : "Adding a provider waits for a second owner or admin and carries no client secret"}: set it once
          {p ? " the change ran" : " the provider is added"}, with a change of its own. Until then nobody can sign in through it.
        </p>
      ) : null}
      <div className="grid gap-3 sm:grid-cols-3">
        {text("acr_values", "acr requested", "Asked of the provider (acr_values).")}
        {text("acr_any", "acr accepted", "A confirmation's acr must be one of these. Sign-in strength is the provider's policy.")}
        {text("amr_any", "amr accepted", "A confirmation's amr must include one of these, such as hwk or mfa. Sign-in strength is the provider's policy.")}
      </div>
      {text("extra_scopes", "Extra scopes (optional)", "Asked for beside openid on every sign-in and confirmation, such as a scope that picks your organisation at the provider. Space or comma separated.")}
      <details className="rounded-lg border p-3 text-sm">
        <summary className="cursor-pointer font-medium">More settings</summary>
        <div className="mt-3 flex flex-col gap-3">
          {text("skew_seconds", "Clock skew, seconds (0–120)", undefined, false, { inputMode: "numeric" })}
          <div className="grid gap-3 sm:grid-cols-2">
            {text("recheck_interval_seconds", "Recheck linked users every, seconds", "How often kelso asks the provider whether a linked user still signs in there.", false, { inputMode: "numeric" })}
            {text("reauth_interval_seconds", "Without a refresh token, sign in again every, seconds", undefined, false, { inputMode: "numeric" })}
          </div>
          {(
            [
              ["signin_prompt_login", "Ask the person to sign in at the provider at every kelso sign-in (prompt=login)"],
              ["offline_access", "Ask for a refresh token, so kelso rechecks linked users at the provider"],
              ["allow_private_network", "The provider is on a private network"],
            ] as const
          ).map(([k, label]) => (
            <label key={k} className="flex items-start gap-2">
              <input type="checkbox" className="mt-0.5 size-4 accent-primary" checked={f[k]} onChange={(e) => set(k, e.target.checked)} />
              <span>{label}</span>
            </label>
          ))}
        </div>
      </details>
      <details className="rounded-lg border p-3 text-sm" data-testid="events-settings">
        <summary className="cursor-pointer font-medium">Deprovisioning events</summary>
        <div className="mt-3 flex flex-col gap-3">
          <p className="text-xs text-muted-foreground">
            The provider tells kelso when it deactivates, removes or locks a person: kelso then ends their sessions, CLI and agent tokens at once, without waiting for the next recheck. For
            Zitadel, add an Actions target with the JSON payload type and its signing key as the secret, and run it on the user deactivated, removed and locked events. Its URL
            takes the events from anyone, so keep a rate limit on it at the reverse proxy.
            {p?.events_url ? (
              <>
                {" "}
                The target's URL: <Code>{p.events_url}</Code>
              </>
            ) : null}
          </p>
          {!held
            ? text("events_secret", p?.events_secret_set ? "Events secret (empty keeps it)" : "Events secret (the provider's signing key for its events)", "Write-only: the key the provider generates, or at least 32 random characters (16 at the least). Sealed under the workspace key, never shown again.", false, {
                type: "password",
                autoComplete: "new-password",
              })
            : null}
          {p?.events_secret_set && !held ? (
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-0.5 size-4 accent-primary" checked={f.events_secret_clear} onChange={(e) => set("events_secret_clear", e.target.checked)} />
              <span>Remove the events secret</span>
            </label>
          ) : null}
          <label className="flex items-start gap-2">
            <input type="checkbox" className="mt-0.5 size-4 accent-primary" checked={f.events_jwt} onChange={(e) => set("events_jwt", e.target.checked)} />
            <span>Also take Security Event Tokens signed by the provider's keys (RFC 8417, addressed to the URL above)</span>
          </label>
          {text("events_subject", "Subject in an event (JSON pointer)", "Where an event names the person; empty takes /sub. Zitadel's: /aggregateID. Changing it needs a confirmation.", false, { placeholder: "/sub" })}
          {text("events_type", "Type of a JSON event (JSON pointer)", "Recorded in the audit log; empty takes /type. Zitadel's: /event_type.", false, { placeholder: "/type" })}
        </div>
      </details>
      {!p && method !== "passkey" ? (
        <Alert variant="warning" data-testid="top-direct-warning">
          With a provider, the permission settings&apos; direct calls for top-level tokens (top_direct) stop applying: people may confirm at the provider here, so those calls ask for a
          confirmation again. Confirming with passkeys only keeps them.
        </Alert>
      ) : null}
      {newIssuer && !locked ? (
        <Alert variant="warning" data-testid="issuer-warning">
          A new issuer removes every link: every user links again (the owner with an enrol code, others by invite), and their CLI, agents and app grants are signed out.
        </Alert>
      ) : null}
      {newClient && !locked ? (
        <Alert variant="warning" data-testid="pairwise-warning">
          A new client at the same issuer keeps everyone's links only if the provider gives the new client the same subject. Providers with pairwise subject identifiers don't: the links
          then stop matching and everyone links again.
        </Alert>
      ) : null}
      {hosts ? (
        <Alert variant="warning" data-testid="hosts-changed">
          <div className="flex flex-col gap-2">
            <p>The provider's discovery document now names hosts that aren't pinned. Accepting them lets kelso reach them; check they belong to your provider:</p>
            <ul className="list-disc pl-5 font-mono text-xs">
              {hosts.map((h) => (
                <li key={h}>{h}</li>
              ))}
            </ul>
            <div>
              <Button type="button" size="sm" variant="outline" onClick={() => void save.run(hosts)} disabled={save.busy}>
                Accept these hosts
              </Button>
            </div>
          </div>
        </Alert>
      ) : hostOnly(save.error) ? (
        <Alert variant="warning" data-testid="host-only">
          <div className="flex flex-col gap-2">
            <p>This workspace has one owner or admin, so nobody else can approve this change. Make it on the gateway host:</p>
            <Command label="On the gateway host:" command="kelso-gateway admin upstream set" />
          </div>
        </Alert>
      ) : (
        <ErrorAlert error={save.error} />
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={!valid || save.busy}>
          {save.busy ? "Saving…" : p ? "Save changes" : "Add provider"}
        </Button>
        {onCancel ? (
          <Button type="button" variant="outline" onClick={onCancel} disabled={save.busy}>
            Cancel
          </Button>
        ) : null}
      </div>
    </form>
  );
}

function ProviderView({ p }: { p: Provider }) {
  const rows: [string, ReactNode][] = [
    ...(p.display_name ? ([["Name", <PlainText key="n" text={p.display_name} />]] as [string, ReactNode][]) : []),
    ["Issuer", <Code key="i">{p.issuer}</Code>],
    ["Client", <span key="c">{p.client_id} ({p.client_auth === "private_key_jwt" ? "private key" : p.client_secret_set ? "client secret, set" : "client secret, not set"})</span>],
    ...(p.extra_scopes?.length ? ([["Extra scopes", <Code key="s">{unlist(p.extra_scopes)}</Code>]] as [string, ReactNode][]) : []),
    ["acr accepted", unlist(p.acr_any) || "any"],
    ["amr accepted", unlist(p.amr_any) || "any"],
    ["Clock skew", `${p.skew_seconds ?? 60} s`],
    ["Deprovisioning events", p.events_secret_set || p.events_jwt ? `on (subject at ${p.events_subject ?? "/sub"})` : "off"],
    ["Added", when(p.created_at)],
  ];
  return (
    <div className="flex flex-col gap-3">
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm [overflow-wrap:anywhere]">
        {rows.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-muted-foreground">{k}</dt>
            <dd className="min-w-0">{v}</dd>
          </div>
        ))}
      </dl>
      <div className="flex flex-col gap-1 text-sm" data-testid="pinned-hosts">
        <p className="font-medium">Pinned hosts</p>
        <p className="text-xs text-muted-foreground">kelso reaches the provider only at these hosts, from its validated discovery document. Another host is refused until an admin accepts it.</p>
        <ul className="flex flex-wrap gap-1.5">
          {p.allowed_hosts.map((h) => (
            <li key={h}>
              <Badge variant="outline" className="font-mono">
                {h}
              </Badge>
            </li>
          ))}
        </ul>
      </div>
      {p.client_auth === "private_key_jwt" && p.client_public_jwk ? (
        <Command label="Register this public key (JWK) with the provider for this client:" command={JSON.stringify(p.client_public_jwk)} />
      ) : null}
      {p.warnings?.length ? (
        <Alert variant="warning" data-testid="provider-warnings">
          <ul className="list-disc pl-5">
            {p.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </Alert>
      ) : null}
    </div>
  );
}

/** ProviderCard shows the workspace's identity provider (at most one) and changes it. */
function ProviderCard({ method, onChanged }: { method: Schemas["ConfirmSetting"]; onChanged: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const list = useLoad(async () => {
    const page = await api.listIdentityProviders();
    const first = page.items[0];
    if (!first) return { p: undefined, etag: undefined };
    const one = await api.getIdentityProvider(first.id);
    return { p: one.data, etag: one.etag };
  }, [api]);
  const [editing, setEditing] = useState(false);
  const [held, setHeld] = useState<Approval | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [removing, setRemoving] = useState(false);
  const p = list.data?.p;
  const remove = useAction(async () => {
    await api.deleteIdentityProvider(p!.id, stepUp({ title: `Remove identity provider ${p!.display_name ?? p!.issuer}`, lines: [{ label: "Issuer", value: p!.issuer }] }));
    setRemoving(false);
    list.reload();
    onChanged();
  });
  const done = (r: { provider?: Provider; held?: Approval }) => {
    setEditing(false);
    setHeld(r.held ?? null);
    setWarnings(r.provider?.warnings ?? []);
    list.reload();
    onChanged();
  };
  return (
    <Card data-testid="provider-card">
      <CardHeader>
        <CardTitle>Identity provider</CardTitle>
        <CardDescription>An OpenID provider people sign in with, and, if chosen above, confirm with.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {list.loading && !list.data ? <Loading what="the identity provider" /> : null}
        <ErrorAlert error={list.error} />
        {list.data && !p && !held ? <ProviderForm p={undefined} etag={undefined} method={method} onDone={done} /> : null}
        {p && !editing ? (
          <>
            <ProviderView p={p} />
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" onClick={() => setEditing(true)}>
                Change
              </Button>
              <Button variant="outline" onClick={() => setRemoving(true)} disabled={method === "upstream"} title={method === "upstream" ? "Confirmations use this provider" : undefined}>
                Remove
              </Button>
            </div>
          </>
        ) : null}
        {p && editing ? <ProviderForm p={p} etag={list.data?.etag} method={method} onDone={done} onCancel={() => setEditing(false)} /> : null}
        {held ? <Held a={held} what={p ? "The change" : "Adding the provider"} /> : null}
        {warnings.length ? (
          <Alert variant="warning" data-testid="change-warnings">
            <ul className="list-disc pl-5">
              {warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          </Alert>
        ) : null}
      </CardContent>
      <Dialog open={removing} onClose={() => setRemoving(false)} title="Remove the identity provider?" description="Every link to it goes: people who signed in only there need an enrol code or an invite, and their CLI, agents and app grants are signed out.">
        <div className="flex flex-col gap-3">
          <ErrorAlert error={remove.error} />
          <div className="flex flex-wrap gap-2">
            <Button variant="destructive" onClick={() => void remove.run()} disabled={remove.busy}>
              Remove provider
            </Button>
            <Button variant="outline" onClick={() => setRemoving(false)} disabled={remove.busy}>
              Keep it
            </Button>
          </div>
        </div>
      </Dialog>
    </Card>
  );
}

export function SettingsIdentity() {
  const { api } = useSession();
  const settings = useLoad(() => api.getConfirmationSettings(), [api]);
  const providers = useLoad(() => api.listIdentityProviders(), [api]);
  const method = settings.data?.method ?? "per_person";
  return (
    <Page title="Sign-in and confirmations" description="How people sign in, and how they confirm approvals and changes." actions={<BackLink to="/account">Account</BackLink>}>
      {/* A new method starts the form afresh: the floor choice is asked again on the next switch. */}
      <ConfirmationsCard key={`${settings.data?.method ?? ""} ${settings.data?.method_changed_at ?? "never"}`} provider={providers.data?.items[0]} cur={settings} />
      <ProviderCard method={method} onChanged={() => providers.reload()} />
    </Page>
  );
}
