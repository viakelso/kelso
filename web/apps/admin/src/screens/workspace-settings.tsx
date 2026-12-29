// The workspace's settings. Its connection settings (14 Shared and personal connections): whether a
// shared connection may hold a person's token. Off by default; the gateway refuses such a connection's calls and
// events while it is off. Its limits (23 Limit settings): the watches and subscriptions a principal or the workspace
// may hold, each with its default, marked near (four fifths) or reached, with the principals near a per-principal
// one, so an admin sees a client run into one before its watches are refused. Changing any takes a passkey (step-up).
// English only, as the rest of the connection pages.

import { Alert, Badge, Button, Card, Code, Input, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useState } from "react";

import { Link } from "../lib/router";

import { useSession } from "../lib/session";
import { ErrorAlert, Loading } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";

export const settingsText = {
  heading: "Workspace settings",
  title: "Shared connections with a person's account",
  explain:
    "A person's token, such as a Slack or Mattermost user token, acts as that person: it reads what they can read, their direct messages too, and posts as them. On a shared connection, everyone it is shared with would act as them, so kelso refuses such a connection's calls and events unless you allow it here.",
  refused: "Refused",
  allowed: "Allowed",
  refusedLine: "Shared connections that hold a person's token are refused. Connect a person's account as their own connection.",
  allowedLine: "Shared connections may hold a person's token, for a team account that happens to be a user. Every agent with access to such a connection acts as that person.",
  allow: "Allow shared person accounts",
  refuse: "Refuse shared person accounts",
  loading: "the workspace settings",
  stepUpAllow: "Allow shared connections to hold a person's token",
  stepUpRefuse: "Refuse shared connections that hold a person's token",
};

/**
 * SharedPersonSetting shows and changes the workspace's shared_person_accounts setting. onChanged runs after a
 * change, so a page showing a connection the setting refuses can read it again.
 */
export function SharedPersonSetting({ onChanged, headingLevel = 3 }: { onChanged?: () => void; headingLevel?: 2 | 3 }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const s = useLoad(() => api.getWorkspaceSettings(), [api]);
  const on = s.data?.shared_person_accounts ?? false;
  const save = useAction(async () => {
    const change: Schemas["WorkspaceSettingsUpdate"] = { shared_person_accounts: !on };
    await api.updateWorkspaceSettings(change, stepUp({
      title: on ? settingsText.stepUpRefuse : settingsText.stepUpAllow,
      lines: [{ label: "Shared person accounts", value: on ? "allowed → refused" : "refused → allowed" }],
    }));
    s.reload();
    onChanged?.();
  });
  const H = headingLevel === 2 ? "h2" : "h3";
  return (
    <Card className="flex flex-col gap-3 p-4 sm:p-6" data-testid="shared-person-setting">
      <div className="flex flex-col gap-1">
        <H id="shared-person-h" className="text-sm font-semibold">
          {settingsText.title}
        </H>
        <p className="text-xs text-muted-foreground">{settingsText.explain}</p>
      </div>
      <ErrorAlert error={s.error} />
      {s.loading && !s.data ? <Loading what={settingsText.loading} /> : null}
      {s.data ? (
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="flex items-start gap-2 text-sm" data-testid="shared-person-state">
            <Badge variant={on ? "warning" : "secondary"} className="shrink-0">
              {on ? settingsText.allowed : settingsText.refused}
            </Badge>
            <span>{on ? settingsText.allowedLine : settingsText.refusedLine}</span>
          </p>
          <Button
            size="sm"
            variant="outline"
            className="shrink-0 self-start sm:self-auto"
            aria-describedby="shared-person-h"
            disabled={save.busy}
            onClick={() => void save.run()}
            data-testid="shared-person-toggle"
          >
            {on ? settingsText.refuse : settingsText.allow}
          </Button>
        </div>
      ) : null}
      <ErrorAlert error={save.error} />
    </Card>
  );
}

type Limit = Schemas["WorkspaceLimit"];
type LimitName = Limit["setting"];

export const limitsText = {
  title: "Limits",
  explain:
    "How many watches and subscriptions one principal (a user, an agent or an app such as a board) or the whole workspace may hold, and how many approvals one requester may keep pending. Watches share sources, so these guard against a runaway client; the broker's polling is bounded by sources and each service's poll budget, not by these. A create past a limit is refused, naming the setting. The approval limits keep a looping or hostile agent from flooding the approvers: while the two-person rule holds, raising one waits for a second owner or admin.",
  names: {
    watches_per_principal: "Watches per principal",
    watches_per_workspace: "Watches in the workspace",
    subscriptions_per_principal: "Subscriptions per principal",
    subscriptions_per_workspace: "Subscriptions in the workspace",
    pending_approvals_per_principal: "Pending approvals per requester",
    joiners_per_approval: "Requests joining one approval",
  } satisfies Record<LimitName, string>,
  near: "Near the limit",
  reached: "At the limit",
  value: (v: number, def: number, set: boolean) => (set ? `${v} (default ${def})` : `${v}, the default`),
  used: (used: number, perPrincipal: boolean) => (perPrincipal ? `the most any principal holds: ${used}` : `in use: ${used}`),
  held: (id: string) => `Held for a second owner or admin (approval ${id}): nothing changes until another owner or admin approves it.`,
  nearList: "Principals near or at the limit",
  via: "via",
  newValue: "New value",
  save: "Save",
  useDefault: "Use the default",
  loading: "the limits",
  stepUp: "Change a workspace limit",
  notice: (what: string) => `${what} is near or at its limit: new ones may be refused. See the workspace settings on the Connections page.`,
  noticeLink: "Workspace settings",
};

/** limitState is how close a limit is: reached at its value, near at four fifths. */
export function limitState(l: Limit): "reached" | "near" | "ok" {
  if (l.used >= l.value) return "reached";
  if (l.used >= l.near_at) return "near";
  return "ok";
}

const perPrincipal = (n: LimitName) => n.endsWith("_per_principal");

/** LimitSettings shows the workspace's limits, highlights those near or reached, and changes one with a step-up. */
export function LimitSettings({ headingLevel = 3 }: { headingLevel?: 2 | 3 }) {
  const { api } = useSession();
  const s = useLoad(() => api.getWorkspaceSettings(), [api]);
  const limits = s.data?.limits;
  const H = headingLevel === 2 ? "h2" : "h3";
  if (!s.loading && !s.error && s.data && !limits) return null; // a gateway before limit settings
  return (
    <Card className="flex flex-col gap-3 p-4 sm:p-6" data-testid="limit-settings">
      <div className="flex flex-col gap-1">
        <H id="limit-settings-h" className="text-sm font-semibold">
          {limitsText.title}
        </H>
        <p className="text-xs text-muted-foreground">{limitsText.explain}</p>
      </div>
      <ErrorAlert error={s.error} />
      {s.loading && !s.data ? <Loading what={limitsText.loading} /> : null}
      {limits ? (
        <ul className="flex flex-col divide-y">
          {limits.map((l) => (
            <LimitRow key={l.setting} limit={l} onChanged={() => s.reload()} />
          ))}
        </ul>
      ) : null}
    </Card>
  );
}

function LimitRow({ limit: l, onChanged }: { limit: Limit; onChanged: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [draft, setDraft] = useState("");
  const [held, setHeld] = useState<string | undefined>();
  const state = limitState(l);
  const name = limitsText.names[l.setting];
  const save = useAction(async (to: number) => {
    const change: Schemas["WorkspaceSettingsUpdate"] = { limits: { [l.setting]: to } };
    const r = await api.updateWorkspaceSettings(change, stepUp({
      title: limitsText.stepUp,
      lines: [{ label: name, value: `${l.value} → ${to === 0 ? `${l.default} (default)` : to}` }],
    }));
    setDraft("");
    setHeld("op" in r ? r.id : undefined);
    onChanged();
  });
  const n = Number(draft);
  const valid = draft !== "" && Number.isInteger(n) && n >= 1 && n <= 1_000_000;
  const id = `limit-${l.setting}`;
  return (
    <li className="flex flex-col gap-2 py-3" data-testid="limit-row" data-setting={l.setting} data-state={state}>
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span id={`${id}-name`} className="font-medium">
          {name}
        </span>
        <Code className="text-[0.85em]">{l.setting}</Code>
        {state !== "ok" ? (
          <Badge variant={state === "reached" ? "destructive" : "warning"} data-testid="limit-state">
            {state === "reached" ? limitsText.reached : limitsText.near}
          </Badge>
        ) : null}
      </div>
      <p className="text-xs text-muted-foreground">
        <span data-testid="limit-value">{limitsText.value(l.value, l.default, l.set ?? false)}</span>
        {" · "}
        <span data-testid="limit-used">{limitsText.used(l.used, perPrincipal(l.setting))}</span>
      </p>
      {l.near && l.near.length > 0 ? (
        <div className="flex flex-col gap-1 text-xs" data-testid="limit-near">
          <span className="font-medium">{limitsText.nearList}</span>
          <ul className="flex flex-col gap-0.5">
            {l.near.map((u) => (
              <li key={`${u.principal}/${u.client ?? ""}`}>
                <Code className="text-[0.95em]">{u.principal}</Code>
                {u.client ? (
                  <>
                    {` ${limitsText.via} `}
                    <Code className="text-[0.95em]">{u.client}</Code>
                  </>
                ) : null}
                {`: ${u.count} of ${l.value}`}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (valid) void save.run(n);
        }}
      >
        <label htmlFor={id} className="sr-only">
          {`${limitsText.newValue}: ${name}`}
        </label>
        <Input id={id} type="number" min={1} max={1_000_000} inputMode="numeric" className="h-8 w-32" placeholder={String(l.value)} value={draft} onChange={(e) => setDraft(e.target.value)} />
        <Button type="submit" size="sm" variant="outline" aria-describedby={`${id}-name`} disabled={!valid || save.busy} data-testid="limit-save">
          {limitsText.save}
        </Button>
        {l.set ? (
          <Button type="button" size="sm" variant="ghost" aria-describedby={`${id}-name`} disabled={save.busy} onClick={() => void save.run(0)} data-testid="limit-default">
            {limitsText.useDefault}
          </Button>
        ) : null}
      </form>
      {held ? (
        <p className="text-xs" role="status" data-testid="limit-held">
          {limitsText.held(held)}
        </p>
      ) : null}
      <ErrorAlert error={save.error} />
    </li>
  );
}

/**
 * LimitNotice warns, on a page of watches or subscriptions, when one of their limits is near or reached, pointing to
 * the workspace settings. It shows nothing when the settings can't be read (a caller without admin:connections) or
 * all is well.
 */
export function LimitNotice({ of }: { of: "watches" | "subscriptions" }) {
  const { api } = useSession();
  const s = useLoad(() => api.getWorkspaceSettings(), [api]);
  const hit = (s.data?.limits ?? []).filter((l) => l.setting.startsWith(of) && limitState(l) !== "ok");
  if (hit.length === 0) return null;
  const reached = hit.some((l) => limitState(l) === "reached");
  return (
    <Alert variant={reached ? "destructive" : "warning"} data-testid="limit-notice">
      {limitsText.notice(hit.map((l) => limitsText.names[l.setting]).join(", "))}{" "}
      <Link to="/connections" className="underline underline-offset-2">
        {limitsText.noticeLink}
      </Link>
    </Alert>
  );
}
