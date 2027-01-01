// The signed-in user's passkeys, identities at the workspace's provider and sessions, and for the owner the gateway's
// recovery key (ADR-0045). Adding or removing a passkey needs a step-up (05 Human authentication). Under the floor
// passkey a user's first passkey waits for a second owner or admin (202, kelso.passkey.enrol@1; ADR-0027 §7). A link
// to the provider is made in the passkey method by confirming it with a passkey, then signing in there.

import { Alert, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, Dialog, Field, Input, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas, webauthn } from "@kelso/sdk-ts";
import { useState } from "react";

import { Link } from "../lib/router";
import { leaveTo, useSession } from "../lib/session";
import { Command, ErrorAlert, HostCode, Loading, Page, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { brokerName } from "./brokers";
import { NotificationsCard } from "./notifications";
import { isOwner, RecoveryKeyCard } from "./recovery-key";

export function Account() {
  const { api, me, signOut, ceremonies, refresh } = useSession();
  const stepUp = useStepUp();
  const keys = useLoad(() => api.listPasskeys(), [api]);
  const [name, setName] = useState("");
  const [enrolHeld, setEnrolHeld] = useState<Schemas["Approval"] | null>(null);
  const add = useAction(async () => {
    setEnrolHeld(null);
    const got = await api.addPasskeyOptions();
    if ("held" in got) {
      setEnrolHeld(got.held);
      return;
    }
    const opts = got.options;
    const cred = await ceremonies.create(webauthn.creationOptions(opts.public_key));
    const n = name.trim() || "passkey";
    await api.addPasskey({ challenge_id: opts.challenge_id, name: n, credential: webauthn.registrationJSON(cred) }, stepUp({ title: "Add a passkey to your account", lines: [{ label: "Name", value: n }] }));
    setName("");
    keys.reload();
    await refresh();
  });
  // Brokers pin owner passkeys (26 Pinned approvers); removing one here doesn't unpin it there. Names for the ids the
  // passkeys report, when the account may list brokers.
  const brokers = useLoad(() => api.listBrokers().catch(() => ({ items: [] })), [api]);
  const named = (id: string) => {
    const b = brokers.data?.items.find((x) => x.id === id);
    return b ? brokerName(b) : id;
  };
  const [asking, setAsking] = useState<{ id: string; name: string; pinnedBy: string[] } | null>(null);
  const [removed, setRemoved] = useState<{ name: string; pinnedBy: string[] } | null>(null);
  const remove = useAction(async (id: string, label: string, pinnedBy: string[]) => {
    await api.removePasskey(id, stepUp({ title: "Remove a passkey from your account", lines: [{ label: "Passkey", value: label }] }));
    setAsking(null);
    setRemoved({ name: label, pinnedBy });
    keys.reload();
  });
  const everywhere = useAction(() => signOut(true));
  const items = keys.data?.items ?? [];
  return (
    <Page
      title="Account"
      actions={
        <Button asChild variant="outline" size="sm">
          <Link to="/team">Team</Link>
        </Button>
      }
    >
      <Card>
        <CardHeader>
          <CardTitle>You</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-muted-foreground">Name</dt>
            <dd>{me?.display_name ?? me?.handle ?? "—"}</dd>
            <dt className="text-muted-foreground">Principal</dt>
            <dd>
              <Code>{me?.principal}</Code>
            </dd>
            <dt className="text-muted-foreground">Roles</dt>
            <dd>{me?.roles.join(", ") || "—"}</dd>
            <dt className="text-muted-foreground">Session ends</dt>
            <dd>{when(me?.session_expires_at)}</dd>
          </dl>
        </CardContent>
      </Card>
      <Card id="passkeys">
        <CardHeader>
          <CardTitle>Passkeys</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {me?.passkey_needed ? (
            <Alert data-testid="passkey-needed">
              Approvals and changes here ask for your passkey, and you have none yet: your identity provider can&apos;t confirm them. Ask an owner for an enrol code (kelso-gateway admin
              enrol-code) and add your passkey with it; a sign-in alone never adds one.
            </Alert>
          ) : null}
          {keys.loading && !keys.data ? <Loading what="passkeys" /> : null}
          <ErrorAlert error={keys.error} />
          <ul className="divide-y rounded-md border">
            {items.map((k) => (
              <li key={k.id} className="flex flex-wrap items-center gap-2 p-3 text-sm">
                <span className="grow font-medium">{k.name}</span>
                <span className="text-muted-foreground">added {when(k.created_at)}</span>
                {k.pinned_by?.length ? <span className="text-muted-foreground">pinned by {k.pinned_by.map(named).join(", ")}</span> : null}
                <Button size="sm" variant="outline" disabled={items.length < 2 || remove.busy} onClick={() => setAsking({ id: k.id, name: k.name, pinnedBy: k.pinned_by ?? [] })} aria-label={`Remove passkey ${k.name}`}>
                  Remove
                </Button>
              </li>
            ))}
          </ul>
          {removed ? (
            <Alert data-testid="unpin-steps">
              <div className="flex flex-col gap-2">
                <p>
                  Passkey {removed.name} is removed from your account.{" "}
                  {removed.pinnedBy.length
                    ? `These brokers still pin it as an owner approver: ${removed.pinnedBy.map(named).join(", ")}.`
                    : "No connected broker reported pinning it; a broker that was offline may still pin it."}{" "}
                  A pinned passkey can still confirm connections at a broker until its host unpins it.
                </p>
                <UnpinSteps />
              </div>
            </Alert>
          ) : null}
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void add.run();
            }}
          >
            <Field label="New passkey name" htmlFor="pk-name" className="grow">
              <Input id="pk-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} />
            </Field>
            <Button type="submit" disabled={add.busy}>
              Add a passkey
            </Button>
          </form>
          <ErrorAlert error={add.error} />
          {enrolHeld ? (
            <Alert data-testid="enrol-held" data-approval={enrolHeld.id}>
              Your first passkey waits for a second owner or admin: confirmations here go through the identity provider, and a passkey would let you confirm floor actions, so
              another owner or admin approves it with their own passkey (<Code>{enrolHeld.id}</Code>). Once they have, add it here within 10 minutes. An enrol code from the gateway
              host works too.
            </Alert>
          ) : null}
        </CardContent>
      </Card>
      <IdentitiesCard />
      {me?.roles.some((r) => r === "owner" || r === "admin") ? (
        <Card>
          <CardHeader>
            <CardTitle>Sign-in and confirmations</CardTitle>
            <CardDescription>The workspace's identity provider, and whether people confirm with a passkey or a fresh sign-in there.</CardDescription>
          </CardHeader>
          <CardContent>
            <Link to="/settings/identity" className="text-sm font-medium underline underline-offset-4">
              Open sign-in and confirmation settings
            </Link>
          </CardContent>
        </Card>
      ) : null}
      <NotificationsCard />
      {isOwner(me) ? <RecoveryKeyCard /> : null}
      <Dialog open={asking !== null} onClose={() => setAsking(null)} title={`Remove passkey ${asking?.name ?? ""}?`} description="Brokers keep the owner passkeys they pinned: removing it here doesn't unpin it there.">
        <div className="flex flex-col gap-3 text-sm" data-testid="remove-passkey-warning">
          <p>
            {asking?.pinnedBy.length
              ? `Pinned by: ${asking.pinnedBy.map(named).join(", ")}.`
              : "No connected broker reports pinning it; a broker that is offline doesn't report."}{" "}
            After removing it, unpin it on each broker host:
          </p>
          <UnpinSteps />
          <ErrorAlert error={remove.error} />
          <div className="flex gap-2">
            <Button variant="destructive" disabled={remove.busy} onClick={() => asking && void remove.run(asking.id, asking.name, asking.pinnedBy)}>
              Remove with passkey
            </Button>
            <Button variant="outline" onClick={() => setAsking(null)} disabled={remove.busy}>
              Keep it
            </Button>
          </div>
        </div>
      </Dialog>
      <Card>
        <CardHeader>
          <CardTitle>Sessions</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          <p className="text-sm text-muted-foreground">Signing out everywhere ends every web session of your account, on every device.</p>
          <div>
            <Button variant="destructive" onClick={() => void everywhere.run()} disabled={everywhere.busy}>
              Sign out everywhere
            </Button>
          </div>
          <ErrorAlert error={everywhere.error} />
        </CardContent>
      </Card>
    </Page>
  );
}

/** UnpinSteps are the broker host's steps that drop a removed passkey from its pins (26 Pinned approvers): show the
 * pins with the gateway's current offer, then pin that offer (which no longer has the passkey) or clear the pins. */
function UnpinSteps() {
  return (
    <ol className="flex list-decimal flex-col gap-2 pl-5">
      <li>
        <Command label="See the pins and the gateway's current offer with its digest:" command="kelso-broker approvers show" />
      </li>
      <li>
        Pin the current offer, which no longer has the removed passkey, with the digest it printed: <HostCode command="kelso-broker approvers pin --expect DIGEST" />
      </li>
      <li>
        <Command label="Or, with no owner passkey left to pin, clear the pins (self-hosted connections then need the host):" command="kelso-broker approvers clear" />
      </li>
    </ol>
  );
}

/**
 * IdentitiesCard lists the user's links to the workspace's identity provider, unlinks one (step-up; never the last
 * way in), and in the passkey method links one: a passkey confirms the link, then the provider's sign-in makes it. In
 * the provider method a new link comes with an enrol code or an invite: the provider alone can't confirm itself.
 */
function IdentitiesCard() {
  const { api, me, ceremonies } = useSession();
  const stepUp = useStepUp();
  const links = useLoad(() => api.listIdentities(), [api]);
  // Only an admin reads the provider's id; a member links by invite.
  const idp = useLoad(() => api.listIdentityProviders().then((p) => p.items[0], () => undefined), [api]);
  const unlink = useAction(async (l: Schemas["LinkedIdentity"]) => {
    await api.unlinkIdentity(l.id, stepUp({ title: "Unlink your identity at the provider", lines: [{ label: "Issuer", value: l.issuer }, { label: "Subject", value: l.subject }] }));
    links.reload();
  });
  const link = useAction(async () => {
    const p = idp.data!;
    const ch = await api.createConfirmation({ purpose: "link", reference: p.id });
    if (!ch.options) throw new Error("the gateway sent no passkey options for the link");
    const cred = await ceremonies.get(webauthn.requestOptions(ch.options.public_key));
    await api.confirmWithPasskey(ch.challenge_id, webauthn.assertionJSON(cred) as unknown as Record<string, unknown>);
    const r = await api.beginUpstream({ purpose: "link", challenge_id: ch.challenge_id, return_to: "/account" });
    const to = leaveTo(r.url);
    if (!to) throw new Error("the gateway named no web address for the identity provider");
    window.location.assign(to);
  });
  // A gateway without a provider answers the list with an error: nothing to show.
  if (links.error && !links.data) return null;
  const items = links.data?.items ?? [];
  const upstream = me?.confirmation_method === "upstream";
  return (
    <Card data-testid="identities-card">
      <CardHeader>
        <CardTitle>Identity provider</CardTitle>
        <CardDescription>Your accounts at the workspace's identity provider. Signing in there signs you in here.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {links.loading && !links.data ? <Loading what="your identities" /> : null}
        {items.length ? (
          <ul className="divide-y rounded-md border">
            {items.map((l) => (
              <li key={l.id} className="flex flex-wrap items-center gap-2 p-3 text-sm">
                <span className="flex min-w-0 grow flex-col">
                  <span className="font-medium [overflow-wrap:anywhere]">{l.email ?? l.subject}</span>
                  <span className="text-xs text-muted-foreground [overflow-wrap:anywhere]">
                    {l.issuer} · linked {when(l.created_at)}
                    {l.last_auth_at ? ` · last confirmed ${when(l.last_auth_at)}` : ""}
                  </span>
                </span>
                <Button size="sm" variant="outline" onClick={() => void unlink.run(l)} disabled={unlink.busy} aria-label={`Unlink ${l.email ?? l.subject}`}>
                  Unlink
                </Button>
              </li>
            ))}
          </ul>
        ) : links.data ? (
          <p className="text-sm text-muted-foreground">No identity linked.</p>
        ) : null}
        <ErrorAlert error={unlink.error} />
        {idp.data && !upstream ? (
          <div>
            <Button variant="outline" onClick={() => void link.run()} disabled={link.busy}>
              {link.busy ? "Waiting for your passkey…" : "Link an identity at the provider"}
            </Button>
          </div>
        ) : null}
        {upstream && !items.length ? <p className="text-sm text-muted-foreground">A new link comes with an enrol code or an invite: the provider alone can't confirm itself.</p> : null}
        {link.error instanceof ApiError && link.error.code === "confirmation_method_mismatch" ? (
          <Alert variant="warning">This workspace confirms with its identity provider: a new link comes with an enrol code or an invite.</Alert>
        ) : (
          <ErrorAlert error={link.error} />
        )}
      </CardContent>
    </Card>
  );
}
