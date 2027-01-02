// The CLI's passkey step (05 Step-up, the browser hand-off): a command like `kelso policy activate` or `kelso brokers
// join-token` opens a step-up bound to its exact request and prints <origin>/step-up/<challenge_id>. Signed in here,
// the user sees what the gateway bound the challenge to, the page checks that the shown request hashes to the bound
// hash, and the passkey assertion is deposited for the CLI, which then sends the request with it. For a policy
// activation the page also reads both versions, so the user sees which version is replaced and whether the new one
// widens it, not only a route and a number. A request the user didn't make is denied here: the gateway ends it and
// the command fails at once with step_up_denied. In the identity provider method (ADR-0027 §2.6) the page
// confirms it with a fresh sign-in there instead (and the passkey half for a floor action); the CLI polls the
// challenge and repeats its request.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, PlainText } from "@kelso/ui";
import { type Api, ApiError, type Schemas, stepup, webauthn } from "@kelso/sdk-ts";
import { useState } from "react";

import { useSession } from "../lib/session";
import { ErrorAlert, Loading, Page, relative } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { useUpstream } from "./confirm";

type HandOff = Schemas["StepUpHandOff"];

/** targetOf is the request a hand-off is bound to, in the form its hash covers. */
export function targetOf(h: HandOff): stepup.StepUpTarget {
  const r = h.request;
  return {
    workspace: r.workspace,
    method: r.method,
    route: r.route,
    params: (r.params ?? {}) as Record<string, string>,
    body: (r.body ?? null) as stepup.StepUpTarget["body"],
    expected_version: r.expected_version ?? null,
  } as stepup.StepUpTarget;
}

const activateRoute = "/v1/admin/policies/{version}/activate";

interface PolicyChange {
  active: Schemas["PolicyVersion"];
  target: Schemas["PolicyVersion"];
  /** The active version is still the one the command read (its ETag is the bound If-Match). */
  current: boolean;
}

/** policyChange reads what a bound policy activation replaces; undefined for any other request. */
async function policyChange(api: Api, h: HandOff): Promise<PolicyChange | undefined> {
  if (h.request.route !== activateRoute) return undefined;
  const n = Number(h.request.params?.["version"]);
  if (!Number.isInteger(n) || n < 1) return undefined;
  const [a, target] = await Promise.all([api.getActivePolicy(), api.getPolicyVersion(n)]);
  return { active: a.data, target, current: a.etag !== undefined && a.etag === (h.request.expected_version ?? undefined) };
}

function PolicyChangeView({ api, h }: { api: Api; h: HandOff }) {
  const c = useLoad(() => policyChange(api, h), [api, h]);
  if (h.request.route !== activateRoute) return null;
  if (c.loading && !c.data) return <Loading what="the policy versions" />;
  if (c.error) {
    return (
      <Alert variant="warning" data-testid="step-up-policy">
        The policy versions can't be shown ({c.error instanceof ApiError ? c.error.code : "error"}). Check them with <code>kelso policy versions</code> before you confirm.
      </Alert>
    );
  }
  const x = c.data;
  if (!x) return null;
  return (
    <div data-testid="step-up-policy" className="flex flex-col gap-2 rounded-md border p-3 text-sm">
      <p className="flex flex-wrap items-center gap-2 font-medium">
        Replaces policy version {x.active.version} with version {x.target.version}
        {x.target.widening ? <Badge variant="warning">widens the active policy</Badge> : <Badge variant="secondary">doesn't widen</Badge>}
      </p>
      {x.target.widening && x.target.widening_reasons?.length ? (
        <div data-testid="step-up-widening-reasons">
          <p className="text-muted-foreground">Why it widens (a conservative check: an added ask rule counts too):</p>
          <ul className="list-disc pl-5">
            {x.target.widening_reasons.map((r) => (
              <li key={r}>
                <PlainText text={r} />
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <p className="text-muted-foreground">
        Version {x.target.version} was stored by <PlainText text={x.target.author} mono /> {relative(x.target.created_at)}. <code>kelso policy show --version {x.target.version}</code> prints it.
      </p>
      {!x.current ? (
        <Alert variant="destructive">The active policy changed after the command read it; the gateway will refuse this activation. Run the command again to see the current change.</Alert>
      ) : null}
    </div>
  );
}

/** requesterLabel names where a step-up request came from: a CLI device, an admin sign-in of the CLI, or the web. */
export function requesterLabel(r: HandOff["requested_by"]): string {
  if (r.via === "cli") return r.kind === "device" ? "CLI device" : "CLI admin sign-in, from kelso login --admin or kelso browser setup";
  return r.kind === "user" ? "web session" : `${r.kind}, ${r.via}`;
}

/** notFound reads a missing hand-off: confirmed already, expired, or opened by someone else. */
function notFound(e: unknown): boolean {
  return e instanceof ApiError && e.status === 404;
}

/** summaryTitle is the first line of a step-up summary: what the request does. */
function summaryTitle(summary: string): string {
  return summary.split("\n", 1)[0] ?? "";
}

/** summaryDetails are the lines after it: what the request changes that must be seen in full (for a loosening, every
 * reason), shown whole, never cut. */
function summaryDetails(summary: string): string[] {
  return summary.split("\n").slice(1);
}

export function StepUpHandOffPage({ id }: { id: string }) {
  const { api, ceremonies } = useSession();
  const [done, setDone] = useState(false);
  const [denied, setDenied] = useState(false);
  const h = useLoad(async () => {
    const x = await api.getStepUpHandOff(id);
    // The shown request must be the one the challenge is bound to (in its bound form: a write-only value is a digest).
    const matches = (await stepup.boundHash(targetOf(x))) === x.request_hash;
    return { x, matches };
  }, [api, id]);
  const upstream = useUpstream();
  const viaProvider = h.data?.x.options.method === "upstream";
  const confirm = useAction(async () => {
    const x = h.data!.x;
    if (x.options.method === "upstream") {
      await upstream({
        change: { title: summaryTitle(x.summary), lines: [{ label: "Request", value: `${x.request.method} ${x.request.route}`, code: true }] },
        challenge: () => Promise.resolve({ id: x.challenge_id, floor: x.floor === true, ...(x.floor ? { publicKey: x.options.public_key } : {}), ...(summaryDetails(x.summary).length ? { details: summaryDetails(x.summary) } : {}) }),
      });
      setDone(true);
      return;
    }
    const cred = await ceremonies.get(webauthn.requestOptions(x.options.public_key));
    await api.completeStepUpHandOff(id, webauthn.stepUpAssertion(x.options.challenge_id, cred));
    setDone(true);
  });
  const deny = useAction(async () => {
    await api.denyStepUpHandOff(id);
    setDenied(true);
  });
  const busy = confirm.busy || deny.busy;
  return (
    <Page title="Confirm a command" description={`A command in your terminal asks for your ${viaProvider ? "confirmation at your identity provider" : "passkey"}. Confirm only a command you just ran yourself.`}>
      {h.loading && !h.data ? <Loading what="the request" /> : null}
      {notFound(h.error) ? (
        <Alert variant="warning" data-testid="step-up-missing">
          There is no request to confirm here: it was confirmed or denied already, it expired, or another user's command opened it. Run the command again for a new link.
        </Alert>
      ) : (
        <ErrorAlert error={h.error} />
      )}
      {h.data ? (
        <Card data-testid="step-up-hand-off">
          <CardHeader>
            <CardTitle>
              <PlainText text={summaryTitle(h.data.x.summary)} />
            </CardTitle>
            <CardDescription>
              Asked by <PlainText text={h.data.x.requested_by.principal} mono /> ({requesterLabel(h.data.x.requested_by)}) · expires {relative(h.data.x.expires_at)}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {summaryDetails(h.data.x.summary).length > 0 ? (
              <ul data-testid="step-up-details" className="flex flex-col gap-1 text-sm">
                {summaryDetails(h.data.x.summary).map((line, i) => (
                  <li key={i}>
                    <PlainText text={line} max={Number.MAX_SAFE_INTEGER} />
                  </li>
                ))}
              </ul>
            ) : null}
            {h.data.x.requested_by.via !== "cli" ? (
              <Alert variant="warning" data-testid="step-up-requester">
                This request didn't come from the CLI. A terminal command asks from a CLI device or an admin sign-in, which <code>kelso login --admin</code> and <code>kelso browser setup</code> make; don&apos;t
                confirm unless you know where it came from.
              </Alert>
            ) : null}
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
              <dt className="text-muted-foreground">Request</dt>
              <dd className="font-mono break-all">
                <PlainText text={`${h.data.x.request.method} ${h.data.x.request.route}`} />
              </dd>
              {Object.entries(h.data.x.request.params ?? {}).map(([k, v]) => (
                <div key={k} className="contents">
                  <dt className="text-muted-foreground">
                    <PlainText text={k} />
                  </dt>
                  <dd className="font-mono break-all">
                    <PlainText text={String(v)} />
                  </dd>
                </div>
              ))}
              {h.data.x.request.expected_version != null ? (
                <div className="contents">
                  <dt className="text-muted-foreground">Only over</dt>
                  <dd className="font-mono break-all">
                    <PlainText text={h.data.x.request.expected_version} />
                  </dd>
                </div>
              ) : null}
            </dl>
            <PolicyChangeView api={api} h={h.data.x} />
            {h.data.x.request.body != null ? (
              <div className="max-h-64 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-xs break-all" data-testid="step-up-body">
                {/* The JSON's own line breaks; a newline inside a value is escaped by JSON itself (\n). */}
                <PlainText text={JSON.stringify(h.data.x.request.body, null, 2)} max={Number.MAX_SAFE_INTEGER} multiline />
              </div>
            ) : null}
            {!h.data.matches ? <Alert variant="destructive">The request shown doesn't match the one the passkey would confirm. Don't confirm it.</Alert> : null}
            {done ? <Alert data-testid="step-up-done">Confirmed. Return to your terminal; the command continues there.</Alert> : null}
            {denied ? (
              <Alert data-testid="step-up-denied">
                Denied. Nothing was changed, and the command in the terminal stops. If you didn&apos;t run it, a device signed in as you may be misused: sign it out
                under Devices, or tell your administrator.
              </Alert>
            ) : null}
            <ErrorAlert error={confirm.error} />
            <ErrorAlert error={deny.error} />
          </CardContent>
          {/* Once confirmed or denied there is nothing left to decide: the page shows that state alone. */}
          {done || denied ? null : (
            <CardFooter className="flex gap-2">
              <Button onClick={() => void confirm.run()} disabled={!h.data.matches || busy}>
                {viaProvider ? (confirm.busy ? "Confirming at your provider…" : "Confirm at your identity provider") : confirm.busy ? "Waiting for your passkey…" : "Confirm with passkey"}
              </Button>
              <Button variant="outline" onClick={() => void deny.run()} disabled={busy}>
                {deny.busy ? "Denying…" : "Deny"}
              </Button>
            </CardFooter>
          )}
        </Card>
      ) : null}
    </Page>
  );
}
