// Withheld content (08 Withheld-content release, 10 Data rules). A data rule may withhold a value from what
// an agent reads (an IBAN, a one-time code); the agent then sees a placeholder, and may ask for the value back. That
// release is an approval like any other, decided on its own (never in a group) with a passkey: the approver sees the
// value masked by their own profile, never more than they could read themselves, and approving gives the value to
// the agent once. This page lists the release requests waiting and links the data rules, which are read-only here.

import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle, cn, PlainText, WithheldNote } from "@kelso/ui";
import { type Schemas } from "@kelso/sdk-ts";

import { Link, p } from "../lib/router";
import { useConfirmWords } from "../lib/confirm-words";
import { useSession } from "../lib/session";
import { Empty, ErrorAlert, Loading, Page, relative, when } from "../lib/ui";
import { useLoad } from "../lib/use-async";

type Approval = Schemas["Approval"];

/** The gateway's own ops an approval may hold: what each asks for, in words. */
const internalTitles: Record<string, string> = {
  "kelso.content.release": "Release a withheld value",
  "kelso.team.member": "Change a member",
  "kelso.settings.team": "Change the team settings",
  "kelso.settings.limits": "Raise the workspace's approval limits",
  "kelso.settings.access": "Change how long agents, apps and devices keep their access",
  "kelso.policy.activate": "Activate a policy version",
};

/** internalTitle names a gateway-internal op ("kelso.content.release@1"); a connector's op has none. */
export function internalTitle(op: string): string | undefined {
  return internalTitles[op.split("@")[0] ?? ""];
}

/** isRelease: the approval asks for a withheld value back. */
export function isRelease(a: Pick<Approval, "op"> & { action?: Approval["action"] }): boolean {
  return a.action === "release" || a.op.split("@")[0] === "kelso.content.release";
}

/** ReleaseCard is a release request's content: the value as the approver's own profile masks it, and what approving does. */
export function ReleaseCard({ a }: { a: Approval }) {
  const pv = a.preview;
  if (a.withheld) return <WithheldNote withheld={a.withheld} />;
  return (
    <section data-testid="release" aria-labelledby={`rel-${a.id}`} className="flex flex-col gap-2 rounded-lg border p-3">
      <h3 id={`rel-${a.id}`} className="text-sm font-semibold">
        The withheld value
      </h3>
      <p className="text-xs text-muted-foreground">Shown masked by your own profile: you see no more of it than you could read yourself.</p>
      {pv?.text !== undefined ? (
        <PlainText escaped={pv.text} multiline mono className="max-h-40 overflow-auto rounded-md border bg-muted/40 p-2 text-sm" />
      ) : (
        <p className="text-sm text-muted-foreground">Your profile masks all of it.</p>
      )}
      <p className="text-sm">Approving gives the value to the agent that asked, once. It is never shown to the agent again without a new request.</p>
      {pv?.risk_notes?.length ? (
        <ul className="list-disc ps-5 text-sm text-muted-foreground">
          {pv.risk_notes.map((n, i) => (
            <li key={i}>
              <PlainText escaped={n} />
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}

export function ContentTabs({ current }: { current: "withheld" | "rules" }) {
  const tabs = [
    { to: "/content", key: "withheld", label: "Withheld content" },
    { to: "/content/rules", key: "rules", label: "Data rules" },
  ] as const;
  return (
    <nav aria-label="Content" className="inline-flex max-w-full flex-wrap rounded-lg border border-input bg-muted/50 p-0.5">
      {tabs.map((t) => (
        <Link
          key={t.key}
          to={t.to}
          aria-current={current === t.key ? "page" : undefined}
          className={cn(
            "inline-flex min-h-9 items-center rounded-md px-3 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring",
            current === t.key && "bg-background text-foreground shadow-sm ring-1 ring-border",
          )}
        >
          {t.label}
        </Link>
      ))}
    </nav>
  );
}

export function Content() {
  const { api } = useSession();
  const words = useConfirmWords();
  const list = useLoad(() => api.listApprovals({ status: ["pending"], op: "kelso.content.release" }), [api]);
  const items = (list.data?.items ?? []).filter(isRelease);
  return (
    <Page title="Content" description="What the data rules kept from agents, and the requests to give a value back.">
      <ContentTabs current="withheld" />
      <Card>
        <CardHeader>
          <CardTitle>Withheld content</CardTitle>
          <CardDescription>An agent that meets a withheld value sees a placeholder. It may ask for the value; {words.decider} decides, one request at a time.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {list.error ? <ErrorAlert error={list.error} /> : null}
          {list.loading && !list.data ? <Loading what="release requests" /> : null}
          {list.data && !items.length ? <Empty title="No release requests waiting" /> : null}
          {items.length ? (
            <ul className="flex flex-col divide-y rounded-lg border" aria-label="Release requests">
              {items.map((a) => (
                <li key={a.id} data-testid="release-request" className="flex flex-col gap-1.5 p-3 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <Link to={p`/approvals/${a.id}`} className="font-medium underline-offset-2 hover:underline">
                      <PlainText escaped={a.summary} max={160} />
                    </Link>
                    <span className="text-xs text-muted-foreground">
                      <PlainText text={a.connection_label ?? a.connection} max={60} /> · asked {relative(a.created_at)}
                    </span>
                  </div>
                  <span className="flex shrink-0 items-center gap-2 text-xs text-muted-foreground">
                    <Badge variant="outline">on its own</Badge>
                    <span title={when(a.expires_at)}>expires {relative(a.expires_at)}</span>
                  </span>
                </li>
              ))}
            </ul>
          ) : null}
        </CardContent>
      </Card>
      <Alert>
        Which values are withheld, dropped or masked is set by the workspace's data rules. <Link to="/content/rules" className="font-medium underline underline-offset-4">Open the rules</Link>
      </Alert>
    </Page>
  );
}
