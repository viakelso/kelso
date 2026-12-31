// Data rules (10 Data rules): what the active policy drops, masks or withholds from what agents read, and
// the locks that never let a kind of value through. Read-only here: the rules are part of the policy document, which
// is edited and activated on the policy page with its own checks and step-up. A member can't read the policy, so the
// page says so instead of showing an empty list.

import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle, PlainText } from "@kelso/ui";

import { useConnectionNames } from "../lib/connection-names";
import { Link } from "../lib/router";
import { useSession } from "../lib/session";
import { Empty, ErrorAlert, Loading, Page } from "../lib/ui";
import { useLoad } from "../lib/use-async";
import { ContentTabs } from "./content";
import { isManager } from "./users";

export interface DataRuleRow {
  name: string;
  where: string;
  match: string;
  action: string;
  unit?: string;
  ttl?: string;
}
export interface LockRow {
  connection: string;
  scope: string;
  never: string[];
}

const obj = (x: unknown): Record<string, unknown> | undefined => (x && typeof x === "object" && !Array.isArray(x) ? (x as Record<string, unknown>) : undefined);
const str = (x: unknown): string | undefined => (typeof x === "string" ? x : typeof x === "number" ? String(x) : undefined);

/** words is a match condition's value as text: a list joined, a detector by its name, anything else as JSON. */
function words(v: unknown): string {
  if (Array.isArray(v)) return v.map(words).join(", ");
  const o = obj(v);
  if (o && typeof o.name === "string") return o.name;
  return str(v) ?? JSON.stringify(v);
}

function masking(doc: unknown): Record<string, unknown> | undefined {
  return obj(obj(doc)?.masking);
}

/** dataRulesOf lists the document's masking rules in order, each with where it applies and its conditions in words. */
export function dataRulesOf(doc: unknown): DataRuleRow[] {
  const rules = masking(doc)?.rules;
  if (!Array.isArray(rules)) return [];
  return rules.flatMap((r, i) => {
    const o = obj(r);
    if (!o) return [];
    const m = obj(o.match) ?? {};
    const cond = Object.entries(m)
      .filter(([k]) => k !== "connection")
      .map(([k, v]) => `${k.replace(/_/g, " ")} ${words(v)}`);
    const row: DataRuleRow = { name: str(o.name) ?? `rule ${i + 1}`, where: str(m.connection) ?? "every connection", match: cond.join("; ") || "everything", action: str(o.action) ?? "—" };
    if (str(o.unit)) row.unit = str(o.unit)!;
    if (str(o.ttl)) row.ttl = str(o.ttl)!;
    return [row];
  });
}

/** locksOf lists the document's locks: per connection (and scope), the kinds of value never let through. */
export function locksOf(doc: unknown): LockRow[] {
  const locks = masking(doc)?.locks;
  if (!Array.isArray(locks)) return [];
  return locks.flatMap((l) => {
    const o = obj(l);
    if (!o) return [];
    return [{ connection: str(o.connection) ?? "every connection", scope: str(o.scope) ?? "", never: Array.isArray(o.never_pass) ? o.never_pass.map(words) : [] }];
  });
}

export function DataRules() {
  const { api, me } = useSession();
  const manager = isManager(me);
  const pol = useLoad(async () => (manager ? (await api.getActivePolicy()).data : undefined), [api, manager]);
  const name = useConnectionNames();
  const rules = dataRulesOf(pol.data?.document);
  const locks = locksOf(pol.data?.document);
  return (
    <Page title="Content" description="What the active policy keeps from agents.">
      <ContentTabs current="rules" />
      {!manager ? <Alert>The data rules are part of the workspace's policy, which owners and admins read.</Alert> : null}
      {pol.error ? <ErrorAlert error={pol.error} /> : null}
      {pol.loading && !pol.data ? <Loading what="the data rules" /> : null}
      {pol.data ? (
        <>
          <Card>
            <CardHeader>
              <CardTitle>Data rules</CardTitle>
              <CardDescription>
                In order, from policy version {pol.data.version}. To change them, edit the policy:{" "}
                <Link to="/policy" className="font-medium underline underline-offset-4">
                  Policy rules
                </Link>
              </CardDescription>
            </CardHeader>
            <CardContent>
              {!rules.length ? <Empty title="No data rules">Agents read what the connections return, screened as usual.</Empty> : null}
              {rules.length ? (
                <ol className="flex flex-col divide-y rounded-lg border" aria-label="Data rules">
                  {rules.map((r, i) => (
                    <li key={i} data-testid="data-rule" className="flex flex-col gap-1.5 p-3">
                      <span className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">
                          <PlainText text={r.name} max={80} />
                        </span>
                        <Badge variant={r.action === "withhold" ? "warning" : "secondary"}>{r.action}</Badge>
                        {r.unit ? <Badge variant="outline">per {r.unit}</Badge> : null}
                        {r.ttl ? <Badge variant="outline">kept {r.ttl}</Badge> : null}
                      </span>
                      <dl className="grid grid-cols-1 gap-x-3 text-sm sm:grid-cols-[6rem_1fr]">
                        <dt className="text-xs leading-5 text-muted-foreground">Where</dt>
                        <dd className="min-w-0 [overflow-wrap:anywhere]">
                          <PlainText text={name(r.where)} max={80} />
                        </dd>
                        <dt className="text-xs leading-5 text-muted-foreground">When</dt>
                        <dd className="min-w-0 [overflow-wrap:anywhere]">
                          <PlainText text={r.match} mono max={240} />
                        </dd>
                      </dl>
                    </li>
                  ))}
                </ol>
              ) : null}
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>Locks</CardTitle>
              <CardDescription>Kinds of value that never reach an agent, whatever a rule or an approval says.</CardDescription>
            </CardHeader>
            <CardContent>
              {!locks.length ? <p className="text-sm text-muted-foreground">No locks.</p> : null}
              {locks.length ? (
                <ul className="flex flex-col divide-y rounded-lg border" aria-label="Locks">
                  {locks.map((l, i) => (
                    <li key={i} data-testid="data-lock" className="flex flex-col gap-1.5 p-3 sm:flex-row sm:items-center sm:justify-between">
                      <span className="text-sm font-medium">
                        <PlainText text={name(l.connection)} max={80} />
                        {l.scope ? <span className="ml-2 text-xs text-muted-foreground">{l.scope}</span> : null}
                      </span>
                      <span className="flex flex-wrap gap-1">
                        {l.never.map((n) => (
                          <Badge key={n} variant="outline">
                            {n}
                          </Badge>
                        ))}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : null}
            </CardContent>
          </Card>
        </>
      ) : null}
    </Page>
  );
}
