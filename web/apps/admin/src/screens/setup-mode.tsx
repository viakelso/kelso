// Setup mode (30 Agent-driven setup): for 15, 30 or 60 minutes one of the person's agents
// makes the setup changes on the change-set allowlist itself, as the person, without a touch each time. It is turned on
// and extended only here, with a passkey touch in the browser (never from a CLI an agent on the same machine could
// drive). The page says what the agent may and may never do; the banner under the header shows the time left on every
// page, with End and the way to review (and undo) what it changed.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Field, PlainText, SegmentedControl, Select, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useId, useMemo, useState } from "react";

import { changeSetsText } from "../lib/changesets-i18n";
import { pageLang } from "../lib/connstate";
import { Link, p, useRouter } from "../lib/router";
import { useSession } from "../lib/session";
import { BackLink, ErrorAlert, Loading, Page, PageLang } from "../lib/ui";
import { useAction, useLoad, useNow, usePoll } from "../lib/use-async";
import { who } from "./change-sets";

type Minutes = 15 | 30 | 60;
const lifetimes: readonly Minutes[] = [15, 30, 60];

/** mmss is the time left as m:ss (or h:mm:ss), never negative. */
export function mmss(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = String(s % 60).padStart(2, "0");
  return h ? `${h}:${String(m).padStart(2, "0")}:${sec}` : `${m}:${sec}`;
}

/** useSetupMode follows the open setup mode, polling in the background; key reloads it (the page's path). */
export function useSetupMode(key = "") {
  const { api } = useSession();
  const got = useLoad((how) => (how.background ? api.background : api).getSetupMode(), [api, key]);
  usePoll(() => got.reload({ background: true }), 30_000);
  return got;
}

/** SetupMode turns the mode on for one agent, or shows the open mode with Extend and End. */
export function SetupMode() {
  const { api } = useSession();
  const stepUp = useStepUp();
  const lang = useMemo(() => pageLang(), []);
  const t = changeSetsText[lang];
  const mode = useSetupMode();
  const devices = useLoad(() => api.listSignedInDevices(), [api]);
  const agents = (devices.data?.items ?? []).filter((d) => d.kind === "agent");
  const [agent, setAgent] = useState("");
  const [minutes, setMinutes] = useState<Minutes>(15);
  const [extendTo, setExtendTo] = useState<Minutes>(30);
  const [ended, setEnded] = useState<Schemas["SetupMode"] | null>(null);
  const agentId = useId();
  const durId = useId();
  const now = useNow(1000);
  const chosen = agent || agents[0]?.id || "";
  const open = useAction(async () => {
    const a = agents.find((d) => d.id === chosen);
    if (!a) return;
    await api.openSetupMode(a.id, minutes, stepUp({ title: t.modeStepUp.open(a.name, minutes), lines: [] }));
    setEnded(null);
    mode.reload();
  });
  const extend = useAction(async () => {
    await api.extendSetupMode(extendTo, stepUp({ title: t.modeStepUp.extend(extendTo), lines: [] }));
    mode.reload();
  });
  const end = useAction(async () => {
    setEnded(await api.endSetupMode());
    mode.reload();
  });
  const m = mode.data?.mode;
  const options = lifetimes.map((n) => ({ value: String(n) as `${Minutes}`, label: t.minutes(n) }));
  return (
    <PageLang value={lang}>
      <div lang={lang} className="contents" data-testid="setup-mode-page">
        <Page title={t.modeTitle} description={t.modeDescription} actions={<BackLink to="/change-sets">{t.allSets}</BackLink>}>
          {mode.loading && !mode.data ? <Loading what={t.modeTitle} lang={lang} /> : null}
          <ErrorAlert error={mode.error} />
          {ended ? (
            <Alert role="status" data-testid="setup-mode-ended">
              {t.ended}{" "}
              <Link to={p`/change-sets/${ended.change_set}`} className="font-medium underline underline-offset-4">
                {t.reviewLog}
              </Link>
            </Alert>
          ) : null}
          {m ? (
            <Card data-testid="setup-mode-on">
              <CardHeader>
                <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                  <Badge variant="warning">{t.status.open}</Badge>
                  <span>
                    {t.onFor}{" "}
                    <PlainText text={who(m.agent)} max={80} />
                  </span>
                </CardTitle>
                <CardDescription data-testid="setup-mode-left">{t.left(mmss(Date.parse(m.expires_at) - now))}</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3 text-sm">
                <div className="flex flex-col gap-1">
                  <span id={durId} className="text-sm font-medium">
                    {t.extend}
                  </span>
                  <SegmentedControl labelledBy={durId} value={String(extendTo) as `${Minutes}`} options={options} onChange={(v) => setExtendTo(Number(v) as Minutes)} size="sm" />
                </div>
                <ErrorAlert error={extend.error ?? end.error} />
              </CardContent>
              <CardFooter className="flex flex-wrap gap-2">
                <Button variant="outline" disabled={extend.busy} onClick={() => void extend.run()}>
                  {t.extendTo(extendTo)}
                </Button>
                <Button variant="destructive" disabled={end.busy} onClick={() => void end.run()} data-testid="setup-mode-end">
                  {t.end}
                </Button>
                <Link to={p`/change-sets/${m.change_set}`} className="inline-flex min-h-9 items-center px-2 text-sm font-medium underline underline-offset-4">
                  {t.reviewLog}
                </Link>
              </CardFooter>
            </Card>
          ) : mode.data ? (
            <Card data-testid="setup-mode-off">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void open.run();
                }}
              >
                <CardHeader>
                  <CardTitle className="text-base">{t.modeOff}</CardTitle>
                  <CardDescription>{t.endsWhen}</CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-4 text-sm">
                  {devices.data && agents.length === 0 ? <Alert>{t.noAgents}</Alert> : null}
                  {agents.length ? (
                    <Field label={t.agent} htmlFor={agentId}>
                      <Select id={agentId} value={chosen} onChange={(e) => setAgent(e.target.value)}>
                        {agents.map((a) => (
                          <option key={a.id} value={a.id}>
                            {a.name}
                          </option>
                        ))}
                      </Select>
                    </Field>
                  ) : null}
                  <div className="flex flex-col gap-1">
                    <span id={durId + "-open"} className="text-sm font-medium">
                      {t.duration}
                    </span>
                    <SegmentedControl labelledBy={durId + "-open"} value={String(minutes) as `${Minutes}`} options={options} onChange={(v) => setMinutes(Number(v) as Minutes)} />
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <p className="font-medium">{t.mayDo}</p>
                      <ul className="ms-4 list-disc text-muted-foreground">
                        {t.mayDoItems.map((s) => (
                          <li key={s}>{s}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <p className="font-medium">{t.never}</p>
                      <ul className="ms-4 list-disc text-muted-foreground">
                        {t.neverItems.map((s) => (
                          <li key={s}>{s}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                  <ErrorAlert error={open.error} />
                </CardContent>
                <CardFooter>
                  <Button type="submit" disabled={open.busy || !chosen} data-testid="setup-mode-open">
                    {t.open}
                  </Button>
                </CardFooter>
              </form>
            </Card>
          ) : null}
        </Page>
      </div>
    </PageLang>
  );
}

/** SetupModeBanner is the line under the header while a setup mode is on: the agent, the time left, End, Review. */
export function SetupModeBanner() {
  const { api } = useSession();
  const { loc } = useRouter();
  const lang = useMemo(() => pageLang(), []);
  const t = changeSetsText[lang];
  const mode = useSetupMode(loc.path);
  const now = useNow(1000);
  const end = useAction(async () => {
    await api.endSetupMode();
    mode.reload();
  });
  const m = mode.data?.mode;
  if (!m) return null;
  const left = Date.parse(m.expires_at) - now;
  return (
    <div lang={lang} role="status" data-testid="setup-mode-banner" className="border-b bg-warning text-warning-foreground">
      <div className="mx-auto flex max-w-5xl flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-sm sm:px-6">
        <span className="font-medium">
          {t.onFor}{" "}
          <PlainText text={who(m.agent)} max={80} />
        </span>
        <span className="tabular-nums">{t.left(mmss(left))}</span>
        <span className="ms-auto flex flex-wrap gap-2">
          <Link to={p`/change-sets/${m.change_set}`} className="inline-flex min-h-8 items-center px-1 font-medium underline underline-offset-4">
            {t.reviewLog}
          </Link>
          <Button size="sm" variant="outline" disabled={end.busy} onClick={() => void end.run()}>
            {t.end}
          </Button>
        </span>
      </div>
    </div>
  );
}
