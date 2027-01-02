// The end of an access and what its person can do about it (05 The clock), on the Devices and Apps pages. Keeping it once
// asks for nothing more; keeping it until its person ends it takes a confirmation, since then nothing else ends it.

import { Button, PlainText, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useEffect, useRef } from "react";

import { accessChoices, accessEndText, endText, limitText } from "../lib/access-end-i18n";
import type { Lang } from "../lib/permissions";
import { Link } from "../lib/router";
import { useSession } from "../lib/session";
import { ErrorAlert, when } from "../lib/ui";
import { useAction, usePoll } from "../lib/use-async";

/** AccessEnd shows when the access of holder ends, with the choices that would change it. */
export function AccessEnd({ holder, name, access, lang = "en", onDone }: { holder: string; name: string; access: Schemas["AccessEnd"]; lang?: Lang; onDone?: () => void }) {
  const { api, look } = useSession();
  const stepUp = useStepUp();
  const t = accessEndText[lang];
  const can = accessChoices(access);
  const limit = limitText(access, lang);
  const act = useAction(async (f: () => Promise<unknown>) => {
    await f();
    onDone?.();
    await look(); // what the home page names
  });
  const untilEnded = () =>
    api.keepAccessUntilEnded(
      holder,
      stepUp({
        title: t.stepUp,
        lines: [
          { label: t.holder, value: name },
          { label: t.effect, value: t.effectValue },
        ],
      }),
    );
  const removeEnd = () =>
    api.removeChosenEnd(
      holder,
      stepUp({
        title: t.removeEndTitle,
        lines: [
          { label: t.holder, value: name },
          { label: t.removeEndEffect, value: t.removeEndValue },
        ],
      }),
    );
  return (
    <div className="flex flex-col items-start gap-1" data-testid="access-end">
      <span>{endText(access, lang)}</span>
      {limit ? <span className="text-muted-foreground">{limit}</span> : null}
      {can.keep || can.untilEnded || can.whileUsed || can.removeEnd ? (
        <span className="flex flex-wrap gap-2">
          {can.keep ? (
            <Button size="sm" variant="outline" disabled={act.busy} aria-label={t.keepLabel(name)} onClick={() => void act.run(() => api.keepAccess(holder))}>
              {t.keep}
            </Button>
          ) : null}
          {can.removeEnd ? (
            <Button size="sm" variant="outline" disabled={act.busy} aria-label={t.removeEndLabel(name)} onClick={() => void act.run(removeEnd)}>
              {t.removeEnd}
            </Button>
          ) : null}
          {can.untilEnded ? (
            <Button size="sm" variant="outline" disabled={act.busy} aria-label={t.keepUntilEndedLabel(name)} onClick={() => void act.run(untilEnded)}>
              {t.keepUntilEnded}
            </Button>
          ) : null}
          {can.whileUsed ? (
            <Button size="sm" variant="outline" disabled={act.busy} aria-label={t.whileUsedLabel(name)} onClick={() => void act.run(() => api.keepAccessWhileUsed(holder))}>
              {t.whileUsed}
            </Button>
          ) : null}
        </span>
      ) : null}
      <ErrorAlert error={act.error} />
    </div>
  );
}

/** Again is what a person does to give an access again. */
function Again({ holder, ofWorkspace, before, lang }: { holder: string; ofWorkspace?: boolean | undefined; before?: boolean; lang: Lang }) {
  const t = accessEndText[lang];
  if (ofWorkspace)
    return (
      <Link to="/team/agents" className="underline underline-offset-2">
        {before ? t.onceEndedOfWorkspace : t.againOfWorkspace}
      </Link>
    );
  if (holder.startsWith("app_")) return t.againApp;
  if (!holder.startsWith("agt_")) return t.againDevice;
  return (
    <Link to="/connect" className="underline underline-offset-2">
      {t.againAgent}
    </Link>
  );
}

/** Ended tells the person what stopped working for them since they last looked and why, until they dismiss it. */
export function Ended({ lang = "en" }: { lang?: Lang }) {
  const { me, api, look } = useSession();
  const seen = useAction(async (holders: string[]) => {
    for (const h of holders) await api.seeEndedAccess(h);
    await look();
  });
  const ended = me?.ended ?? [];
  const t = accessEndText[lang];
  if (!ended.length) return null;
  const list = (items: typeof ended) => (
    <ul className="flex flex-col gap-2 text-sm">
      {items.map((a) => (
        <li key={a.holder}>
          <span className="font-medium">
            <PlainText escaped={a.name || a.holder} max={64} />
          </span>{" "}
          {a.of_workspace ? `${t.ofWorkspace} ` : null}
          {t.endedAt(when(a.ended_at), a.reason)}{" "}
          <span className="text-muted-foreground">
            <Again holder={a.holder} ofWorkspace={a.of_workspace} lang={lang} />
          </span>
        </li>
      ))}
    </ul>
  );
  return (
    <section aria-labelledby="ended" data-testid="ended" className="flex flex-col items-start gap-3 rounded-xl border bg-card p-4 shadow-sm">
      <h2 id="ended" className="font-medium">
        {t.endedTitle}
      </h2>
      {list(ended.slice(0, shownSoon))}
      {ended.length > shownSoon ? (
        <details>
          <summary className="cursor-pointer text-sm">{t.moreEnded(ended.length - shownSoon)}</summary>
          <div className="pt-2">{list(ended.slice(shownSoon))}</div>
        </details>
      ) : null}
      <Button size="sm" variant="outline" disabled={seen.busy} onClick={() => void seen.run(ended.map((a) => a.holder))}>
        {t.seen}
      </Button>
      <ErrorAlert error={seen.error} />
    </section>
  );
}

/** shownSoon is how many the home page names; the pages they link to have all of them, those that end soon on top. */
const shownSoon = 3;

/** EndingSoon tells the person which of their accesses end soon, and lets them keep those that use would keep. Nothing while
 * there is none. */
export function EndingSoon({ lang = "en" }: { lang?: Lang }) {
  const { me, look } = useSession();
  const first = useRef(look);
  useEffect(() => void first.current(), []); // the answer to a sign-in doesn't name them
  usePoll(() => void look(), 30_000); // a short access gets near its end while the page is open
  const soon = me?.ending_soon ?? [];
  const t = accessEndText[lang];
  if (!soon.length) return null;
  // Agents set up on one day end on one day: a long list would hide the rest of the home page.
  const more = soon.slice(shownSoon);
  const apps = more.filter((a) => a.holder.startsWith("app_")).length;
  const shared = more.filter((a) => a.of_workspace).length;
  const devices = more.length - apps - shared;
  return (
    <section aria-labelledby="ending-soon" data-testid="ending-soon" className="flex flex-col gap-3 rounded-xl border border-warning-foreground/30 bg-warning/40 p-4 shadow-sm">
      <div>
        <h2 id="ending-soon" className="font-medium">
          {t.soonTitle}
        </h2>
        <p className="text-sm text-muted-foreground">{t.soonBody}</p>
      </div>
      <ul className="flex flex-col gap-3">
        {soon.slice(0, shownSoon).map((a) => (
          <li key={a.holder} className="flex flex-col gap-1 text-sm">
            <span className="font-medium">
              <PlainText escaped={a.name || a.holder} max={64} /> {a.of_workspace ? t.ofWorkspace : null}
            </span>
            <AccessEnd holder={a.holder} name={a.name || a.holder} access={a.access} lang={lang} />
            {a.access.unless_used || (a.of_workspace && a.access.chosen) ? null : (
              <span className="text-muted-foreground">
                <Again holder={a.holder} ofWorkspace={a.of_workspace} before lang={lang} />
              </span>
            )}
          </li>
        ))}
      </ul>
      {more.length ? (
        <p className="flex flex-wrap gap-x-4 text-sm">
          {devices ? (
            <Link to="/devices" className="underline underline-offset-2">
              {t.moreDevices(devices)}
            </Link>
          ) : null}
          {shared ? (
            <Link to="/team/agents" className="underline underline-offset-2">
              {t.moreOfWorkspace(shared)}
            </Link>
          ) : null}
          {apps ? (
            <Link to="/apps" className="underline underline-offset-2">
              {t.moreApps(apps)}
            </Link>
          ) : null}
        </p>
      ) : null}
    </section>
  );
}
