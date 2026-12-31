// The card on the permissions page with which a workspace sets how long agents, apps and devices keep their access (05 A
// workspace's own limits). It says whom a change reaches before it is saved.

import { Alert, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Field, Input, PlainText, Spinner, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { useEffect, useState } from "react";

import { accessLimitsText, changedLines, daysOf, helps, type Limits, often, reachedLine, secondsOf, shortForAWeekend } from "../lib/access-limits";
import type { Lang } from "../lib/permissions";
import { useSession } from "../lib/session";
import { ErrorAlert } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { allUsers, Held, heldOf } from "./users";

type Preview = Schemas["AccessLimitsPreview"];

const body = (l: Limits): Schemas["AccessLimits"] => ({ idle_max_s: l.idle, age_max_s: l.age });

/** usePreview asks whom the limits reach, a moment after they stop changing. Only the answer to these very limits, asked against those
 * that hold (etag), counts. */
function usePreview(next: Limits | undefined, etag: string): { data: Preview | undefined; error: unknown; again: () => void } {
  const { api } = useSession();
  const [tries, setTries] = useState(0);
  const asked = next ? JSON.stringify(body(next)) : "";
  const key = asked && `${asked} ${etag} ${tries}`;
  const [state, setState] = useState<{ key: string; data?: Preview; error?: unknown }>({ key: "" });
  useEffect(() => {
    if (!key) return;
    let live = true;
    const id = setTimeout(() => {
      api.previewAccessLimits(JSON.parse(asked) as Schemas["AccessLimits"]).then(
        (data) => live && setState({ key, data }),
        (error: unknown) => live && setState({ key, error }),
      );
    }, 300);
    return () => {
      live = false;
      clearTimeout(id);
    };
  }, [api, asked, key]);
  const again = () => setTries((n) => n + 1);
  return state.key === key ? { data: state.data, error: state.error, again } : { data: undefined, error: undefined, again };
}

export function AccessLimits({ lang }: { lang: Lang }) {
  const { api, me } = useSession();
  const stepUp = useStepUp();
  const t = accessLimitsText[lang];
  const loaded = useLoad(() => api.getAccessLimits(), [api]);
  const [draft, setDraft] = useState<{ idle?: string; age?: string } | undefined>(); // only what the person touched
  const [saved, setSaved] = useState(false);
  // What waits for the second person, also when somebody else asked or the page was loaded again.
  const waiting = useLoad(() => api.listApprovals({ status: ["pending"], op: "kelso.settings.access" }), [api]);
  const own = loaded.data?.data.workspace;
  const was: Limits = { idle: own?.idle_max_s ?? 0, age: own?.age_max_s ?? 0 };
  const host = loaded.data?.data.operator;
  const max: Limits = { idle: host?.idle_max_s ?? 0, age: host?.age_max_s ?? 0 };
  const read = (k: keyof Limits) => {
    const field = draft?.[k] ?? daysOf(was[k]);
    const s = secondsOf(field, was[k]);
    // The gateway looks only at a limit that changes: a stricter host doesn't stand in the way of the other one.
    const wrong = s === undefined ? t.wrong : s !== was[k] && max[k] && s > max[k] ? t.tooLong(max[k]) : undefined;
    return { field, wrong, seconds: wrong || s === undefined ? undefined : s };
  };
  const fields = { idle: read("idle"), age: read("age") };
  const next = fields.idle.seconds !== undefined && fields.age.seconds !== undefined ? { idle: fields.idle.seconds, age: fields.age.seconds } : undefined;
  const dirty = !!next && (next.idle !== was.idle || next.age !== was.age);
  const preview = usePreview(dirty ? next : undefined, loaded.data?.etag ?? "");
  const others = !!preview.data?.others.length && !!me?.scopes.includes("admin:users");
  const users = useLoad(async () => (others ? new Map((await allUsers(api)).map((u) => [u.id, u.display_name])) : new Map<string, string>()), [api, others]);
  const save = useAction(async () => {
    if (!next || !preview.data) return;
    const signer = preview.data.loosens ? stepUp({ title: t.stepUpTitle, lines: changedLines(t, was, next) }) : undefined;
    try {
      const r = await api.putAccessLimits(body(next), loaded.data?.etag ?? "", signer);
      setSaved(!heldOf(r.data));
    } catch (e) {
      if (e instanceof ApiError && e.code === "conflict") loaded.reload();
      throw e;
    }
    setDraft(undefined);
    waiting.reload();
    loaded.reload();
  });
  // One that was asked against other limits than these can't take effect any more.
  const held = waiting.data?.items.find((a) => a.bind?.base === `${was.idle}-${was.age}`);
  const discard = () => {
    setDraft(undefined);
    save.reset();
    loaded.reload();
  };
  if (loaded.error) return <ErrorAlert error={loaded.error} />;
  if (!loaded.data || !host) return <Spinner label={t.loading} />;
  const conflict = save.error instanceof ApiError && save.error.code === "conflict";
  const reached = preview.data ? reachedLine(t, preview.data, users.data ?? new Map()) : undefined;
  const field = (k: keyof Limits, hint: string, { field: value, wrong } = fields[k]) => (
    <Field label={t[k]} htmlFor={`limit-${k}`} hint={hint}>
      <Input
        id={`limit-${k}`}
        inputMode="numeric"
        className="w-28"
        value={value}
        aria-invalid={!!wrong || undefined}
        aria-describedby={`limit-${k}-hint${wrong ? ` limit-${k}-error` : ""}`}
        onChange={(e) => {
          setSaved(false);
          save.reset();
          setDraft({ ...draft, [k]: e.target.value });
        }}
      />
      {wrong ? (
        <p id={`limit-${k}-error`} className="text-xs text-destructive">
          {wrong}
        </p>
      ) : null}
    </Field>
  );
  return (
    <Card data-testid="access-limits">
      <CardHeader>
        <CardTitle>
          <h2>{t.title}</h2>
        </CardTitle>
        <CardDescription>{t.hint}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {field("idle", t.hostIdle(host.idle_default_s, host.idle_max_s))}
        {field("age", `${t.hostAge(host.age_max_s)} ${t.ageHint}`)}
        {dirty ? (
          <div className="flex flex-col gap-2 rounded-lg border bg-muted/40 p-3 text-sm" aria-live="polite" data-testid="access-limits-effects">
            <p className="font-medium">{t.effects}</p>
            {preview.data ? (
              <>
                <p data-testid="access-limits-reached">
                  {reached ? (
                    <>
                      {t.reaches}: <PlainText escaped={reached} max={1500} />. {t.told} {helps(t, was, next)}
                    </>
                  ) : (
                    t.nobody
                  )}
                </p>
                {next.idle && next.idle !== was.idle ? <p>{often(t, next.idle, host.idle_default_s)}</p> : null}
                {shortForAWeekend(next) ? <p>{t.weekend}</p> : null}
                {preview.data.loosens ? <p>{t.loosens}</p> : null}
              </>
            ) : preview.error ? (
              <>
                <ErrorAlert error={preview.error} />
                <Button size="sm" variant="outline" className="self-start" onClick={preview.again}>
                  {t.again}
                </Button>
              </>
            ) : (
              <Spinner label={t.previewing} />
            )}
          </div>
        ) : null}
        {held ? <Held a={held} what={t.waits(Number(held.bind?.idle_max_s), Number(held.bind?.age_max_s))} /> : null}
        {conflict ? <Alert variant="destructive">{t.changed}</Alert> : <ErrorAlert error={save.error} />}
        {draft ? (
          <div className="flex flex-wrap gap-2">
            <Button disabled={!dirty || !preview.data || save.busy} onClick={() => void save.run()}>
              {save.busy ? t.saving : preview.data?.loosens ? t.saveConfirmed : t.save}
            </Button>
            <Button variant="outline" disabled={save.busy} onClick={discard}>
              {t.discard}
            </Button>
          </div>
        ) : saved ? (
          <p role="status" className="text-sm">
            {t.saved}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
