// The end of an access and what its person can do about it (05 The clock), on the Devices and Apps pages. Keeping it once
// asks for nothing more; keeping it until its person ends it takes a confirmation, since then nothing else ends it.

import { Button, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";

import { accessChoices, accessEndText, endText } from "../lib/access-end-i18n";
import type { Lang } from "../lib/permissions";
import { useSession } from "../lib/session";
import { ErrorAlert } from "../lib/ui";
import { useAction } from "../lib/use-async";

/** AccessEnd shows when the access of holder ends, with the choices that would change it. */
export function AccessEnd({ holder, name, access, lang = "en", onDone }: { holder: string; name: string; access: Schemas["AccessEnd"]; lang?: Lang; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const t = accessEndText[lang];
  const can = accessChoices(access);
  const act = useAction(async (f: () => Promise<unknown>) => {
    await f();
    onDone();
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
  return (
    <div className="flex flex-col items-start gap-1" data-testid="access-end">
      <span>{endText(access, lang)}</span>
      {access.until_ended && access.ends_at ? <span className="text-muted-foreground">{t.fixedKept}</span> : null}
      {can.keep || can.untilEnded || can.whileUsed ? (
        <span className="flex flex-wrap gap-2">
          {can.keep ? (
            <Button size="sm" variant="outline" disabled={act.busy} aria-label={t.keepLabel(name)} onClick={() => void act.run(() => api.keepAccess(holder))}>
              {t.keep}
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
