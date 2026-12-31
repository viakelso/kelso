// Who is behind a signed-in device, with what its person can state about it (05 The use of a caller). Stating it takes a
// confirmation, since a service may allow more then; taking it back doesn't.

import { Button, useStepUp } from "@kelso/ui";

import type { Lang } from "../lib/permissions";
import { useSession } from "../lib/session";
import { ErrorAlert, when } from "../lib/ui";
import { useAction } from "../lib/use-async";
import { withoutAgentText } from "../lib/without-agent-i18n";

export function WithoutAgent({ device, name, statedAt, lang = "en", onDone }: { device: string; name: string; statedAt?: string | undefined; lang?: Lang; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const t = withoutAgentText[lang];
  const act = useAction(async () => {
    if (statedAt) await api.withdrawDeviceWithoutAgent(device);
    else
      await api.stateDeviceWithoutAgent(
        device,
        stepUp({
          title: t.stepUp,
          lines: [
            { label: t.device, value: name },
            { label: t.you, value: t.youValue },
          ],
        }),
      );
    onDone();
  });
  return (
    <div className="flex flex-col items-start gap-1" data-testid="without-agent">
      <span>{statedAt ? t.without(when(statedAt)) : t.agent}</span>
      <Button size="sm" variant="outline" disabled={act.busy} aria-label={(statedAt ? t.withdrawLabel : t.stateLabel)(name)} onClick={() => void act.run()}>
        {statedAt ? t.withdraw : t.state}
      </Button>
      <ErrorAlert error={act.error} />
    </div>
  );
}
