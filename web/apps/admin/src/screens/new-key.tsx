// A new key for an agent (05 Resetting an agent's credentials), on the Devices page: for a key that may have been copied, or a machine
// that is gone. The dialog says before the confirmation what stops at once and what goes on, and shows the code after it.

import { Button, Dialog, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useState } from "react";

import { slug } from "../lib/agent-login";
import type { Lang } from "../lib/permissions";
import { newKeyText } from "../lib/new-key-i18n";
import { Link } from "../lib/router";
import { useInstall, useSession } from "../lib/session";
import { Command, ErrorAlert, when } from "../lib/ui";
import { useAction } from "../lib/use-async";
import { identityOf, keyCommand } from "../lib/install";

export type Given = Schemas["AgentKeyCode"] & { agent: string; name: string; identity: string | undefined };

/** givenCode adds to a code what the command that takes it on the agent's machine names. */
export const givenCode = (code: Schemas["AgentKeyCode"], agent: string, name: string, identity: string | undefined): Given => ({
  ...code,
  agent,
  name,
  identity,
});

/** KeyCode shows the code for an agent's new key, once. */
export function KeyCode({ given, watches, lang = "en", onDone }: { given: Given; watches: boolean; lang?: Lang; onDone: () => void }) {
  const t = newKeyText[lang];
  const command = keyCommand(window.location.origin, given.agent, `~/.config/kelso-agent-${slug(given.name)}`, given.identity, useInstall());
  return (
    <div className="flex flex-col gap-3 text-sm" data-testid="new-key-code">
      <p className="font-mono text-2xl tracking-widest">{given.code}</p>
      <p>{t.until(when(given.expires_at))}</p>
      <Command command={command} label={t.command} lang={lang} />
      <p className="text-muted-foreground">{t.directory}</p>
      {watches ? (
        <p>
          {t.watches}{" "}
          <Link to="/watches" className="underline underline-offset-2">
            {t.watchesLink}
          </Link>
        </p>
      ) : null}
      <div className="flex justify-end">
        <Button variant="outline" onClick={onDone}>
          {t.done}
        </Button>
      </div>
    </div>
  );
}

export function NewKey({ agent, name, waits, ofWorkspace = false, ended = false, lang = "en", onDone }: { agent: string; name: string; waits: boolean; ofWorkspace?: boolean; ended?: boolean; lang?: Lang; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const t = newKeyText[lang];
  const [open, setOpen] = useState(false);
  const [given, setGiven] = useState<Given | null>(null);
  const reset = useAction(async () => {
    // Read first: afterwards nothing may stand between the person and the only sight of the code.
    const identity = await identityOf(await api.getDiscovery());
    const signer = stepUp({ title: t.stepUp, lines: [{ label: t.agent, value: name }] });
    const code = await (ofWorkspace ? api.resetWorkspaceAgentKey(agent, signer) : api.resetAgentKey(agent, signer));
    setGiven(givenCode(code, agent, name, identity));
    onDone();
  });
  const close = () => {
    setOpen(false);
    setGiven(null);
  };
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)} aria-label={(waits ? t.againLabel : t.buttonLabel)(name)}>
        {waits ? t.again : t.button}
      </Button>
      <Dialog open={open} onClose={close} title={(given ? t.givenTitle : t.title)(name)}>
        {given ? (
          <KeyCode given={given} watches={!ofWorkspace} lang={lang} onDone={close} />
        ) : (
          <div className="flex flex-col gap-3 text-sm">
            {ended ? (
              <p>{t.ended}</p>
            ) : waits ? (
              <p>{t.waits}</p>
            ) : (
              <>
                <p>{t.what}</p>
                <div>
                  <p className="font-medium">{t.stops}</p>
                  <ul className="list-disc pl-5">{t.stopsList.map((x) => <li key={x}>{x}</li>)}</ul>
                </div>
                <div>
                  <p className="font-medium">{t.stays}</p>
                  <ul className="list-disc pl-5">{t.staysList.map((x) => <li key={x}>{x}</li>)}</ul>
                </div>
              </>
            )}
            <ErrorAlert error={reset.error} />
            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="outline" onClick={close}>
                {t.cancel}
              </Button>
              <Button variant={waits || ended ? "default" : "destructive"} disabled={reset.busy} onClick={() => void reset.run()}>
                {ended ? t.revive : waits ? t.again : t.confirm}
              </Button>
            </div>
          </div>
        )}
      </Dialog>
    </>
  );
}
