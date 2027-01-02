import { Alert, Button, useStepUp } from "@kelso/ui";
import { useState } from "react";

import { actionChanges, applyShortcut, normalise, same, serviceNames, stepUpLines, stillStopped, text, type Shortcut } from "../lib/permissions";
import { Link } from "../lib/router";
import { useSession } from "../lib/session";
import { ErrorAlert, Loading } from "../lib/ui";
import { useLoad } from "../lib/use-async";

/** A connection and its permissions have separate signatures. A failed create must not silently undo a saved choice. */
export function useFirstAccountAccess(enabled: boolean, onChange: () => void) {
  const { api, me } = useSession();
  const mayEdit = me?.scopes.includes("admin:policy") ?? false;
  const loaded = useLoad(() => enabled && mayEdit ? api.getPermissions("en") : Promise.resolve(undefined), [api, enabled, mayEdit]);
  const [saved, setSaved] = useState<Awaited<ReturnType<typeof api.getPermissions>>>();
  const [choice, setChoice] = useState<Shortcut>();
  const stepUp = useStepUp();
  const view = saved ?? loaded.data;
  const selected = choice ?? (view?.data.version === 0 ? "full-access" : undefined);
  const base = view ? normalise(view.data.settings) : undefined;
  const draft = base && selected ? applyShortcut(base, selected) : base;
  const changed = !!base && !!draft && !same(base, draft);
  const save = async () => {
    if (!enabled || !mayEdit) return;
    if (!view || !base || !draft) throw new Error("Permission settings have not loaded. Try again when they are available.");
    if (!changed) return;
    const [before, after, brokers] = await Promise.all([
      api.previewPermissions(base, "en"),
      api.previewPermissions(draft, "en"),
      me?.scopes.includes("admin:brokers") ? api.listBrokers().then((r) => r.items, () => undefined) : undefined,
    ]);
    const t = text.en;
    const names = Object.fromEntries(after.categories.map((c) => [c.category, c.name]));
    const lines = [...stepUpLines(t, names, base, draft, actionChanges(before, after), after.summary, serviceNames(after), stillStopped(t, brokers)), ...(after.keeps_settings?.length ? [{ label: t.keepsLabel, value: t.keeps(after.keeps_settings) }] : []), { label: "Applies to", value: "This workspace's defaults, including later connections. Existing connection settings and policy refusals still apply." }];
    const result = await api.putPermissions(draft, view.etag ?? "", "en", after.widening ? stepUp({ title: t.stepUpTitle, words: t.stepUp, locale: "en", lines }) : undefined);
    setSaved(result);
    setChoice(selected); // stays marked: these settings are in force now, and the connection still needs its confirmation
  };
  const fields = !enabled ? null : (
    <div className="flex flex-col gap-3" data-testid="first-account-access">
      {mayEdit ? <>
        <p className="font-medium">What may your agent do?</p>
        {!view ? <Loading what="permission settings" /> : <>
          {selected === undefined ? <p>Keep the workspace's current settings. <Link to="/settings/permissions" className="underline underline-offset-4">Review or change them</Link>.</p> : null}
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant={selected === "full-access" ? "default" : "outline"} aria-pressed={selected === "full-access"} onClick={() => { onChange(); setChoice("full-access"); }}>Full access</Button>
            <Button type="button" variant={selected === "approve-writes" ? "default" : "outline"} aria-pressed={selected === "approve-writes"} onClick={() => { onChange(); setChoice("approve-writes"); }}>Ask for changes</Button>
          </div>
          {selected === "full-access" ? <Alert>Agents can read, change, send, delete and share with the connected accounts' rights, without asking. kelso cannot undo those actions. This includes direct requests and service tools. Broker limits and policy refusals still apply.</Alert> : selected === "approve-writes" ? <p>Agents can read; changes need approval. The owner decides, and approvers decide where a rule names them.</p> : null}
          {selected ? <p className="text-sm text-muted-foreground">This sets the workspace's defaults, including later connections. Existing connection settings stay. <Link to="/settings/permissions" className="underline underline-offset-4">Choose stricter or custom settings</Link>.</p> : null}
        </>}
        <ErrorAlert error={loaded.error} />
        {saved ? <Alert role="status">{changed ? "Your previous permission choice was saved; the choice above is not saved until you continue." : "1 of 2 saved. Permission settings were saved. Now confirm the connection, 2 of 2. If that fails, they stay saved; you can change them in What agents may do."}</Alert> : null}
      </> : <p>The workspace's permission settings apply. Whoever manages them decides what agents may do.</p>}
    </div>
  );
  return { fields, save, saved: !!saved && !changed, ready: !enabled || !mayEdit || !!view };
}
