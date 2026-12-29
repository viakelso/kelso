// Held mail (32 Held mail): an intake connection's newest mail with the forwarder check's verdict, for whoever may
// change the connection. Listing, reading, releasing and dropping each take a passkey step-up. Everything a message
// says is the sender's text: shown as plain text, nothing rendered, no link followed.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Dialog, Input, PlainText, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useMemo, useState } from "react";

import { pageLang } from "../lib/connstate";
import { heldMailText } from "../lib/held-mail-i18n";
import { useSession } from "../lib/session";
import { ErrorAlert, when } from "../lib/ui";
import { useAction } from "../lib/use-async";

type Connection = Schemas["Connection"];
type List = Schemas["HeldMailList"];
type Held = Schemas["HeldMail"];

/** holdsMail reports whether a connection is an intake connection that withholds mail (the broker's own rule,
 * mailwire.ParseIntake and Withholds: a trusted authserv-id, and unverified other than mark). */
export function holdsMail(c: Pick<Connection, "config">): boolean {
  const cfg = c.config ?? {};
  return (cfg["trusted_authserv_id"] ?? "").trim() !== "" && (cfg["unverified"] ?? "").trim().toLowerCase() !== "mark";
}

export function HeldMail({ c }: { c: Connection }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const lang = useMemo(() => pageLang(), []);
  const t = heldMailText[lang];
  const [folder, setFolder] = useState("INBOX");
  const [list, setList] = useState<List | null>(null);
  const [open, setOpen] = useState<Schemas["HeldMailMessage"] | null>(null);
  const line = (label: string, value: string) => ({ label, value });
  const load = useAction(async () => {
    setList(await api.listHeldMail(c.id, { folder }, stepUp({ title: t.showStepUp, lines: [line(t.folder, folder)] })));
  });
  const read = useAction(async (h: Held) => {
    if (!list) return;
    setOpen(await api.openHeldMail(c.id, { folder: list.folder, uidvalidity: list.uidvalidity, uid: h.uid }, stepUp({ title: t.openStepUp, lines: [line(t.folder, list.folder), line(t.uid, String(h.uid))] })));
  });
  const decide = useAction(async (h: Held, release: boolean) => {
    if (!list) return;
    const b = { folder: list.folder, uidvalidity: list.uidvalidity, uids: [h.uid] };
    const lines = [line(t.folder, list.folder), line(t.from, h.from ?? ""), line(t.subject, h.subject ?? "")];
    if (release) await api.releaseHeldMail(c.id, b, stepUp({ title: t.releaseStepUp, lines }));
    else await api.dropHeldMail(c.id, b, stepUp({ title: t.dropStepUp, lines }));
    setList({ ...list, messages: release ? list.messages.map((m) => (m.uid === h.uid ? { ...m, decision: "released" } : m)) : list.messages.filter((m) => m.uid !== h.uid) });
  });
  return (
    <Card data-testid="held-mail">
      <CardHeader>
        <CardTitle>{t.title}</CardTitle>
        <CardDescription>{t.description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <label className="flex items-center gap-2 text-sm">
          <span className="text-muted-foreground">{t.folder}</span>
          <Input className="max-w-xs" value={folder} maxLength={512} onChange={(e) => setFolder(e.target.value)} />
        </label>
        <ErrorAlert error={load.error ?? read.error ?? decide.error} />
        {list && list.messages.length === 0 ? <Alert>{t.empty}</Alert> : null}
        {list && list.messages.length > 0 ? (
          <ul className="flex flex-col divide-y" data-testid="held-mail-list">
            {[...list.messages].reverse().map((h) => (
              <li key={h.uid} className="flex flex-col gap-1 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={h.reason ? "warning" : "secondary"}>{t.reasons[h.reason] ?? h.reason}</Badge>
                  {h.decision === "released" ? <Badge variant="secondary">{t.released}</Badge> : null}
                  <span className="text-xs text-muted-foreground">{h.internal_date ? when(h.internal_date) : null}</span>
                </div>
                <div className="text-sm">
                  <span className="text-muted-foreground">{t.from}: </span>
                  <PlainText text={h.from ?? ""} max={200} />
                </div>
                <div className="text-sm">
                  <span className="text-muted-foreground">{t.subject}: </span>
                  <PlainText text={h.subject ?? ""} max={300} />
                </div>
                <div className="flex gap-2">
                  <Button size="sm" variant="outline" disabled={read.busy} onClick={() => void read.run(h)}>
                    {t.open}
                  </Button>
                  {h.reason && h.decision !== "released" ? (
                    <>
                      <Button size="sm" variant="outline" title={t.releaseNote} disabled={decide.busy} onClick={() => void decide.run(h, true)}>
                        {t.release}
                      </Button>
                      <Button size="sm" variant="destructive" title={t.dropNote} disabled={decide.busy} onClick={() => void decide.run(h, false)}>
                        {t.drop}
                      </Button>
                    </>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        ) : null}
      </CardContent>
      <CardFooter>
        <Button onClick={() => void load.run()} disabled={load.busy}>
          {t.show}
        </Button>
      </CardFooter>
      <Dialog open={open !== null} onClose={() => setOpen(null)} title={open?.message.subject ?? t.title} description={t.untrusted}>
        {open ? (
          <div className="flex max-h-[60vh] flex-col gap-3 overflow-auto text-sm">
            {open.text !== undefined ? (
              <section>
                <h3 className="font-medium">{t.text}</h3>
                <PlainText text={open.text} multiline max={20000} />
              </section>
            ) : null}
            <section>
              <h3 className="font-medium">{t.source}</h3>
              <PlainText text={open.source} multiline mono max={20000} />
            </section>
            <div className="flex justify-end">
              <Button variant="outline" onClick={() => setOpen(null)}>
                {t.close}
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>
    </Card>
  );
}
