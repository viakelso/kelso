// The gateway's recovery key (ADR-0045; 16 Backup and restore), handed over once: the owner makes it here, in this
// browser (WebCrypto X25519), copies or downloads it, confirms they saved it, and only then does the page send the
// public half, with a step-up. The private half lives in this component's state for that one screen: it is never
// stored, logged or sent, and it is gone after saving, on Discard, or when the page is left. The gateway keeps only
// the public half, so nobody can show the key again; a lost key is replaced on the host (recovery-key new --replace).

import { Alert, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, useStepUp } from "@kelso/ui";
import { ApiError, recovery, type Schemas } from "@kelso/sdk-ts";
import { useEffect, useId, useState } from "react";

import { useSession } from "../lib/session";
import { Command, ErrorAlert, Loading, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { identityOf } from "../lib/install";

/** isOwner: only the workspace owner sets the recovery key (the API refuses anyone else). */
export function isOwner(me: Schemas["Me"] | null | undefined): boolean {
  return me?.kind === "user" && (me.roles ?? []).includes("owner");
}

/** saveText hands the person a text file made in the page, through a short-lived blob: URL. */
function saveText(name: string, text: string) {
  const u = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = u;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(u), 0);
}

export function RecoveryKeyCard() {
  const { api } = useSession();
  const stepUp = useStepUp();
  const status = useLoad(() => api.getRecoveryKey(), [api]);
  const able = useLoad(() => recovery.supported(), []);
  const [key, setKey] = useState<{ k: recovery.RecoveryKey; made: Date; gateway: string } | null>(null);
  const [copied, setCopied] = useState<boolean | "failed">(false);
  const [downloaded, setDownloaded] = useState(false);
  const [saved, setSaved] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  // raced: another recovery key was set while this one was on screen (a 409); the one shown here was not set.
  const [raced, setRaced] = useState(false);
  const confirmId = useId();
  const make = useAction(async () => {
    const gateway = (await identityOf(await api.getDiscovery()).catch(() => undefined)) ?? window.location.origin;
    setKey({ k: await recovery.generate(), made: new Date(), gateway });
    setCopied(false);
    setDownloaded(false);
    setSaved(false);
  });
  const send = useAction(async () => {
    if (!key) return;
    let r: Schemas["RecoveryKey"];
    try {
      r = await api.setRecoveryKey(key.k.publicKey, stepUp({ title: "Set the recovery key", lines: [{ label: "Fingerprint", value: key.k.fingerprint }] }));
    } catch (e) {
      if (e instanceof ApiError && e.code === "conflict") {
        // The key on screen opens nothing: drop it and say so, so the owner doesn't keep a copy they think works.
        setKey(null);
        setSaved(false);
        setRaced(true);
        status.reload();
        return;
      }
      throw e;
    }
    setKey(null);
    setDone(r.fingerprint ?? key.k.fingerprint);
    status.reload();
  });
  const discard = () => {
    setKey(null);
    setSaved(false);
  };
  const s = status.data;
  // Home's prompt links to /account#recovery-key: bring the card into view once it has its content.
  const loaded = s !== undefined;
  useEffect(() => {
    if (loaded && window.location.hash === "#recovery-key") document.getElementById("recovery-key")?.scrollIntoView?.({ block: "start" });
  }, [loaded]);
  return (
    <Card aria-labelledby="recovery-key-h" id="recovery-key" data-testid="recovery-key">
      <CardHeader className="gap-1">
        <CardTitle id="recovery-key-h">Recovery key</CardTitle>
        <CardDescription>The key that opens the gateway&apos;s keyring backups. Without it, a lost gateway host can&apos;t be restored: the database backup alone can&apos;t decrypt the connection credentials.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        {status.loading && !s ? <Loading what="the recovery key" /> : null}
        <ErrorAlert error={status.error} />
        {done ? (
          <Alert data-testid="recovery-key-done">
            Recovery key set, fingerprint <Code>{done}</Code>. The gateway keeps only its public half: this page can&apos;t show the key again.
          </Alert>
        ) : null}
        {raced ? (
          <Alert variant="warning" data-testid="recovery-key-raced">
            The key you just made was not set: another recovery key was set in the meantime (its fingerprint is below). Discard the copy or download you saved: it opens nothing.
          </Alert>
        ) : null}
        {s?.set ? (
          <>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
              <dt className="text-muted-foreground">Fingerprint</dt>
              <dd>
                <Code data-testid="recovery-key-fingerprint">{s.fingerprint}</Code>
              </dd>
              <dt className="text-muted-foreground">Set</dt>
              <dd>{when(s.set_at)}</dd>
            </dl>
            <p className="text-muted-foreground">Check your saved key: its file names the same fingerprint. Lost it? Make a new one on the gateway host, then export the keyring again, since older exports open only with the old key.</p>
            <Command label="On the gateway host, in a terminal:" command="kelso-gateway recovery-key new --replace" />
          </>
        ) : null}
        {s && !s.set && !key && able.data === false ? (
          <Alert variant="warning" data-testid="recovery-key-unsupported">
            <div className="flex flex-col gap-2">
              <p>This browser can&apos;t make the key here: it takes X25519 in WebCrypto (Chrome and Edge 133, Firefox 130, a current Safari) on an HTTPS page. Use a newer browser, or make the key on the gateway host, where it is printed only to the terminal:</p>
              <Command label="On the gateway host, in a terminal:" command="kelso-gateway recovery-key new" />
            </div>
          </Alert>
        ) : null}
        {s && !s.set && !key && able.data ? (
          <>
            <p>
              Make the key here, in this browser. You see it once, to copy or download; then the gateway keeps only its public half. <strong className="font-medium">Nobody can show it to you again.</strong>
            </p>
            <div>
              <Button onClick={() => void make.run()} disabled={make.busy} data-testid="recovery-key-make">
                Make a recovery key
              </Button>
            </div>
            <ErrorAlert error={make.error} />
          </>
        ) : null}
        {key ? (
          <div className="flex flex-col gap-3" data-testid="recovery-key-new">
            <div className="flex flex-col gap-1.5">
              <span className="font-medium">Your recovery key</span>
              <Code className="block select-all p-3 break-all" data-testid="recovery-key-value" aria-label="Recovery key">
                {key.k.key}
              </Code>
              <span className="text-muted-foreground">
                Fingerprint <Code>{key.k.fingerprint}</Code>
              </span>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                variant="outline"
                onClick={() => {
                  // No clipboard (an older browser) or a denied one: say so, rather than a button that does nothing.
                  const w = navigator.clipboard?.writeText(key.k.key) ?? Promise.reject(new Error("no clipboard"));
                  w.then(
                    () => setCopied(true),
                    () => setCopied("failed"),
                  );
                }}
              >
                {copied === true ? "Copied" : "Copy"}
              </Button>
              <Button
                variant="outline"
                onClick={() => {
                  saveText(`kelso-recovery-key-${key.k.fingerprint}.txt`, recovery.file(key.k, key.gateway, key.made));
                  setDownloaded(true);
                }}
              >
                {downloaded ? "Downloaded" : "Download"}
              </Button>
            </div>
            {copied === "failed" ? (
              <p role="alert" data-testid="recovery-key-copy-failed">
                This browser didn&apos;t copy the key: select it above and copy it, or download it.
              </p>
            ) : null}
            <p className="text-muted-foreground">Keep it offline and apart from the backups, for example in a password manager. The download says what the key is and how to restore with it.</p>
            <label htmlFor={confirmId} className="flex items-start gap-2">
              <input id={confirmId} type="checkbox" className="mt-0.5 size-4 accent-primary" checked={saved} onChange={(e) => setSaved(e.target.checked)} data-testid="recovery-key-saved" />
              <span>I saved the recovery key somewhere safe. I understand it won&apos;t be shown again.</span>
            </label>
            <div className="flex flex-wrap gap-2">
              <Button disabled={!saved || send.busy} onClick={() => void send.run()} data-testid="recovery-key-set">
                Set the recovery key with passkey
              </Button>
              <Button variant="outline" onClick={discard} disabled={send.busy}>
                Discard
              </Button>
            </div>
            <ErrorAlert error={send.error} />
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
