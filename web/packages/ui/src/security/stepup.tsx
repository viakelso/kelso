// The step-up dialog (22 Step-up dialog). Before the OS passkey prompt, which names only the site, the admin shows
// its own dialog with the exact change; only after the user confirms there does it ask the gateway for a challenge
// bound to the request and run the ceremony. The gateway hashes the request itself and writes the summary it logs from
// the route; the summary text sent along is informational. When the gateway answers with details (what the request
// loosens, every line), the dialog shows them in full under the page's own account of the change, as what the passkey
// signs, and the ceremony starts only from a second confirmation.

import { stepup, type StepUpSigner, webauthn } from "@kelso/sdk-ts";
import { createContext, type ReactNode, useCallback, useContext, useMemo, useRef, useState } from "react";

import { Button } from "../components/button";
import { Dialog } from "../components/dialog";
import { Alert } from "../components/feedback";
import { PlainText } from "./plain-text";

/** StepUpWords are the dialog's own words, for a page in another language than English. */
export interface StepUpWords {
  heading: string;
  description: string;
  cancel: string;
  confirm: string;
  waiting: string;
  /** signs heads the gateway's details: what the passkey signs. */
  signs: string;
  /** sign is the button that starts the passkey prompt once the details are shown. */
  sign: string;
}

export const stepUpWordsEn: StepUpWords = {
  heading: "Confirm with your passkey",
  description: "Your passkey prompt names only this site. Check here what you are confirming.",
  cancel: "Cancel",
  confirm: "Confirm with passkey",
  waiting: "Waiting for your passkey…",
  signs: "What your passkey signs",
  sign: "Sign with passkey",
};

/** Change describes what a step-up confirms, in the user's terms; words sets the dialog's own words (English by default). */
export interface Change {
  title: string;
  /** code marks a value shown as it is, in a fixed-width font with its spaces kept (a policy line, whose indentation
   * is part of what it means). */
  lines: { label: string; value: string; code?: boolean }[];
  words?: StepUpWords;
  /** locale asks the gateway for its details in the page's language; English without, or for a locale kelso doesn't ship. */
  locale?: string;
}

/** summaryText is the text sent to the gateway (≤ 500 characters, OpenAPI stepUpOptions.summary). */
export function summaryText(c: Change): string {
  const s = [c.title, ...c.lines.map((l) => `${l.label}: ${l.value}`)].join("; ");
  return Array.from(s).slice(0, 500).join("");
}

/** StepUpCancelled means the user closed the dialog or the passkey prompt. */
export class StepUpCancelled extends Error {
  constructor() {
    super("step-up cancelled");
    this.name = "StepUpCancelled";
  }
}

export interface StepUpDeps {
  /** options asks the gateway for WebAuthn options bound to the request and its hash (POST /v1/auth/step-up/options). */
  options(
    request: stepup.StepUpTarget,
    requestHash: string,
    summary: string,
    locale?: string,
  ): Promise<{ challenge_id: string; public_key: Record<string, unknown>; details?: string[] }>;
  ceremonies: webauthn.Ceremonies;
}

type Pending = { change: Change; phase: "confirm" | "options" | "review" | "passkey"; details?: string[]; resolve: () => void; reject: (e: Error) => void };

const Ctx = createContext<((c: Change) => StepUpSigner) | null>(null);

/** useStepUp returns a function that makes a StepUpSigner for a described change. */
export function useStepUp(): (c: Change) => StepUpSigner {
  const f = useContext(Ctx);
  if (!f) throw new Error("useStepUp outside StepUpProvider");
  return f;
}

/**
 * StepUpSigners gives useStepUp the signers of another implementation: the web admin's confirmations in either method
 * of ADR-0027 (passkey, or a fresh sign-in at the workspace's identity provider), which show this dialog's words for a
 * passkey and their own for the provider.
 */
export function StepUpSigners({ value, children }: { value: (c: Change) => StepUpSigner; children: ReactNode }) {
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function StepUpProvider({ deps, children }: { deps: StepUpDeps; children: ReactNode }) {
  const [pending, setPending] = useState<Pending | null>(null);
  const [error, setError] = useState<string | null>(null);
  const abort = useRef<AbortController | null>(null);

  const signerFor = useCallback(
    (change: Change): StepUpSigner =>
      async (target) => {
        setError(null);
        await new Promise<void>((resolve, reject) => setPending({ change, phase: "confirm", resolve, reject }));
        setPending((p) => (p ? { ...p, phase: "options" } : p));
        const ctl = new AbortController();
        abort.current = ctl;
        try {
          const hash = await stepup.requestHash(target);
          const opts = await deps.options(target, hash, summaryText(change), change.locale);
          if (ctl.signal.aborted) throw new StepUpCancelled(); // closed while the options were on their way
          if (opts.details?.length) {
            // What the gateway binds and logs, every line: shown before the passkey prompt, which a second
            // confirmation starts.
            await new Promise<void>((resolve, reject) => setPending((p) => (p ? { ...p, phase: "review", details: opts.details, resolve, reject } : p)));
          }
          setPending((p) => (p ? { ...p, phase: "passkey" } : p));
          let cred: PublicKeyCredential;
          try {
            cred = await deps.ceremonies.get(webauthn.requestOptions(opts.public_key), ctl.signal);
          } catch {
            throw new StepUpCancelled();
          }
          return stepup.encodeStepUp(webauthn.stepUpAssertion(opts.challenge_id, cred));
        } finally {
          abort.current = null;
          setPending(null);
        }
      },
    [deps],
  );

  const cancel = () => {
    abort.current?.abort();
    pending?.reject(new StepUpCancelled());
    setPending(null);
  };

  const value = useMemo(() => signerFor, [signerFor]);
  const w = pending?.change.words ?? stepUpWordsEn;
  return (
    <Ctx.Provider value={value}>
      {children}
      <Dialog open={pending !== null} onClose={cancel} title={w.heading} description={w.description}>
        {pending ? (
          <div className="flex flex-col gap-4" data-testid="step-up-dialog">
            {/* A long change (a policy diff's lines) scrolls in its box, so the passkey and cancel buttons stay in view. */}
            <div tabIndex={0} className="max-h-[50vh] overflow-y-auto rounded-lg border bg-muted/40 p-3 focus-visible:outline-2 focus-visible:outline-ring">
              <p className="font-medium">
                <PlainText text={pending.change.title} />
              </p>
              {pending.change.lines.length ? (
                <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
                  {pending.change.lines.map((l, i) => (
                    <div key={i} className="contents">
                      <dt className="text-muted-foreground">{l.label}</dt>
                      <dd className="min-w-0">
                        <PlainText text={l.value} mono={l.code} className={l.code ? "whitespace-pre-wrap" : undefined} />
                      </dd>
                    </div>
                  ))}
                </dl>
              ) : null}
            </div>
            {pending.details?.length ? (
              <div data-testid="step-up-details" className="rounded-lg border p-3">
                <p className="text-sm font-medium">{w.signs}</p>
                <ul className="mt-2 flex flex-col gap-1 text-sm">
                  {pending.details.map((l, i) => (
                    <li key={i}>
                      <PlainText text={l} max={Number.MAX_SAFE_INTEGER} perWord />
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {error ? <Alert variant="destructive">{error}</Alert> : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="outline" onClick={cancel}>
                {w.cancel}
              </Button>
              <Button onClick={() => pending.resolve()} disabled={pending.phase === "options" || pending.phase === "passkey"} autoFocus>
                {pending.phase === "confirm" ? w.confirm : pending.phase === "review" ? w.sign : w.waiting}
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>
    </Ctx.Provider>
  );
}
