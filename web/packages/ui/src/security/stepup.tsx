// The complete change is loaded before its single confirmation. Every page line and gateway detail stays visible
// before the passkey prompt; cancellation while loading or reviewing starts no ceremony.

import { stepup, type StepUpSigner, webauthn } from "@kelso/sdk-ts";
import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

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
  loadingReview: string;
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
  loadingReview: "Loading what you will confirm…",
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

type Pending = { change: Change; phase: "options" | "confirm" | "passkey"; details?: string[]; confirm?: () => void; controller: AbortController };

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

  useEffect(() => () => abort.current?.abort(), []);

  const signerFor = useCallback(
    (change: Change): StepUpSigner =>
      async (target) => {
        setError(null);
        const ctl = new AbortController();
        abort.current = ctl;
        setPending({ change, phase: "options", controller: ctl });
        try {
          const hash = await stepup.requestHash(target);
          if (ctl.signal.aborted) throw new StepUpCancelled();
          const opts = await deps.options(target, hash, summaryText(change), change.locale);
          if (ctl.signal.aborted) throw new StepUpCancelled();
          await new Promise<void>((resolve, reject) => {
            const cancelled = () => reject(new StepUpCancelled());
            ctl.signal.addEventListener("abort", cancelled, { once: true });
            setPending({ change, phase: "confirm", details: opts.details, controller: ctl, confirm: () => {
              ctl.signal.removeEventListener("abort", cancelled);
              resolve();
            } });
          });
          if (ctl.signal.aborted) throw new StepUpCancelled();
          setPending((p) => p?.controller === ctl ? { ...p, phase: "passkey" } : p);
          let cred: PublicKeyCredential;
          try {
            cred = await deps.ceremonies.get(webauthn.requestOptions(opts.public_key), ctl.signal);
          } catch {
            throw new StepUpCancelled();
          }
          return stepup.encodeStepUp(webauthn.stepUpAssertion(opts.challenge_id, cred));
        } catch (e) {
          if (ctl.signal.aborted) throw new StepUpCancelled();
          throw e;
        } finally {
          if (abort.current === ctl) {
            abort.current = null;
            setPending((p) => p?.controller === ctl ? null : p);
          }
        }
      },
    [deps],
  );

  const cancel = () => {
    const ctl = pending?.controller;
    ctl?.abort();
    setPending((p) => p?.controller === ctl ? null : p);
  };

  const value = useMemo(() => signerFor, [signerFor]);
  const w = pending?.change.words ?? stepUpWordsEn;
  return (
    <Ctx.Provider value={value}>
      {children}
      <Dialog open={pending !== null} onClose={cancel} title={w.heading} description={w.description}>
        {pending ? (
          <div className="flex flex-col gap-4" data-testid="step-up-dialog">
            {pending.phase === "options" ? <p role="status">{w.loadingReview}</p> : (
              <div tabIndex={0} className="max-h-[50vh] overflow-y-auto rounded-lg border bg-muted/40 p-3 focus-visible:outline-2 focus-visible:outline-ring">
                <p className="font-medium"><PlainText text={pending.change.title} max={Number.MAX_SAFE_INTEGER} /></p>
                {pending.details?.length ? <p className="mt-2 text-sm font-medium">{w.signs}</p> : null}
                <ul className="mt-2 flex flex-col gap-2 text-sm" data-testid="step-up-details">
                  {pending.change.lines.map((l, i) => <li key={`page-${i}`}>
                    <span className="text-muted-foreground"><PlainText text={l.label} max={Number.MAX_SAFE_INTEGER} />: </span>
                    <PlainText text={l.value} max={Number.MAX_SAFE_INTEGER} mono={l.code} className={l.code ? "block whitespace-pre-wrap" : undefined} />
                  </li>)}
                  {pending.details?.map((l, i) => <li key={`gateway-${i}`}><PlainText text={l} max={Number.MAX_SAFE_INTEGER} perWord /></li>)}
                </ul>
              </div>
            )}
            {error ? <Alert variant="destructive">{error}</Alert> : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="outline" onClick={cancel}>
                {w.cancel}
              </Button>
              <Button key={pending.phase} onClick={() => pending.confirm?.()} disabled={pending.phase !== "confirm"} autoFocus>
                {pending.phase === "options" ? w.loadingReview : pending.phase === "passkey" ? w.waiting : pending.details?.length ? w.sign : w.confirm}
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>
    </Ctx.Provider>
  );
}
