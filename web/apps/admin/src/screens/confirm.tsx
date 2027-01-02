// Confirmations in the workspace's method (ADR-0027): the component every page confirms through. A page asks
// for a step-up with useStepUp() as before, and approvals, the CLI's hand-off and linking ask useUpstream() directly.
//
//   - passkey: the step-up dialog of @kelso/ui, unchanged (a passkey assertion over the request's hash);
//   - upstream: a fresh sign-in at the workspace's identity provider, bound to the exact request. The page shows what
//     is confirmed (the provider's page doesn't), opens the provider in a popup so the request stays in memory here,
//     and learns the result from the gateway: it polls GET /v1/confirm/{challenge}, and the return page
//     (upstream-return.tsx) posts the challenge id on a same-origin BroadcastChannel to cut the wait, and with
//     postMessage only while an opener still exists. kelso's pages send Cross-Origin-Opener-Policy: same-origin, so
//     once the popup has been at the provider it has no opener (ADR-0027 §2.6). The page then repeats the original
//     request with the step-up {challenge_id, method: "upstream"}, once. A floor action under floor_passkey asks for
//     the passkey as well once the provider confirmed (§7). A blocked popup is said so, with a way to continue in
//     the tab: the whole page goes to the provider and back, keeping in sessionStorage what it needs to finish there
//     (the passkey half, then the step-up's request, sent once). A window closed before it reached the provider is a
//     cancel.
//
// Every user sees a notice for 7 days after the method changed (§4): MethodNotice.

import { Alert, Badge, Button, type Change, Dialog, onceEach, PlainText, StepUpCancelled, StepUpProvider, StepUpSigners, useStepUp } from "@kelso/ui";
import { type Api, ApiError, requestOf, type Schemas, stepup, type StepUpInfo, type StepUpSigner, webauthn } from "@kelso/sdk-ts";
import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

import { describe } from "../lib/errors";
import { Link, useRouter } from "../lib/router";
import { leaveTo, useSession } from "../lib/session";

export type Method = Schemas["ConfirmMethod"];

/** confirmChannel is the BroadcastChannel the return page names a returned challenge on. */
export const confirmChannel = "kelso-confirm";

/** returnPath is the page the provider's round trip lands on when it ran in a popup. */
export const returnPath = "/upstream/return";

/**
 * pollMs is how often a page waiting for its provider asks the gateway. One background request a second per open
 * confirmation, which lives at most 5 minutes; the return page's message ends the wait at once.
 */
export const pollMs = 1000;

/** noticeDays is how long every user sees that the method changed (ADR-0027 §4). */
export const noticeDays = 7;

/** returnTo is the return page's path for a challenge. */
export function returnTo(challengeId: string): string {
  return `${returnPath}?challenge=${encodeURIComponent(challengeId)}`;
}

/** ReturnMessage is what the return page posts: the challenge whose round trip came back, and, from the failure
 * page (upstream-failed.tsx), the kind of failure that ended it at the gateway's callback. */
export interface ReturnMessage {
  kelsoConfirm: string;
  failed?: string;
}

/** failureWords say what a failed round trip at the provider means for the person, by the callback's kind; an
 * unknown kind reads as a refusal. */
export const failureWords: Record<string, string> = {
  expired: "The sign-in at your identity provider took too long or was already used. Start again.",
  other_browser: "The sign-in came back to another browser than the one it began in. Start again in the same browser.",
  provider: "Your identity provider ended the sign-in without signing you in.",
  strength: "Your identity provider signed you in without the method this workspace asks for to confirm (such as a security key). Sign in there with it and try again.",
  stale: "Your identity provider didn't ask you to sign in again. A confirmation needs a fresh sign-in there: sign out at the provider, or wait, and try again.",
  not_accepted: "kelso didn't accept the account your identity provider signed in: it isn't linked to your kelso account, or it belongs to someone else.",
  unavailable: "Your identity provider didn't answer. Try again in a moment.",
  rate_limited: "Too many sign-ins came back at once. Wait a moment and try again.",
  refused: "kelso couldn't accept your identity provider's answer. Try again; if it keeps failing, tell your administrator.",
};

/** failureText is failureWords' text for kind. */
export function failureText(kind: string): string {
  return Object.hasOwn(failureWords, kind) ? failureWords[kind]! : failureWords.refused!;
}

/** ConfirmFailed is a round trip the gateway's callback refused, as the failure page told the waiting page. */
export class ConfirmFailed extends Error {
  constructor(readonly reason: string) {
    super(`${failureText(reason)} Nothing was changed.`);
    this.name = "ConfirmFailed";
  }
}

export function isReturnMessage(v: unknown, id: string): boolean {
  return typeof v === "object" && v !== null && (v as Partial<ReturnMessage>).kelsoConfirm === id;
}

/** ConfirmEnded is a challenge that ended without a confirmation: denied (the hand-off page) or expired. */
export class ConfirmEnded extends Error {
  constructor(readonly status: "denied" | "expired") {
    super(status === "denied" ? "The confirmation was denied. Nothing was changed." : "The confirmation expired before it was completed. Nothing was changed; try again.");
    this.name = "ConfirmEnded";
  }
}

/** Wakers end a wait early: the return page's message on the channel or to the opener. */
export interface Wakers {
  channel?: () => BroadcastChannel | undefined;
  window?: Window;
  origin?: string;
}

function openChannel(): BroadcastChannel | undefined {
  try {
    return typeof BroadcastChannel === "undefined" ? undefined : new BroadcastChannel(confirmChannel);
  } catch {
    return undefined;
  }
}

/**
 * waitForConfirmation polls challenge id until it is no longer pending, and answers its status (confirmed, or
 * upstream_ok for a floor action's first half). The return page's message makes it ask at once; the failure page's
 * ends the wait with ConfirmFailed. A denied or expired challenge is ConfirmEnded; an abort is StepUpCancelled. A failed poll the gateway didn't answer is retried at the
 * next tick; an answer that refuses (4xx) ends the wait.
 */
export async function waitForConfirmation(api: Api, id: string, signal: AbortSignal, w: Wakers = {}, intervalMs = pollMs): Promise<Schemas["ConfirmStatus"]> {
  const ch = (w.channel ?? openChannel)();
  const win = w.window ?? (typeof window === "undefined" ? undefined : window);
  const origin = w.origin ?? win?.location.origin;
  let wake: (() => void) | undefined;
  let failed: string | undefined;
  const heard = (data: unknown) => {
    if (!isReturnMessage(data, id)) return;
    const f = (data as ReturnMessage).failed;
    if (typeof f === "string") failed = f;
    wake?.();
  };
  const onChannel = (e: MessageEvent) => heard(e.data);
  const onWindow = (e: MessageEvent) => e.origin === origin && heard(e.data);
  ch?.addEventListener("message", onChannel);
  win?.addEventListener("message", onWindow);
  try {
    for (;;) {
      if (signal.aborted) throw new StepUpCancelled();
      if (failed !== undefined) throw new ConfirmFailed(failed);
      try {
        const st = await api.background.getConfirmation(id);
        if (st.status === "denied" || st.status === "expired") throw new ConfirmEnded(st.status);
        if (st.status !== "pending") return st;
      } catch (e) {
        if (e instanceof ConfirmEnded || (e instanceof ApiError && e.status < 500)) throw e;
      }
      if (signal.aborted) throw new StepUpCancelled(); // an abort during the request has no listener to wake
      if (failed !== undefined) throw new ConfirmFailed(failed); // a failure heard during the request
      await new Promise<void>((resolve) => {
        const t = setTimeout(done, intervalMs);
        function done() {
          clearTimeout(t);
          signal.removeEventListener("abort", done);
          wake = undefined;
          resolve();
        }
        wake = done;
        signal.addEventListener("abort", done);
      });
    }
  } finally {
    ch?.removeEventListener("message", onChannel);
    ch?.close();
    win?.removeEventListener("message", onWindow);
  }
}

/** openPopup opens an empty window for the provider, in the click that asked for it (a popup needs the gesture). It
 * answers null when the browser blocked it. */
export function openPopup(): Window | null {
  try {
    return window.open("", "_blank", "popup,width=520,height=720");
  } catch {
    return null;
  }
}

/** here is the starting page's path, where a full-page round trip returns. */
function here(): string {
  return window.location.pathname + window.location.search;
}

/** providerURL is where a begin sends the browser: only a web address, never anything that could run script. */
function providerURL(r: Schemas["UpstreamBeginResponse"]): string {
  const to = leaveTo(r.url);
  if (!to) throw new Error("the gateway named no web address for the identity provider");
  return to;
}

/**
 * sendToProvider begins challenge id's round trip and sends popup to the provider. A popup the person closed before
 * the gateway answered is their cancel: "closed", and the browser goes nowhere. (Only then is popup.closed telling:
 * once at the provider, COOP cuts the popup off and it reads as closed whatever the person does.)
 */
export async function sendToProvider(api: Api, id: string, popup: Window): Promise<"popup" | "closed"> {
  let to: string;
  try {
    to = providerURL(await api.beginUpstream({ purpose: "confirm", challenge_id: id, return_to: returnTo(id) }));
  } catch (e) {
    popup.close();
    throw e;
  }
  if (popup.closed) return "closed";
  popup.location.href = to;
  return "popup";
}

/**
 * Resume is what a full-page round trip (the popup was blocked) keeps in the tab's sessionStorage, so the starting
 * page finishes the confirmation when the provider sends the tab back: the passkey half of a floor action, then the
 * step-up's request, sent once.
 */
export interface Resume {
  id: string;
  /** The starting page (path and query): the round trip returns there, and only there is it resumed. */
  path: string;
  floor: boolean;
  /** When the round trip began (ms): a challenge lives 5 minutes. */
  at: number;
  change: Change;
  publicKey?: Record<string, unknown>;
  details?: string[];
  /** The step-up's request. Absent where the gateway's callback finishes the action (an approval, the CLI's hand-off). */
  replay?: Replay;
}

/** Replay is a step-up's request as the page sends it again: its bound target and its Idempotency-Key, so a resent
 * request the gateway already ran answers as that run rather than running twice. */
export interface Replay {
  target: stepup.StepUpTarget;
  idempotencyKey?: string;
}

/** providerFields: what an identity provider's request may carry and still be kept. client_secret and events_secret aren't. */
const providerFields = ["display_name", "issuer", "client_id", "client_auth", "client_key_id", "extra_scopes", "acr_values", "acr_any", "amr_any", "skew_seconds", "allow_private_network", "signin_prompt_login", "recheck_interval_seconds", "offline_access", "reauth_interval_seconds", "accept_hosts", "events_jwt", "events_subject", "events_type"];

/**
 * inTabRoutes are the step-ups whose request the page may keep in sessionStorage while the tab is at the provider,
 * each with the body fields it may carry ([]: none). Anything else is confirmed only in a window: a route or a field
 * that isn't listed here, such as one added to the API later, is never written to storage, whatever its name says.
 */
const inTabRoutes: Readonly<Record<string, readonly string[]>> = {
  "DELETE /v1/me/identities/{identity}": [],
  "DELETE /v1/me/passkeys/{passkey}": [],
  "PUT /v1/admin/settings/confirmations": ["method", "floor_passkey", "allow_password_only", "acknowledged"],
  "POST /v1/admin/identity-providers": providerFields,
  "PUT /v1/admin/identity-providers/{idp}": providerFields,
  "DELETE /v1/admin/identity-providers/{idp}": [],
};

/** mayContinueInTab reports whether a step-up's request may be kept for a full-page round trip (see inTabRoutes). */
export function mayContinueInTab(t: stepup.StepUpTarget): boolean {
  const fields = Object.hasOwn(inTabRoutes, `${t.method} ${t.route}`) ? inTabRoutes[`${t.method} ${t.route}`] : undefined;
  if (!fields) return false;
  const body: unknown = t.body;
  if (body === null || body === undefined) return true;
  if (typeof body !== "object" || Array.isArray(body)) return false;
  return Object.keys(body).every((k) => fields.includes(k));
}

function isReplay(v: unknown): v is Replay {
  if (typeof v !== "object" || v === null) return false;
  const r = v as Partial<Replay>;
  const t = r.target;
  if (typeof t !== "object" || t === null || typeof t.method !== "string" || typeof t.route !== "string") return false;
  if (r.idempotencyKey !== undefined && typeof r.idempotencyKey !== "string") return false;
  return mayContinueInTab(t);
}

/** resumeKey is the sessionStorage key of the one round trip a tab can have under way. */
export const resumeKey = "kelso-confirm-resume";

/** resumeMaxAgeMs: a confirmation challenge lives 5 minutes at the gateway (ChallengeTTL); an older record can't finish. */
export const resumeMaxAgeMs = 5 * 60_000;

type Store = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export function saveResume(s: Store, r: Resume): void {
  s.setItem(resumeKey, JSON.stringify(r));
}

/** takeResume reads and removes the tab's round trip: it is resumed once, on its own page, while it can finish. */
export function takeResume(s: Store, path: string, now: number): Resume | null {
  const raw = s.getItem(resumeKey);
  s.removeItem(resumeKey);
  if (!raw) return null;
  let r: Partial<Resume>;
  try {
    r = JSON.parse(raw) as Partial<Resume>;
  } catch {
    return null;
  }
  if (typeof r !== "object" || r === null || typeof r.id !== "string" || !/^cch_[a-z2-7]+$/.test(r.id) || r.path !== path) return null;
  if (typeof r.at !== "number" || now - r.at > resumeMaxAgeMs || r.at - now > 60_000 || typeof r.change?.title !== "string") return null;
  if (r.replay !== undefined && !isReplay(r.replay)) return null;
  return r as Resume;
}

function session(): Storage | null {
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

/** The provider dialog's words. English only, as the identity pages are. */
export const upstreamWords = {
  heading: "Confirm at your identity provider",
  description: "Your provider's sign-in page doesn't show what you are confirming. Check it here: a fresh sign-in there confirms exactly this, once.",
  preparing: "Preparing the confirmation…",
  signs: "What your sign-in confirms",
  go: "Sign in at your provider",
  waiting: "Sign in in the window that opened. This page continues by itself once you have. If that window shows an error, close it and try again.",
  again: "Open the sign-in window again",
  closed: "The sign-in window was closed before it reached your provider. Nothing was confirmed.",
  blocked: "Your browser blocked the sign-in window. Allow pop-ups for this site and try again, or continue in this tab: it goes to your provider and comes back here to finish.",
  blockedWindowOnly: "Your browser blocked the sign-in window. Allow pop-ups for this site and try again: this change is confirmed only in a window, as the page doesn't keep it while the tab is at your provider.",
  retry: "Try the window again",
  inTab: "Continue in this tab",
  redirecting: "Going to your provider. This page comes back here to finish the confirmation.",
  resuming: "Finishing the confirmation you began at your provider…",
  notConfirmed: "Your provider didn't confirm this. Nothing was changed; start again if you still want it.",
  done: "Confirmed and done.",
  close: "Close",
  passkeyLead: "Your provider confirmed. This is a floor action: confirm it with your passkey as well.",
  passkey: "Confirm with passkey",
  passkeyWaiting: "Waiting for your passkey…",
  cancel: "Cancel",
};

/** UpstreamChallenge is a challenge in the upstream method: created for a step-up, or a statement's or hand-off's. */
export interface UpstreamChallenge {
  id: string;
  floor: boolean;
  /** The floor passkey half's request options (PublicKeyCredentialRequestOptionsJSON). */
  publicKey?: Record<string, unknown>;
  /** What the request loosens, every line, as the gateway binds it. */
  details?: string[];
}

/** UpstreamRequest is one confirmation through the provider. */
export interface UpstreamRequest {
  change: Change;
  challenge: () => Promise<UpstreamChallenge>;
  /** A step-up's request: after a full-page round trip the page sends it itself, as the caller's promise is gone. */
  replay?: Replay;
}

type Phase = "loading" | "ready" | "provider" | "blocked" | "redirecting" | "passkey" | "finishing" | "done";

type Pending = {
  req: UpstreamRequest;
  phase: Phase;
  ch?: UpstreamChallenge;
  /** Why the dialog is back at "ready" (a closed window). */
  notice?: string;
  /** Resumed after a full-page round trip: nobody awaits it, and "done" ends it. */
  resumed?: boolean;
  /** For "done": whether it finished, and whether the page's data changed under it. */
  ok?: boolean;
  sent?: boolean;
  resolve: (ch: UpstreamChallenge) => void;
  reject: (e: Error) => void;
};

const UpstreamCtx = createContext<((r: UpstreamRequest) => Promise<UpstreamChallenge>) | null>(null);

/** useUpstream returns a function that confirms a request at the provider and answers its confirmed challenge. */
export function useUpstream(): (r: UpstreamRequest) => Promise<UpstreamChallenge> {
  const f = useContext(UpstreamCtx);
  if (!f) throw new Error("useUpstream outside ConfirmProvider");
  return f;
}

/** windowOnly: a step-up whose request the page may not keep can't continue in the tab (see inTabRoutes). */
const windowOnly = (p: Pending) => !!p.req.replay && !mayContinueInTab(p.req.replay.target);

const asError = (e: unknown) => (e instanceof Error ? e : new Error(String(e)));

/** UpstreamHost runs the provider dialog for useUpstream, and finishes a full-page round trip the tab came back from. */
function UpstreamHost({ children }: { children: ReactNode }) {
  const { api, ceremonies } = useSession();
  const [pending, setPending] = useState<Pending | null>(null);
  const [error, setError] = useState<unknown>(null);
  const abort = useRef<AbortController | null>(null);
  // The dialog's state as the async steps read it; put keeps it and the rendered state together.
  const cur = useRef<Pending | null>(null);
  const put = useCallback((p: Pending | null) => {
    cur.current = p;
    setPending(p);
  }, []);

  const confirm = useCallback(
    (req: UpstreamRequest) =>
      new Promise<UpstreamChallenge>((resolve, reject) => {
        setError(null);
        const p: Pending = { req, phase: "loading", resolve, reject };
        put(p);
        req.challenge().then(
          (ch) => {
            if (cur.current === p) put({ ...p, phase: "ready", ch });
          },
          (e: unknown) => {
            if (cur.current === p) put(null);
            reject(asError(e));
          },
        );
      }),
    [put],
  );

  const finish = useCallback(
    (p: Pending, outcome: { ch: UpstreamChallenge } | { error: Error }) => {
      abort.current?.abort();
      abort.current = null;
      put(null);
      if ("ch" in outcome) p.resolve(outcome.ch);
      else p.reject(outcome.error);
    },
    [put],
  );

  // complete ends a confirmed challenge: the caller repeats its request, or, after a full-page round trip, the page
  // sends the step-up's request itself, once, and says so.
  const complete = useCallback(
    async (p: Pending) => {
      const ch = p.ch!;
      if (!p.resumed) {
        finish(p, { ch });
        return;
      }
      abort.current = null;
      try {
        if (p.req.replay) {
          put({ ...p, phase: "finishing" });
          const header = stepup.encodeUpstreamStepUp(ch.id);
          await api.client.call({ ...requestOf(p.req.replay.target, p.req.replay.idempotencyKey ? { idempotencyKey: p.req.replay.idempotencyKey } : {}), stepUp: () => Promise.resolve(header) });
        }
        put({ ...p, phase: "done", ok: true, sent: !!p.req.replay });
      } catch (e) {
        setError(e);
        put({ ...p, phase: "done", ok: false });
      }
    },
    [api, finish, put],
  );

  // The provider's half in a popup: begin the round trip in the window this click opened, then wait for the gateway's
  // answer. Without a window (blocked), say so and offer the same in this tab.
  const go = (p: Pending) => {
    const ch = p.ch!;
    const popup = openPopup();
    setError(null);
    if (!popup) {
      put({ ...p, phase: "blocked", notice: undefined });
      return;
    }
    put({ ...p, phase: "provider", notice: undefined });
    sendToProvider(api, ch.id, popup).then(
      (how) => {
        // Closed before it reached the provider: back to the start, nothing sent anywhere. A wait already under way
        // keeps going, for a window opened earlier that may still answer.
        if (how === "closed" && cur.current?.phase === "provider") put({ ...cur.current, phase: "ready", notice: upstreamWords.closed });
      },
      (e: unknown) => {
        setError(e);
        if (cur.current?.phase === "provider") put({ ...cur.current, phase: "ready" });
      },
    );
    if (abort.current) return; // already waiting: a reopened window answers the same poll
    const ctl = new AbortController();
    abort.current = ctl;
    waitForConfirmation(api, ch.id, ctl.signal).then(
      (st) => {
        const now = cur.current;
        if (!now) return;
        if (st.status === "upstream_ok" && ch.floor) {
          abort.current = null;
          put({ ...now, phase: "passkey", notice: undefined });
        } else if (st.status === "confirmed") {
          void complete(now);
        } else {
          finish(now, { error: new Error(`unexpected confirmation status ${st.status}`) });
        }
      },
      (e: unknown) => {
        if (e instanceof StepUpCancelled) return;
        const now = cur.current;
        if (now) finish(now, { error: asError(e) });
      },
    );
  };

  // The whole tab to the provider and back (the popup was blocked): what the page needs to finish is kept for the
  // tab's return to this page.
  const inTab = async (p: Pending) => {
    const ch = p.ch!;
    const store = session();
    setError(null);
    put({ ...p, phase: "redirecting" });
    try {
      if (!store) throw new Error("this browser keeps nothing for the tab's return: allow pop-ups for this site instead");
      if (windowOnly(p)) throw new Error("this change is confirmed only in a window, as the page doesn't keep it: allow pop-ups for this site instead");
      saveResume(store, {
        id: ch.id,
        path: here(),
        floor: ch.floor,
        at: Date.now(),
        change: p.req.change,
        ...(ch.publicKey ? { publicKey: ch.publicKey } : {}),
        ...(ch.details?.length ? { details: ch.details } : {}),
        ...(p.req.replay ? { replay: p.req.replay } : {}),
      });
      window.location.assign(providerURL(await api.beginUpstream({ purpose: "confirm", challenge_id: ch.id, return_to: here() })));
    } catch (e) {
      store?.removeItem(resumeKey);
      setError(e);
      put({ ...p, phase: "blocked" });
    }
  };

  // The passkey half of a floor action (ADR-0027 §7), over the challenge's own value.
  const touch = async (p: Pending) => {
    const ch = p.ch!;
    setError(null);
    put({ ...p, phase: "finishing" });
    try {
      if (!ch.publicKey) throw new Error("the gateway sent no passkey options for this floor action");
      const cred = await ceremonies.get(webauthn.requestOptions(ch.publicKey));
      const st = await api.confirmWithPasskey(ch.id, webauthn.assertionJSON(cred) as unknown as Record<string, unknown>);
      if (st.status !== "confirmed") throw new Error(`unexpected confirmation status ${st.status}`);
    } catch (e) {
      setError(e);
      put({ ...p, phase: "passkey" });
      return;
    }
    await complete(p);
  };

  const cancel = () => {
    const p = cur.current;
    if (!p) return;
    if (p.phase === "done" && p.sent) {
      // The request ran after the page loaded: show the page as it is now.
      window.location.reload();
      return;
    }
    finish(p, { error: new StepUpCancelled() });
  };

  // The tab came back from a full-page round trip begun on this page: finish it.
  useEffect(() => {
    const store = session();
    const r = store ? takeResume(store, here(), Date.now()) : null;
    if (!r) return;
    const ch: UpstreamChallenge = { id: r.id, floor: r.floor === true, ...(r.publicKey ? { publicKey: r.publicKey } : {}), ...(r.details?.length ? { details: r.details } : {}) };
    const p: Pending = {
      req: { change: r.change, challenge: () => Promise.resolve(ch), ...(r.replay ? { replay: r.replay } : {}) },
      phase: "finishing",
      ch,
      resumed: true,
      resolve: () => undefined,
      reject: () => undefined,
    };
    void (async () => {
      put(p);
      try {
        const st = await api.getConfirmation(r.id);
        if (st.status === "upstream_ok" && ch.floor) put({ ...p, phase: "passkey" });
        else if (st.status === "confirmed") await complete(p);
        else if (st.status === "denied" || st.status === "expired") throw new ConfirmEnded(st.status);
        else throw new Error(upstreamWords.notConfirmed);
      } catch (e) {
        setError(e);
        put({ ...p, phase: "done", ok: false });
      }
    })();
  }, [api, complete, put]);

  useEffect(() => () => abort.current?.abort(), []);

  const w = upstreamWords;
  const { lines, details } = onceEach(pending?.req.change.lines ?? [], pending?.ch?.details ?? []);
  return (
    <UpstreamCtx.Provider value={confirm}>
      {children}
      <Dialog open={pending !== null} onClose={cancel} title={w.heading} description={w.description}>
        {pending ? (
          <div className="flex flex-col gap-4" data-testid="upstream-dialog" data-phase={pending.phase}>
            <div tabIndex={0} className="max-h-[50vh] overflow-y-auto rounded-lg border bg-muted/40 p-3 focus-visible:outline-2 focus-visible:outline-ring">
              <p className="font-medium">
                <PlainText text={pending.req.change.title} />
              </p>
              {lines.length ? (
                <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
                  {lines.map((l, i) => (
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
            {details.length ? (
              <div data-testid="upstream-details" className="rounded-lg border p-3">
                <p className="text-sm font-medium">{w.signs}</p>
                <ul className="mt-2 flex flex-col gap-1 text-sm">
                  {details.map((l, i) => (
                    <li key={i}>
                      <PlainText text={l} max={Number.MAX_SAFE_INTEGER} perWord />
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {pending.ch?.floor ? (
              <p className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
                <Badge variant="warning">floor action</Badge>
                Your provider, then your passkey.
              </p>
            ) : null}
            {pending.phase === "loading" ? (
              <p className="text-sm text-muted-foreground" role="status">
                {w.preparing}
              </p>
            ) : null}
            {pending.phase === "ready" && pending.notice ? (
              <Alert variant="warning" data-testid="upstream-closed">
                {pending.notice}
              </Alert>
            ) : null}
            {pending.phase === "provider" ? (
              <p className="text-sm" role="status" data-testid="upstream-waiting">
                {w.waiting}
              </p>
            ) : null}
            {pending.phase === "blocked" ? (
              <Alert variant="warning" data-testid="upstream-blocked">
                {windowOnly(pending) ? w.blockedWindowOnly : w.blocked}
              </Alert>
            ) : null}
            {pending.phase === "redirecting" ? (
              <p className="text-sm" role="status" data-testid="upstream-redirecting">
                {w.redirecting}
              </p>
            ) : null}
            {pending.phase === "finishing" && pending.resumed && !pending.ch?.floor ? (
              <p className="text-sm text-muted-foreground" role="status">
                {w.resuming}
              </p>
            ) : null}
            {pending.phase === "passkey" ? (
              <p className="text-sm" role="status" data-testid="upstream-passkey">
                {w.passkeyLead}
              </p>
            ) : null}
            {pending.phase === "done" && pending.ok ? (
              <Alert data-testid="upstream-done">{w.done}</Alert>
            ) : null}
            {error ? (
              <Alert variant="destructive" data-testid="upstream-error">
                {describe(error)}
              </Alert>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              {pending.phase === "done" ? (
                <Button onClick={cancel} autoFocus>
                  {w.close}
                </Button>
              ) : (
                <Button variant="outline" onClick={cancel} disabled={pending.phase === "redirecting"}>
                  {w.cancel}
                </Button>
              )}
              {pending.phase === "provider" ? (
                <Button variant="secondary" onClick={() => go(pending)}>
                  {w.again}
                </Button>
              ) : null}
              {pending.phase === "blocked" ? (
                <>
                  {windowOnly(pending) ? null : (
                    <Button variant="secondary" onClick={() => void inTab(pending)}>
                      {w.inTab}
                    </Button>
                  )}
                  <Button onClick={() => go(pending)} autoFocus>
                    {w.retry}
                  </Button>
                </>
              ) : null}
              {pending.phase === "ready" || pending.phase === "loading" ? (
                <Button onClick={() => go(pending)} disabled={pending.phase === "loading"} autoFocus>
                  {w.go}
                </Button>
              ) : null}
              {pending.phase === "passkey" || (pending.phase === "finishing" && pending.ch?.floor) ? (
                <Button onClick={() => void touch(pending)} disabled={pending.phase === "finishing"} autoFocus>
                  {pending.phase === "finishing" ? w.passkeyWaiting : w.passkey}
                </Button>
              ) : null}
            </div>
          </div>
        ) : null}
      </Dialog>
    </UpstreamCtx.Provider>
  );
}

/** MethodChanged is a confirmation the gateway answered in the other method: the page's view of the workspace is old. */
export class MethodChanged extends Error {
  constructor() {
    super("This workspace confirms another way now. The page has caught up: try again.");
    this.name = "MethodChanged";
  }
}

const mismatch = (e: unknown) => e instanceof ApiError && e.code === "confirmation_method_mismatch";

/**
 * MethodSigners gives every page's useStepUp() the signer of the workspace's method (GET /v1/me names it). A
 * confirmation the gateway answers in the other method (the method changed meanwhile) refreshes the session's view
 * and asks again in the method now in force.
 */
function MethodSigners({ children }: { children: ReactNode }) {
  const passkey = useStepUp();
  const upstream = useUpstream();
  const s = useSession();
  const method: Method = s.me?.confirmation_method ?? "passkey";
  const viaProvider = useCallback(
    async (change: Change, target: stepup.StepUpTarget, info: StepUpInfo = {}): Promise<string> => {
      const hash = await stepup.requestHash(target);
      const ch = await upstream({
        change,
        replay: { target, ...(info.idempotencyKey ? { idempotencyKey: info.idempotencyKey } : {}) },
        challenge: async () => {
          const c = await s.api.createConfirmation({ purpose: "step_up", reference: hash, request: target as unknown as Schemas["StepUpRequest"] });
          if (c.method !== "upstream") {
            await s.refresh();
            throw new MethodChanged();
          }
          return { id: c.challenge_id, floor: c.floor === true, ...(c.options?.public_key && Object.keys(c.options.public_key).length ? { publicKey: c.options.public_key } : {}), ...(c.options?.details?.length ? { details: c.options.details } : {}) };
        },
      });
      return stepup.encodeUpstreamStepUp(ch.id);
    },
    [s, upstream],
  );
  const value = useCallback(
    (change: Change): StepUpSigner =>
      async (target, info) => {
        if (method === "upstream") {
          try {
            return await viaProvider(change, target, info);
          } catch (e) {
            if (!mismatch(e)) throw e;
            await s.refresh();
            throw new MethodChanged();
          }
        }
        try {
          return await passkey(change)(target, info);
        } catch (e) {
          if (!mismatch(e)) throw e;
          await s.refresh();
          return viaProvider(change, target, info);
        }
      },
    [method, passkey, viaProvider, s],
  );
  return <StepUpSigners value={value}>{children}</StepUpSigners>;
}

/** ConfirmProvider gives the signed-in pages their confirmations, in the workspace's method. */
export function ConfirmProvider({ children }: { children: ReactNode }) {
  const s = useSession();
  const deps = useMemo(() => ({ options: (r: stepup.StepUpTarget, h: string, summary: string, locale?: string) => s.api.stepUpOptions(r, h, summary, locale), ceremonies: s.ceremonies }), [s.api, s.ceremonies]);
  return (
    <StepUpProvider deps={deps}>
      <UpstreamHost>
        <MethodSigners>{children}</MethodSigners>
      </UpstreamHost>
    </StepUpProvider>
  );
}

/**
 * statementChallenge is an upstream approval statement's challenge: the callback decides the approval itself, and a
 * floor one asks for the passkey half over the statement's own options.
 */
export function statementChallenge(st: Schemas["ApprovalStatement"]): UpstreamChallenge {
  return { id: st.challenge_id, floor: st.floor === true, ...(st.floor ? { publicKey: st.public_key } : {}) };
}

/** methodWords name a method for people. */
export const methodWords: Record<Method, { name: string; how: string }> = {
  passkey: { name: "passkey", how: "with a passkey" },
  upstream: { name: "identity provider", how: "with a fresh sign-in at the identity provider" },
};

/** noticeDismissedKey keeps, in localStorage, which change of the method this browser's user dismissed the notice of. */
export const noticeDismissedKey = "kelso.notice.method";

/** noticeOf is the notice every user sees for noticeDays after the method changed, or null. */
export function noticeOf(me: Pick<Schemas["Me"], "confirmation_method" | "confirmation_method_changed_at"> | null, now: number): { method: Method; since: Date } | null {
  const at = me?.confirmation_method_changed_at ? Date.parse(me.confirmation_method_changed_at) : NaN;
  if (!me?.confirmation_method || Number.isNaN(at) || now - at > noticeDays * 24 * 60 * 60 * 1000) return null;
  return { method: me.confirmation_method, since: new Date(at) };
}

/**
 * PasskeyNeeded asks a person who confirms with a passkey and has none (GET /v1/me passkey_needed; ADR-0027 §1) to
 * add one, with an enrol code: a sign-in alone never adds a passkey.
 */
export function PasskeyNeeded() {
  const { me } = useSession();
  const { loc } = useRouter();
  if (!me?.passkey_needed || loc.path === "/account") return null;
  return (
    <div className="mx-auto w-full max-w-5xl px-3 pt-3 sm:px-6" data-testid="passkey-needed-banner">
      <Alert variant="warning">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="min-w-0 grow">
            <span className="font-medium">Add a passkey.</span> Approvals and changes here ask for your passkey, and you have none yet: ask an owner for an enrol code.
          </p>
          <Button asChild size="sm">
            <Link to="/account">Add a passkey</Link>
          </Button>
        </div>
      </Alert>
    </div>
  );
}

/** MethodNotice tells every user, for 7 days, that the workspace now confirms another way (ADR-0027 §4). */
export function MethodNotice() {
  const { me } = useSession();
  const [now] = useState(() => Date.now());
  // A dismissal is remembered for this change of the method (its time), so the next change shows again.
  const [dismissed, setDismissed] = useState<string | null>(() => {
    try {
      return localStorage.getItem(noticeDismissedKey);
    } catch {
      return null;
    }
  });
  const n = noticeOf(me, now);
  const at = me?.confirmation_method_changed_at ?? "";
  if (!n || dismissed === at) return null;
  const dismiss = () => {
    setDismissed(at);
    try {
      localStorage.setItem(noticeDismissedKey, at);
    } catch {
      // without storage it is hidden until the next load
    }
  };
  const upstream = n.method === "upstream";
  return (
    <div className="mx-auto w-full max-w-5xl px-3 pt-3 sm:px-6" data-testid="method-notice" data-method={n.method}>
      <Alert variant={upstream ? "warning" : "default"}>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <p className="min-w-0 grow">
            <span className="font-medium">Confirmations changed on {n.since.toLocaleDateString()}.</span>{" "}
            {upstream
              ? "Approvals and changes that need a confirmation now ask for a fresh sign-in at the workspace's identity provider instead of a passkey. Its page doesn't show what you approve; kelso's page does, so read it there."
              : "Approvals and changes that need a confirmation now ask for your passkey instead of a sign-in at the identity provider. Without a passkey, ask an owner for an enrol code."}
          </p>
          <Button size="sm" variant="ghost" onClick={dismiss}>
            Dismiss
          </Button>
        </div>
      </Alert>
    </div>
  );
}
