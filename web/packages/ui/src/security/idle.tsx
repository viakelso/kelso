// The idle warning (22 Authentication to the API): two minutes before the web session expires the admin says so and
// offers to stay signed in; at expiry it signs out locally.

import { useEffect, useState } from "react";

import { Button } from "../components/button";

export const warnSeconds = 120;

/** secondsLeft returns whole seconds until deadline (never negative). */
export function secondsLeft(deadline: number, now: number): number {
  return Math.max(0, Math.ceil((deadline - now) / 1000));
}

export interface IdleWarningProps {
  /** Epoch ms when the session expires, idle or absolute, whichever is first; null when signed out. */
  deadline: number | null;
  now?: () => number;
  onStay: () => void;
  onExpired: () => void;
  onSignOut: () => void;
}

export function IdleWarning({ deadline, now = Date.now, onStay, onExpired, onSignOut }: IdleWarningProps) {
  const [t, setT] = useState(() => now());
  useEffect(() => {
    if (deadline === null) return;
    const id = setInterval(() => setT(now()), 1000);
    return () => clearInterval(id);
  }, [deadline, now]);
  const left = deadline === null ? Infinity : secondsLeft(deadline, t);
  useEffect(() => {
    if (left === 0) onExpired();
  }, [left, onExpired]);
  if (deadline === null || left > warnSeconds || left === 0) return null;
  const mm = Math.floor(left / 60);
  const ss = String(left % 60).padStart(2, "0");
  return (
    <div role="alert" className="fixed inset-x-2 bottom-2 z-50 mx-auto flex max-w-lg flex-wrap items-center gap-3 rounded-lg border bg-warning p-3 text-sm text-warning-foreground shadow-lg">
      <span className="grow">
        Your session ends in {mm}:{ss}.
      </span>
      <Button size="sm" onClick={onStay}>
        Stay signed in
      </Button>
      <Button size="sm" variant="outline" onClick={onSignOut}>
        Sign out
      </Button>
    </div>
  );
}
