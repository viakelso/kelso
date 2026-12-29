// The end of a connection's OAuth sign-in (22 Screens: Connections): /oauth/callback sends the browser here with the
// result as codes. In a window the admin opened for the sign-in, the page tells the admin's tab, which shows the
// result and acknowledges, and then closes (or says it may be closed). Otherwise it goes on to the connection's
// page, which shows the result. It calls no API, so it doesn't wait for a sign-in.

import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle } from "@kelso/ui";
import { type ReactNode, useEffect, useMemo, useState } from "react";

import { describeOutcome, isMessage, newChannel, outcomeOf, type OAuthOutcome } from "../lib/oauth";
import { Link, p, useRouter } from "../lib/router";

/** ackWait is how long the page waits for an admin tab to answer before it goes on in this window. */
const ackWait = 800;

export function connectionResultPath(o: OAuthOutcome & { connection: string }): string {
  const q = new URLSearchParams({ oauth: o.result });
  if (o.reason) q.set("reason", o.reason);
  return `${p`/connections/${o.connection}`}?${q.toString()}`;
}

export function OAuthDone() {
  const { loc, navigate } = useRouter();
  const outcome = useMemo(() => outcomeOf(loc.query), [loc.query]);
  // shown: no admin tab answered and there is no connection page to go to; told: an admin tab shows the result.
  const [phase, setPhase] = useState<"waiting" | "told" | "shown">("waiting");
  useEffect(() => {
    if (!outcome) return;
    const id = crypto.randomUUID();
    const ch = newChannel();
    let done = false;
    const goOn = () => {
      if (done) return;
      done = true;
      ch?.close();
      if (outcome.connection) navigate(connectionResultPath({ ...outcome, connection: outcome.connection }), { replace: true });
      else setPhase("shown");
    };
    if (ch) {
      ch.onmessage = (e: MessageEvent) => {
        if (done || !isMessage(e.data) || e.data.type !== "ack" || e.data.id !== id) return;
        done = true;
        ch.close();
        setPhase("told");
        window.close();
      };
      ch.postMessage({ type: "result", id, ...outcome });
    }
    const t = window.setTimeout(goOn, ch ? ackWait : 0);
    return () => {
      done = true;
      window.clearTimeout(t);
      ch?.close();
    };
  }, [outcome, navigate]);

  if (!outcome) {
    return (
      <Result title="Nothing to show" detail="This page shows the end of a service sign-in, and this address carries none." tone="muted">
        <Link to="/connections" className="text-sm underline underline-offset-2">
          Connections
        </Link>
      </Result>
    );
  }
  const text = describeOutcome(outcome);
  if (phase === "waiting") return <Result title="Finishing the sign-in…" detail="One moment." tone="muted" />;
  if (phase === "told") {
    return (
      <Result title={text.ok ? "Sign-in finished" : text.title} detail="The admin tab you started from shows the result. You can close this window." tone={text.ok ? "ok" : "bad"}>
        <Button variant="outline" onClick={() => window.close()}>
          Close window
        </Button>
      </Result>
    );
  }
  // Shown in place (no connection page to go to): a "connected" in the address proves nothing, so it isn't claimed.
  if (text.ok) {
    return (
      <Result title="The service sent you back" detail="Open the connection to see whether its account is connected." tone="muted">
        <Link to="/connections" className="inline-flex h-9 items-center rounded-md border px-3 text-sm font-medium hover:bg-accent">
          Connections
        </Link>
      </Result>
    );
  }
  return (
    <Result title={text.title} detail={text.detail} tone={text.ok ? "ok" : "bad"}>
      <Link to="/connections" className="inline-flex h-9 items-center rounded-md border px-3 text-sm font-medium hover:bg-accent">
        {text.retry ? "Try again from Connections" : "Connections"}
      </Link>
    </Result>
  );
}

function Result({ title, detail, tone, children }: { title: string; detail: string; tone: "ok" | "bad" | "muted"; children?: ReactNode }) {
  return (
    <Card className="mx-auto w-full max-w-lg" data-testid="oauth-done" data-tone={tone}>
      <CardHeader>
        <CardTitle className={tone === "bad" ? "text-destructive" : undefined} role={tone === "bad" ? "alert" : undefined}>
          {title}
        </CardTitle>
        <CardDescription>{detail}</CardDescription>
      </CardHeader>
      {children ? <CardContent className="flex flex-wrap gap-2">{children}</CardContent> : null}
    </Card>
  );
}
