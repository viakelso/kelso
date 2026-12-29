// Where the gateway's callback sends a browser when the round trip at the identity provider ended without a sign-in,
// a link or a confirmation (ADR-0027; the callback's 303 to /upstream/failed?reason=KIND&to=PATH). In a popup that a
// confirmation opened (to is the return page, which names its challenge), the page tells the waiting page why, the
// way the return page tells it of a success, and closes; the waiting page shows the reason. Anywhere else it says why
// and links back to where the round trip began. Like the return page it calls no API and holds nothing: kind is one
// of a few words, never the check that failed.

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@kelso/ui";
import { useEffect } from "react";

import { Link, useRouter } from "../lib/router";
import { failureText, returnPath } from "./confirm";
import { announce } from "./upstream-return";

/** challengeOf is the challenge a return-page path names, or "". */
export function challengeOf(to: string): string {
  const m = /^\/upstream\/return\?challenge=(cch_[a-z2-7]{26})$/.exec(to);
  return m ? m[1]! : "";
}

/** backTo is to when it is a path on this origin (the gateway checked it; checked again here), else "/". */
export function backTo(to: string): string {
  const bad = !to.startsWith("/") || to.startsWith("//") || to.includes("\\") || to.startsWith(returnPath) || [...to].some((c) => c <= " " || c === "\u007f");
  return bad ? "/" : to;
}

export function UpstreamFailed() {
  const { loc } = useRouter();
  const reason = loc.query.get("reason") ?? "refused";
  const to = loc.query.get("to") ?? "";
  const challenge = challengeOf(to);
  useEffect(() => {
    if (!challenge) return;
    announce(challenge, window, reason);
    // A window a page opened closes itself; any other stays and says what happened.
    window.close();
  }, [challenge, reason]);
  return (
    <div className="mx-auto flex max-w-md flex-col gap-4 pt-4 sm:pt-10">
      <Card data-testid="upstream-failed" data-reason={reason}>
        <CardHeader>
          <CardTitle>Not done at your identity provider</CardTitle>
          <CardDescription>{failureText(reason)}</CardDescription>
        </CardHeader>
        <CardContent className="text-sm">
          {challenge ? (
            <p className="text-muted-foreground">The page you started from shows this too. You can close this window.</p>
          ) : (
            <Link to={backTo(to)} className="underline underline-offset-2">
              Back to where you started
            </Link>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
