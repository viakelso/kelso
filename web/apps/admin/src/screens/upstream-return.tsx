// Where a confirmation's round trip at the identity provider lands when it ran in a popup (ADR-0027 §2.6):
// the gateway's callback checked the provider's answer and recorded the confirmation, then sent the popup here. The
// page names the challenge on the same-origin BroadcastChannel, so the page that started it stops waiting at once (its
// poll of GET /v1/confirm/{challenge} would find it a moment later), posts it to the opener only if one still exists
// (Cross-Origin-Opener-Policy: same-origin cut it at the provider), and closes. It calls no API and holds nothing:
// the result lives at the gateway, never in this message.

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@kelso/ui";
import { useEffect } from "react";

import { useRouter } from "../lib/router";
import { confirmChannel, type ReturnMessage } from "./confirm";

/** announce tells the starting page that challenge id came back (or, with failed, that the gateway's callback
 * refused it), by every way still open to this window. */
export function announce(id: string, w: Window = window, failed?: string): void {
  const msg: ReturnMessage = failed === undefined ? { kelsoConfirm: id } : { kelsoConfirm: id, failed };
  try {
    if (typeof BroadcastChannel !== "undefined") {
      const c = new BroadcastChannel(confirmChannel);
      c.postMessage(msg);
      c.close();
    }
  } catch {
    // no channel: the starting page's poll finds the result
  }
  try {
    const o = w.opener as Window | null;
    if (o && o !== w) o.postMessage(msg, w.location.origin);
  } catch {
    // the opener is gone or cross-origin
  }
}

export function UpstreamReturn() {
  const { loc } = useRouter();
  const id = loc.query.get("challenge") ?? "";
  useEffect(() => {
    if (!/^cch_[a-z2-7]{26}$/.test(id)) return;
    announce(id);
    // A window a page opened closes itself; any other stays and says where to go on.
    window.close();
  }, [id]);
  return (
    <div className="mx-auto flex max-w-md flex-col gap-4 pt-4 sm:pt-10">
      <Card data-testid="upstream-return">
        <CardHeader>
          <CardTitle>Signed in at your provider</CardTitle>
          <CardDescription>The page you started from continues by itself. You can close this window.</CardDescription>
        </CardHeader>
        <CardContent className="text-sm text-muted-foreground">If that page is closed, start again from the action you were confirming.</CardContent>
      </Card>
    </div>
  );
}
