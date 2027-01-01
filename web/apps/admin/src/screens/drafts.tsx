// What became of the drafts kelso made with a connection that ended or was disabled (09 Items kelso keeps alive). A draft
// that is left posts by itself, so it is named with its time.

import { Alert, PlainText } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";

import type { ConnPageText } from "../lib/connections-i18n";
import { when } from "../lib/ui";

type Drafts = Schemas["ConnectionDrafts"];

/** DraftsWaiting: disabling deletes nothing, so it says how many drafts wait and when the first one posts. gone: the
 * connection was deleted on its broker's host, so it can't be enabled again to keep them. */
export function DraftsWaiting({ d, gone, t }: { d: Drafts | undefined; gone: boolean; t: ConnPageText["drafts"] }) {
  if (!d?.waiting) return null;
  return (
    <Alert variant="warning" data-testid="drafts-waiting">
      {(gone ? t.waitingGone : t.waiting)(d.waiting, d.first_posts_at && when(d.first_posts_at))}
    </Alert>
  );
}

/** DraftsEnded: what removing a connection, or leaving, deleted at the service and what it left there. */
export function DraftsEnded({ d, t }: { d: Drafts | undefined; t: ConnPageText["drafts"] }) {
  if (!d) return null;
  const left = d.left ?? [];
  const all = left.length > 0 && left.length === d.waiting;
  // The service isn't asked while the workspace rests, so nothing failed and nobody has to delete anything there.
  const rests = (l: (typeof left)[number]) =>
    !l.retrying ? undefined : l.code === "workspace_deleting" ? t.restingDeleted : l.code === "workspace_suspended" || l.code === "app_stopped" ? t.restingStopped : undefined;
  const resting = all && left.every(rests);
  const trying = all && left.every((l) => l.retrying && !rests(l));
  return (
    <>
      {d.deleted ? <Alert data-testid="drafts-deleted">{t.deleted(d.deleted)}</Alert> : null}
      {d.waiting ? (
        <Alert variant="warning" data-testid="drafts-left">
          <p>{resting ? t.resting(d.waiting) : trying ? t.trying(d.waiting) : t.left(d.waiting)}</p>
          <ul className="flex list-disc flex-col gap-1 ps-5">
            {left.map((l, i) => (
              <li key={i}>
                <PlainText text={t.item(l.id ?? t.noId, l.channel, l.posts_at && when(l.posts_at), l.code)} />
                {l.retrying && !trying ? `; ${rests(l) ?? t.retrying}` : null}
              </li>
            ))}
            {d.waiting > left.length ? <li>{t.more(d.waiting - left.length)}</li> : null}
          </ul>
        </Alert>
      ) : null}
    </>
  );
}
