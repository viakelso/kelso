// The agents of the workspace that name this person as the one to ask about them (05 Agents of the workspace). It gives no right, so
// the page shows their names and who looks after them, and nothing to change.

import type { Schemas } from "@kelso/sdk-ts";
import { PlainText } from "@kelso/ui";

import { Link } from "../lib/router";
import { useSession } from "../lib/session";
import { isManager } from "./users";

const teamPage = (
  <Link to="/team/agents" className="underline underline-offset-2">
    Agents of the workspace
  </Link>
);

/** AskedAboutNews tells a person, for a week, that an owner or admin named them, or somebody in their place. */
export function AskedAboutNews() {
  const { me } = useSession();
  const news = (me?.asked_about ?? []).filter((a) => a.changed_at);
  if (!news.length) return null;
  return (
    <section aria-labelledby="asked-about-news" data-testid="asked-about-news" className="flex flex-col gap-2 rounded-xl border bg-card p-4 text-sm shadow-sm">
      <h2 id="asked-about-news" className="text-base font-medium">
        Whom to ask about agents of the workspace
      </h2>
      <ul className="flex list-disc flex-col gap-1 ps-5">
        {news.map((a) => (
          <li key={a.agent}>
            <Line a={a} />
          </li>
        ))}
      </ul>
      <p className="text-muted-foreground">It gives no right and takes none. {isManager(me) ? <>You look after them as an owner or admin: {teamPage}.</> : "Owners and admins look after these agents."}</p>
    </section>
  );
}

function Line({ a }: { a: Schemas["AskedAbout"] }) {
  const name = <PlainText escaped={a.name} max={64} />;
  return a.instead ? (
    <>
      People ask <PlainText escaped={a.instead} max={64} /> about {name} now, no longer you.
    </>
  ) : (
    <>You are the person to ask about {name} now.</>
  );
}

/** AskedAbout lists the agents that name this person today. */
export function AskedAbout() {
  const { me } = useSession();
  const mine = (me?.asked_about ?? []).filter((a) => !a.instead);
  if (!mine.length) return null;
  return (
    <section aria-labelledby="asked-about" data-testid="asked-about" className="flex flex-col gap-2 text-sm">
      <h2 id="asked-about" className="text-lg font-semibold">
        Agents of the workspace that name you
      </h2>
      <p className="text-muted-foreground">
        You are the person to ask about them. They aren&apos;t yours: they go on when you leave, and {isManager(me) ? <>you look after them under {teamPage}.</> : "owners and admins look after them."}
      </p>
      <ul className="flex list-disc flex-col gap-1 ps-5">
        {mine.map((a) => (
          <li key={a.agent}>
            <PlainText escaped={a.name} max={64} />
          </li>
        ))}
      </ul>
    </section>
  );
}

/** OutlastsHint says, where a person makes an agent of their own beside colleagues, that it ends with them and what doesn't. */
export function OutlastsHint({ what }: { what: string }) {
  const { me } = useSession();
  if (!me?.with_others) return null;
  return (
    <p className="text-sm text-muted-foreground" data-testid="outlasts-hint">
      {what} is yours and ends when you leave the workspace. For automation that has to outlast a person, make it the workspace&apos;s from the start: {isManager(me) ? teamPage : "an owner or admin does that on the Team page"}.
    </p>
  );
}
