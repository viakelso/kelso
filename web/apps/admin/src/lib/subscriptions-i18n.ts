// The Subscriptions page's words and an app page's subscription list (22 Screens; 23 Subscriptions and delivery), one
// table per locale. The language follows the browser's (pageLang), as the Watches page does, and shares its
// grouping words (watches-i18n). Ids, kelso event types and names people or apps wrote stay as written (PlainText).

import type { Schemas } from "@kelso/sdk-ts";

import type { Lang } from "./permissions";

type Subscription = Schemas["Subscription"];

const en = {
  title: "Subscriptions",
  description: "The queues apps and CLIs read events from. You see what they hold, never the events.",
  watches: "Watches",
  loading: "subscriptions",
  emptyTitle: "No subscriptions.",
  emptyBody: "An app subscribes to deliveries of a watch's events; they show here.",
  ownOnly: "Without connection admin rights you see only the subscriptions this browser session created, not those of your apps or the CLI.",
  first200: "Showing the first 200 subscriptions.",
  groupOf: (who: string) => `Subscriptions of ${who}`,
  unnamed: "unnamed",
  streamOpen: "stream open",
  deadLetters: "dead letters",
  for: "for",
  delete: "Delete",
  deleteLabel: (name: string) => `Delete subscription ${name}`,
  fields: { carries: "Carries", watches: "Watches", kelsoEvents: "kelso events", waiting: "Waiting", created: "Created" },
  seeWatches: "see watches",
  none: "none",
  nothing: "nothing",
  content: { none: "ids, types and subjects only (thin)", screened: "the events' content, screened" },
  unacked: (n: number, ttl: string) => `${n} unacknowledged (kept ${ttl} at most)`,
  dead: (n: number) => `${n} dead letter${n === 1 ? "" : "s"} after 50 deliveries`,
  deleteTitle: "Delete this subscription?",
  deleteBody: "Its key is destroyed, so its queued events are gone at once, and the watches feeding it stop delivering. The app has to create a new one.",
  cancel: "Cancel",
  deleteSubscription: "Delete subscription",
  /** The app page's section. */
  appHeading: "Its subscriptions",
};

export type SubscriptionsText = typeof en;

export const subscriptionsText: Record<Lang, SubscriptionsText> = { en };

/** contentKey is which content words a subscription's content takes. */
export const contentKey = (c: Subscription["content"]): keyof SubscriptionsText["content"] => (c === "none" ? "none" : "screened");
