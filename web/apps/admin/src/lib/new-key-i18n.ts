// The words around a new key for an agent (05 Resetting an agent's credentials) on the Devices page, one table per locale.

import type { Lang } from "./permissions";

const en = {
  button: "New key",
  buttonLabel: (name: string) => `New key for ${name}`,
  again: "New code",
  againLabel: (name: string) => `New code for ${name}`,
  title: (name: string) => `A new key for ${name}?`,
  what: "For a key that may have been copied, or a machine that is gone. You get a code, and the agent's machine makes a new key with it.",
  stops: "Stops at once",
  stopsList: [
    "Its key and all its logins, with whatever holds a copy of them, and what it lent to helpers",
    "What it is doing now, and its requests that wait for an approval",
  ],
  /** Not for an agent of the workspace, which has none. */
  stopsWatches: "Its watches, until you let each go on: whoever had the old key may have made some",
  stays: "Stays as it is",
  staysList: ["The agent, its connections and what it may do", "When its access ends", "What it has read, and so what it is asked for"],
  /** An agent of the workspace whose access has ended. */
  ended: "Its access has ended. With a new key it gets a new one: the same connections and rights, and an end by the same rules, counted from now. What it has read stays with it.",
  revive: "Bring it back",
  waits: "The agent waits for its new key. A new code ends the one before; nothing else changes.",
  confirm: "Take the old key away",
  cancel: "Cancel",
  stepUp: "Give an agent a new key",
  agent: "Agent",
  givenTitle: (name: string) => `Code for ${name}`,
  until: (at: string) => `It works once, until ${at}. If it runs out, take a new one here. Whoever enters it gets the agent's access.`,
  command: "Run this where the agent runs, and enter the code when it asks",
  directory: "If the agent's directory is another one, name that after --out. Restart the agent afterwards.",
  watches: "Its watches wait for you:",
  watchesLink: "see what it had set up",
  done: "Done",
  waiting: "waits for its new key",
};

export type NewKeyText = typeof en;
export const newKeyText: Record<Lang, NewKeyText> = { en };
