// How a person confirms in this workspace, in the words of the team and content pages (ADR-0027): with a passkey,
// or with a fresh sign-in at the workspace's identity provider (upstream). The method comes from /v1/me
// (confirmation_method), as for the confirmation itself (screens/confirm.tsx); a /v1/me without it confirms with a
// passkey. The method's name is methodWords'.

import type { Schemas } from "@kelso/sdk-ts";
import { type Method, methodWords } from "../screens/confirm";
import { useSession } from "./session";

export type { Method };

/** methodOf is the session's confirmation method: upstream only when /v1/me says so. */
export function methodOf(me: Pick<Schemas["Me"], "confirmation_method"> | null | undefined): Method {
  return me?.confirmation_method === "upstream" ? "upstream" : "passkey";
}

const { passkey, upstream } = { passkey: methodWords.passkey.name, upstream: methodWords.upstream.name };

export interface ConfirmWords {
  /** What a change asks for: "Changes ask for your passkey". */
  asks: string;
  /** A button that runs an action and its confirmation: button("Remove"). */
  button: (verb: string) => string;
  /** While the confirmation runs. */
  waiting: string;
  /** Who decides a request that needs a person. */
  decider: string;
  /** How another person confirms a step of their own. */
  own: string;
  /** The heading over a statement to confirm: "What your passkey signs". */
  signs: string;
  /** One confirmation for a batch: "with one passkey touch". */
  once: string;
}

export const confirmWords: Record<Method, ConfirmWords> = {
  passkey: {
    asks: `asks for your ${passkey}`,
    button: (verb) => `${verb} with ${passkey}`,
    waiting: `Waiting for your ${passkey}…`,
    decider: `a person with a ${passkey}`,
    own: `with their own ${passkey}`,
    signs: `What your ${passkey} signs`,
    once: `with one ${passkey} touch`,
  },
  upstream: {
    asks: `asks you to sign in again at your ${upstream}`,
    button: (verb) => `${verb} and confirm at your ${upstream}`,
    waiting: `Waiting for your ${upstream}…`,
    decider: `a person who confirms at the ${upstream}`,
    own: `confirming at their own ${upstream}`,
    signs: "What you confirm",
    once: `with one sign-in at your ${upstream}`,
  },
};

/** wordsFor is the words of me's confirmation method. */
export function wordsFor(me: Pick<Schemas["Me"], "confirmation_method"> | null | undefined): ConfirmWords {
  return confirmWords[methodOf(me)];
}

/** useConfirmWords is the words of the signed-in session's method. */
export function useConfirmWords(): ConfirmWords {
  return wordsFor(useSession().me);
}
