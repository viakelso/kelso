// Text of the held mail card (32 Held mail).

import type { Lang } from "./connstate";

const en = {
  title: "Held mail",
  description:
    "The newest mail of this intake connection, with what the forwarder check says of each message. Agents and apps never see mail the check holds, nor sign-in mail the never-pass lock withholds; you read it here. Each step asks for your passkey.",
  folder: "Folder",
  show: "Show with passkey",
  showStepUp: "Read held mail",
  empty: "No mail in this folder.",
  from: "From",
  subject: "Subject",
  received: "Received",
  size: "Size",
  status: "Forwarder check",
  reasons: {
    "": "passed",
    no_trusted_results: "held: no results from the receiving server",
    not_forwarded: "held: not proven forwarded",
  } as Record<string, string>,
  released: "released",
  open: "Read",
  openStepUp: "Read a held message",
  release: "Release",
  releaseStepUp: "Release held mail",
  releaseNote: "Agents and apps will read it, and searches and new watches will find it. A watch that already went past it does not report it.",
  drop: "Drop",
  dropStepUp: "Drop held mail",
  dropNote: "It stays withheld and leaves this list.",
  text: "Text",
  source: "Source",
  untrusted: "Written by the sender: shown as text, links are not opened.",
  close: "Close",
  uid: "UID",
};

export type HeldMailText = typeof en;
export const heldMailText: Record<Lang, HeldMailText> = { en };
