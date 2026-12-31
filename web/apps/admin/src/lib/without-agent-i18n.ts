// The statement that no AI agent or model is behind a sign-in (05 The use of a caller), as the Devices page says it, one
// table per locale.

import type { Lang } from "./permissions";

const en = {
  agent: "May be an AI agent. Some services let agents in by another way than other programs.",
  without: (at: string) => `No AI agent or model, as you stated ${at}`,
  state: "No AI agent uses it",
  stateLabel: (name: string) => `No AI agent uses it: ${name}`,
  withdraw: "Take it back",
  withdrawLabel: (name: string) => `Take back that no AI agent uses it: ${name}`,
  stepUp: "State that no AI agent or model is behind a sign-in",
  device: "Sign-in of",
  you: "You state",
  youValue: "no AI agent uses it, and nothing it reads is passed to a model. kelso can't check this",
};

export const withoutAgentText: Record<Lang, typeof en> = { en };
