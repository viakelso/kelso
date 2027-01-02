import { agentName, agentNameRule } from "../lib/agent-login";
import { MadeNameField } from "./made-name";

/** AgentNameField takes any name; the form sends agentName(value). */
export function AgentNameField({ id, value, onChange, hint, placeholder }: { id: string; value: string; onChange: (typed: string) => void; hint: string; placeholder?: string }) {
  return <MadeNameField id={id} label="Agent name" hint={`${agentNameRule} ${hint}`} will="The agent will be called" made={agentName} value={value} onChange={onChange} placeholder={placeholder} />;
}
