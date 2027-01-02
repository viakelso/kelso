import { Code, Field, Input } from "@kelso/ui";

import { agentName, agentNameRule } from "../lib/agent-login";

/** AgentNameField takes any name and shows the one the agent gets when that differs. The form sends agentName(value). */
export function AgentNameField({ id, value, onChange, hint, placeholder }: { id: string; value: string; onChange: (typed: string) => void; hint: string; placeholder?: string }) {
  const name = agentName(value);
  const typed = value.trim();
  return (
    <Field label="Agent name" htmlFor={id} hint={`${agentNameRule} ${hint}`}>
      <Input id={id} value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} required aria-invalid={typed && !name ? true : undefined} aria-describedby={`${id}-hint ${id}-result`} />
      <p id={`${id}-result`} role="status" className="text-sm empty:hidden">
        {!typed || name === typed ? null : name ? (
          <>
            The agent will be called <Code>{name}</Code>.
          </>
        ) : (
          "This name has no letter or digit that can be used. Use letters from a to z or digits."
        )}
      </p>
    </Field>
  );
}
