import { Code, Field, Input } from "@kelso/ui";

/** MadeNameField takes any name and shows, before anything is made, the one that made() turns it into when that differs. */
export function MadeNameField({ id, label, hint, will, made, value, onChange, placeholder }: { id: string; label: string; hint: string; will: string; made: (typed: string) => string; value: string; onChange: (typed: string) => void; placeholder?: string }) {
  const name = made(value);
  const typed = value.trim();
  return (
    <Field label={label} htmlFor={id} hint={hint}>
      <Input id={id} value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} required aria-invalid={typed && !name ? true : undefined} aria-describedby={`${id}-hint ${id}-result`} />
      <p id={`${id}-result`} role="status" className="text-sm empty:hidden">
        {!typed || name === typed ? null : name ? (
          <>
            {will} <Code>{name}</Code>.
          </>
        ) : (
          "This name has no letter or digit that can be used. Use letters from a to z or digits."
        )}
      </p>
    </Field>
  );
}
