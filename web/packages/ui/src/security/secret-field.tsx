// A write-only secret input (22 Write-only secret fields). The value is never filled from a read, never kept in
// React state, URLs, drafts or storage: the input is uncontrolled, the component has no value prop and ignores any
// stray one, and the caller takes the bytes once through the handle, which clears the input in the same step. The
// input is also cleared on unmount. The caller seals the bytes with HPKE and zero-fills them right after.

import { type Ref, useEffect, useId, useImperativeHandle, useRef, useState } from "react";

import { cn } from "../lib";

/** SecretFieldHandle reads and clears the field. */
export interface SecretFieldHandle {
  /** take returns the UTF-8 bytes and clears the input; null when empty. */
  take(): Uint8Array<ArrayBuffer> | null;
  clear(): void;
}

export interface SecretFieldProps {
  name: string;
  label: string;
  hint?: string;
  required?: boolean;
  disabled?: boolean;
  ref?: Ref<SecretFieldHandle>;
  /** Called with whether the field has content (never with the content). */
  onFilledChange?: (filled: boolean) => void;
  className?: string;
}

export function SecretField(props: SecretFieldProps) {
  // Only the known props are read; nothing else is spread onto the input, so value/defaultValue can't reach it.
  const { name, label, hint, required, disabled, ref, onFilledChange, className } = props;
  const input = useRef<HTMLInputElement>(null);
  const id = useId();
  const [filled, setFilled] = useState(false);

  useImperativeHandle(
    ref,
    () => ({
      take() {
        const el = input.current;
        if (!el || el.value === "") return null;
        const bytes = new TextEncoder().encode(el.value);
        el.value = "";
        setFilled(false);
        onFilledChange?.(false);
        return bytes;
      },
      clear() {
        if (input.current) input.current.value = "";
        setFilled(false);
        onFilledChange?.(false);
      },
    }),
    [onFilledChange],
  );

  useEffect(() => {
    const el = input.current;
    return () => {
      if (el) el.value = "";
    };
  }, []);

  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <label htmlFor={id} className="text-sm font-medium">
        {label}
      </label>
      <input
        ref={input}
        id={id}
        name={name}
        type="password"
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        required={required}
        disabled={disabled}
        aria-describedby={hint ? `${id}-hint` : undefined}
        data-secret-field=""
        onInput={(e) => {
          const f = e.currentTarget.value !== "";
          if (f !== filled) {
            setFilled(f);
            onFilledChange?.(f);
          }
        }}
        className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-base shadow-sm sm:text-sm"
      />
      {hint ? (
        <p id={`${id}-hint`} className="text-xs text-muted-foreground">
          {hint}
        </p>
      ) : null}
    </div>
  );
}
