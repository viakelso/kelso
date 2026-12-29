import { type KeyboardEvent, type ReactNode, useRef } from "react";

import { cn } from "../lib";

export interface SegmentOption<V extends string> {
  value: V;
  label: ReactNode;
  /** Shown to screen readers and as the tooltip: what choosing it means. */
  description?: string;
}

/**
 * SegmentedControl is a radio group drawn as joined buttons (shadcn/ui's toggle group, single choice). Arrow keys move
 * the choice, as in a native radio group; only the chosen segment is a Tab stop. The chosen one carries a check mark as
 * well as its colour, so the choice never depends on colour alone. Segments share the width equally when full is set
 * (the phone layout of 22 Agent permissions).
 */
export function SegmentedControl<V extends string>({
  label,
  labelledBy,
  describedBy,
  value,
  options,
  onChange,
  disabled,
  full,
  size = "default",
  className,
}: {
  label?: string;
  labelledBy?: string;
  describedBy?: string;
  value: V | undefined;
  options: readonly SegmentOption<V>[];
  onChange: (v: V) => void;
  disabled?: boolean;
  full?: boolean;
  size?: "default" | "sm";
  className?: string;
}) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const at = options.findIndex((o) => o.value === value);
  const move = (e: KeyboardEvent, i: number) => {
    const n = options.length;
    const to = e.key === "ArrowRight" || e.key === "ArrowDown" ? (i + 1) % n : e.key === "ArrowLeft" || e.key === "ArrowUp" ? (i + n - 1) % n : e.key === "Home" ? 0 : e.key === "End" ? n - 1 : -1;
    if (to < 0) return;
    e.preventDefault();
    onChange(options[to]!.value);
    refs.current[to]?.focus();
  };
  return (
    <div
      role="radiogroup"
      aria-label={label}
      aria-labelledby={labelledBy}
      aria-describedby={describedBy}
      aria-disabled={disabled || undefined}
      className={cn("inline-flex max-w-full rounded-lg border border-input bg-muted/50 p-0.5", full && "flex w-full", className)}
    >
      {options.map((o, i) => {
        const on = i === at;
        return (
          <button
            key={o.value}
            ref={(el) => {
              refs.current[i] = el;
            }}
            type="button"
            role="radio"
            aria-checked={on}
            title={o.description}
            tabIndex={on || (at < 0 && i === 0) ? 0 : -1}
            disabled={disabled}
            onClick={() => onChange(o.value)}
            onKeyDown={(e) => move(e, i)}
            className={cn(
              "inline-flex min-w-0 items-center justify-center gap-1 rounded-md px-3 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors hover:text-foreground focus-visible:z-10 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-60",
              size === "sm" ? "min-h-8 px-2.5 text-xs" : "min-h-9",
              full && "flex-1 px-1.5",
              on && "bg-background text-foreground shadow-sm ring-1 ring-border",
            )}
          >
            {on ? (
              <svg aria-hidden="true" viewBox="0 0 16 16" className="size-3.5 shrink-0">
                <path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            ) : null}
            <span className="truncate">{o.label}</span>
          </button>
        );
      })}
    </div>
  );
}

/** Switch is an on/off control (role="switch"), shadcn/ui's switch as a native button. */
export function Switch({ checked, onChange, id, label, labelledBy, describedBy, disabled }: { checked: boolean; onChange: (v: boolean) => void; id?: string; label?: string; labelledBy?: string; describedBy?: string; disabled?: boolean }) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      aria-labelledby={labelledBy}
      aria-describedby={describedBy}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border-2 border-transparent transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-60",
        checked ? "bg-primary" : "bg-input",
      )}
    >
      <span aria-hidden="true" className={cn("pointer-events-none block size-5 rounded-full bg-background shadow-sm ring-0 transition-transform", checked ? "translate-x-5" : "translate-x-0")} />
    </button>
  );
}
