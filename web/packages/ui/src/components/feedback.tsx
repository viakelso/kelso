import { cva, type VariantProps } from "class-variance-authority";
import type { ComponentProps } from "react";

import { cn } from "../lib";

const badgeVariants = cva("inline-flex w-fit max-w-full items-center rounded-md border px-2 py-0.5 text-xs font-medium sm:whitespace-nowrap", {
  variants: {
    variant: {
      default: "border-transparent bg-primary text-primary-foreground",
      secondary: "border-transparent bg-secondary text-secondary-foreground",
      destructive: "border-transparent bg-destructive text-destructive-foreground",
      warning: "border-transparent bg-warning text-warning-foreground",
      outline: "text-foreground",
    },
  },
  defaultVariants: { variant: "default" },
});

export function Badge({ className, variant, ...props }: ComponentProps<"span"> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}

const alertVariants = cva("relative w-full rounded-lg border px-4 py-3 text-sm", {
  variants: {
    variant: {
      default: "bg-card text-card-foreground",
      destructive: "border-destructive/60 text-destructive",
      warning: "border-transparent bg-warning text-warning-foreground",
    },
  },
  defaultVariants: { variant: "default" },
});

/** Alert is a static notice; role="alert" only for errors, so screen readers aren't interrupted by hints. */
export function Alert({ className, variant, ...props }: ComponentProps<"div"> & VariantProps<typeof alertVariants>) {
  return <div role={variant === "destructive" ? "alert" : "note"} className={cn(alertVariants({ variant }), className)} {...props} />;
}

export function Spinner({ label }: { label: string }) {
  return (
    <span role="status" className="inline-flex items-center gap-2 text-sm text-muted-foreground">
      <span aria-hidden="true" className="size-4 animate-spin rounded-full border-2 border-current border-t-transparent" />
      {label}
    </span>
  );
}

/**
 * Code shows a command or identifier in monospace, selectable as a whole. It breaks at spaces first and inside a word
 * only when the word alone is wider than the line (a long id or URL), so a command never splits mid-word needlessly.
 */
export function Code({ className, ...props }: ComponentProps<"code">) {
  return <code className={cn("rounded bg-muted px-1.5 py-0.5 font-mono text-[0.85em] [overflow-wrap:anywhere]", className)} {...props} />;
}
