import { type ReactNode, useEffect, useId, useRef } from "react";

import { cn } from "../lib";

/**
 * Dialog is a modal on the native <dialog> element. The browser provides the focus trap, the inert background,
 * Escape to close and the top layer, with no runtime <style> injection (Radix Dialog's scroll lock injects a style
 * element, which the CSP refuses; 22 Frontend stack).
 */
export function Dialog({ open, onClose, title, description, children, className }: { open: boolean; onClose: () => void; title: string; description?: ReactNode; children: ReactNode; className?: string }) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleID = useId();
  const descID = useId();
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      if (typeof d.showModal === "function") d.showModal();
      else d.setAttribute("open", "");
    } else if (!open && d.open) {
      if (typeof d.close === "function") d.close();
      else d.removeAttribute("open");
    }
  }, [open]);
  return (
    <dialog
      ref={ref}
      aria-labelledby={titleID}
      aria-describedby={description ? descID : undefined}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      className={cn("m-auto w-[calc(100%-2rem)] max-w-lg rounded-xl border bg-card p-0 text-card-foreground shadow-lg", className)}
    >
      {open ? (
        <div className="flex flex-col gap-4 p-5">
          <div className="flex flex-col gap-1.5">
            <h2 id={titleID} className="text-lg font-semibold">
              {title}
            </h2>
            {description ? (
              <div id={descID} className="text-sm text-muted-foreground">
                {description}
              </div>
            ) : null}
          </div>
          {children}
        </div>
      ) : null}
    </dialog>
  );
}
