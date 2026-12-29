// Markers such as [kelso:removed otp] are rendered as styled tokens from the screening block (10 The screening
// block), never by parsing response text (22 Untrusted text).

import type { Schemas } from "@kelso/sdk-ts";

import { PlainText } from "./plain-text";

/** markerLabel is the marker text for one screening action, e.g. "kelso:removed otp". */
export function markerLabel(a: Schemas["ScreeningAction"]): string {
  const verb = a.action === "drop" ? "removed" : a.action === "mask" ? "masked" : a.action === "withhold" ? "withheld" : a.action;
  return `kelso:${verb} ${a.kind}`;
}

export function ScreeningMarkers({ screening }: { screening: Schemas["Screening"] }) {
  const fields = screening.fields.filter((f) => f.actions?.length || f.item || f.injection);
  if (!fields.length && !screening.unscreened.length && !screening.escaped_markers) return null;
  return (
    <section aria-label="Content screening" className="flex flex-col gap-2 text-sm">
      <ul className="flex flex-col gap-1">
        {fields.map((f, i) => (
          <li key={i} className="flex flex-wrap items-center gap-1.5">
            <code className="font-mono text-xs text-muted-foreground">
              <PlainText text={f.path} max={120} />
            </code>
            {(f.actions ?? []).map((a, j) => (
              <span key={j} data-marker="" className="rounded-sm border border-dashed border-current px-1.5 font-mono text-xs">
                [{markerLabel(a)}]{a.count > 1 ? ` ×${a.count}` : ""}
              </span>
            ))}
            {f.item ? <span className="rounded-sm bg-muted px-1.5 text-xs">item: {f.item}</span> : null}
            {f.injection && f.injection.level !== "none" ? <span className="rounded-sm bg-warning px-1.5 text-xs text-warning-foreground">injection risk: {f.injection.level}</span> : null}
          </li>
        ))}
      </ul>
      {screening.unscreened.length ? <p className="text-muted-foreground">Not screened: {screening.unscreened.join(", ")}</p> : null}
      {screening.escaped_markers ? <p className="text-muted-foreground">{screening.escaped_markers} marker-like strings from the source were escaped.</p> : null}
    </section>
  );
}
