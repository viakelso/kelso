// Config of a new connection (26 Owner-confirmed connections): the connector's config fields, where the credential
// will be sent once they are filled in, and whether the host is one the provider runs (created with the usual
// step-up) or the owner's own server (created with an owner confirmation the broker checks).

import type { Schemas } from "@kelso/sdk-ts";

export type ConfigField = Schemas["ConnectorConfigField"];

const placeholder = /\{config\.([a-z][a-z0-9_]*)\}/g;

/** effective is pkg/manifest.ConfigValue: a field's own value, else its default, else "". */
export function effective(f: ConfigField | undefined, v: string | undefined): string {
  return v || f?.default || "";
}

/** fillFence fills fence templates with config values (a field's default where it is empty, when fields are given);
 * a template that uses an empty optional field is left out, as pkg/manifest.ResolveFence leaves it out, and any
 * other empty value shows as <name>. Sorted, without duplicates. */
export function fillFence(templates: readonly string[], config: Readonly<Record<string, string>>, fields: readonly ConfigField[] = []): string[] {
  const field = (name: string) => fields.find((f) => f.name === name);
  const out = new Set<string>();
  for (const t of templates) {
    let skip = false;
    const filled = t.replace(placeholder, (_, name: string) => {
      const f = field(name);
      const v = effective(f, config[name]);
      if (!v && f?.optional) skip = true;
      return v || `<${name}>`;
    });
    if (!skip) out.add(filled);
  }
  return [...out].sort();
}

/** needed reports whether a field must be filled in: it is neither optional nor has a default. */
export function needed(f: ConfigField): boolean {
  return !f.optional && !f.default;
}

/** configBody is the config a new connection sends: the values filled in, without the empty ones (a field left empty
 * takes its default, or stays out of the fence when it is optional). */
export function configBody(config: Readonly<Record<string, string>>): Record<string, string> {
  return Object.fromEntries(Object.entries(config).filter(([, v]) => v !== ""));
}

/** fenceFields lists the config fields the fence templates use. */
export function fenceFields(templates: readonly string[]): string[] {
  const out = new Set<string>();
  for (const t of templates) for (const m of t.matchAll(placeholder)) out.add(m[1]!);
  return [...out].sort();
}

/** advanced reports whether a field can be left alone and doesn't decide where the credential goes: the form folds it
 * away, and its default applies, or nothing. */
export function advanced(f: ConfigField, templates: readonly string[]): boolean {
  return !needed(f) && !fenceFields(templates).includes(f.name);
}

/** statement reports whether a field can only be stated or left out (its one value is "yes"): a checkbox, not a text. */
export function statement(f: ConfigField): boolean {
  return !!f.optional && f.pattern === "yes";
}

/** valueValid reports whether a value matches its field's pattern as a whole (the manifest's RE2 pattern). An empty
 * value is valid only for a field that needn't be filled in (needed). */
export function valueValid(f: ConfigField, v: string): boolean {
  if (!v) return !needed(f);
  if (!f.pattern) return true;
  try {
    return new RegExp(`^(?:${f.pattern})$`, "u").test(v);
  } catch {
    return true; // the gateway checks it in any case
  }
}

const label = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

/** matchWellKnown is pkg/manifest.MatchWellKnown: equal, or for "*.<suffix>" exactly one label before ".<suffix>". */
export function matchWellKnown(pattern: string, host: string): boolean {
  if (!pattern.startsWith("*.")) return host === pattern;
  const suffix = pattern.slice(1);
  return host.endsWith(suffix) && label.test(host.slice(0, -suffix.length));
}

/** wellKnown is pkg/manifest.WellKnownConfig: every field the fence uses declares well-known patterns and its value
 * matches one. */
export function wellKnown(fields: readonly ConfigField[], templates: readonly string[], config: Readonly<Record<string, string>>): boolean {
  const used = fenceFields(templates);
  if (!used.length) return false;
  return used.every((name) => {
    const f = fields.find((x) => x.name === name);
    const v = config[name] ?? "";
    return !!f && valueValid(f, v) && (f.well_known ?? []).some((p) => matchWellKnown(p, v));
  });
}
