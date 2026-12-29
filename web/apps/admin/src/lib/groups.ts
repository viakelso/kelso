// Broker groups (03 Broker groups and binding): labels as people type them, and the assurance order.

export type Assurance = "none" | "self-reported" | "platform-attested";

export const assurances: Assurance[] = ["none", "self-reported", "platform-attested"];

/** meetsAssurance says whether a broker's assurance satisfies a group's requirement. */
export const meetsAssurance = (broker: Assurance, required: Assurance) => assurances.indexOf(broker) >= assurances.indexOf(required);

// The gateway's rules (admin.groupLabels): at most 32, keys of lower-case letters, digits and _.-, values ≤ 128.
const keyRe = /^[a-z0-9][a-z0-9_.-]{0,62}$/;
export const maxLabels = 32;

/** formatLabels writes labels one key=value per line, sorted. */
export function formatLabels(labels: Record<string, string> | undefined): string {
  return Object.entries(labels ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

/** parseLabels reads key=value lines (blank lines ignored) and says what is wrong, if anything. */
export function parseLabels(text: string): { labels: Record<string, string>; error?: string } {
  const labels: Record<string, string> = {};
  for (const [i, raw] of text.split("\n").entries()) {
    const line = raw.trim();
    if (line === "") continue;
    const eq = line.indexOf("=");
    const k = eq < 0 ? line : line.slice(0, eq).trim();
    const v = eq < 0 ? "" : line.slice(eq + 1).trim();
    if (eq < 0 || !keyRe.test(k)) return { labels, error: `Line ${i + 1}: write key=value, the key in lower-case letters, digits and _ . -` };
    if (v.length > 128) return { labels, error: `Line ${i + 1}: the value is longer than 128 characters` };
    if (k in labels) return { labels, error: `Line ${i + 1}: ${k} is given twice` };
    labels[k] = v;
  }
  if (Object.keys(labels).length > maxLabels) return { labels, error: `At most ${maxLabels} labels` };
  return { labels };
}

/** sameLabels compares two label sets. */
export function sameLabels(a: Record<string, string> | undefined, b: Record<string, string> | undefined): boolean {
  return formatLabels(a) === formatLabels(b);
}
