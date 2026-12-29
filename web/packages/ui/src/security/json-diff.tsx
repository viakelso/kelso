// A structural diff for small JSON documents (ceilings, settings): which paths a change adds, removes or changes,
// sorted by path. Values are rendered as JSON text, never interpreted.

import { PlainText } from "./plain-text";

export type DiffEntry = { path: string; kind: "added"; after: unknown } | { path: string; kind: "removed"; before: unknown } | { path: string; kind: "changed"; before: unknown; after: unknown };

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const join = (base: string, key: string | number) => (typeof key === "number" ? `${base}[${key}]` : base ? `${base}.${key}` : key);

/** jsonDiff lists added, removed and changed paths between a and b. */
export function jsonDiff(a: unknown, b: unknown, base = ""): DiffEntry[] {
  const out: DiffEntry[] = [];
  if (isObj(a) && isObj(b)) {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
      const p = join(base, k);
      if (!(k in b)) out.push({ path: p, kind: "removed", before: a[k] });
      else if (!(k in a)) out.push({ path: p, kind: "added", after: b[k] });
      else out.push(...jsonDiff(a[k], b[k], p));
    }
  } else if (Array.isArray(a) && Array.isArray(b)) {
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const p = join(base, i);
      if (i >= b.length) out.push({ path: p, kind: "removed", before: a[i] });
      else if (i >= a.length) out.push({ path: p, kind: "added", after: b[i] });
      else out.push(...jsonDiff(a[i], b[i], p));
    }
  } else if (JSON.stringify(a) !== JSON.stringify(b)) {
    out.push({ path: base, kind: "changed", before: a, after: b });
  }
  return base ? out : out.sort((x, y) => (x.path < y.path ? -1 : x.path > y.path ? 1 : 0));
}

const show = (v: unknown) => JSON.stringify(v) ?? "undefined";

export function JsonDiff({ before, after }: { before: unknown; after: unknown }) {
  const d = jsonDiff(before, after);
  if (!d.length) return <p className="text-sm text-muted-foreground">No changes.</p>;
  return (
    <ul className="flex flex-col gap-1 font-mono text-xs" aria-label="Changes">
      {d.map((e) => (
        <li key={e.path} className="flex flex-wrap gap-2">
          <span className="font-semibold">{e.path}</span>
          {e.kind === "removed" ? (
            <span className="text-destructive">
              − <PlainText text={show(e.before)} max={200} />
            </span>
          ) : e.kind === "added" ? (
            <span className="text-success">
              + <PlainText text={show(e.after)} max={200} />
            </span>
          ) : (
            <span>
              <PlainText text={show(e.before)} max={200} /> → <PlainText text={show(e.after)} max={200} />
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}
