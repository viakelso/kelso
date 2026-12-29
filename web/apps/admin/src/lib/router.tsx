// A small history router: the admin has a handful of fixed routes and needs nothing more. Paths are built only from
// fixed templates and percent-encoded ids, never from API text (22 Untrusted text).

import { type ComponentProps, createContext, type MouseEvent, type ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";

export interface Location {
  path: string;
  query: URLSearchParams;
}

const Ctx = createContext<{ loc: Location; navigate: (to: string, opts?: { replace?: boolean }) => void } | null>(null);

function current(): Location {
  return { path: window.location.pathname, query: new URLSearchParams(window.location.search) };
}

/** safePath accepts only same-origin absolute paths. */
export function safePath(to: string): string {
  if (!to.startsWith("/") || to.startsWith("//") || to.includes("\\")) throw new Error("router: not an app path");
  return to;
}

/** p builds a path from a template and ids: p`/connections/${id}` encodes id. */
export function p(strings: TemplateStringsArray, ...ids: string[]): string {
  return strings.reduce((acc, s, i) => acc + s + (i < ids.length ? encodeURIComponent(ids[i]!) : ""), "");
}

export function RouterProvider({ children }: { children: ReactNode }) {
  const [loc, setLoc] = useState(current);
  useEffect(() => {
    const on = () => setLoc(current());
    window.addEventListener("popstate", on);
    return () => window.removeEventListener("popstate", on);
  }, []);
  const navigate = useCallback((to: string, opts?: { replace?: boolean }) => {
    const path = safePath(to);
    if (opts?.replace) window.history.replaceState(null, "", path);
    else window.history.pushState(null, "", path);
    setLoc(current());
    window.scrollTo?.(0, 0);
  }, []);
  const value = useMemo(() => ({ loc, navigate }), [loc, navigate]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useRouter() {
  const c = useContext(Ctx);
  if (!c) throw new Error("useRouter outside RouterProvider");
  return c;
}

/** match returns the decoded parameters when path matches the pattern ("/approvals/:id"). */
export function match(pattern: string, path: string): Record<string, string> | null {
  const a = pattern.split("/");
  const b = path.replace(/\/+$/, "").split("/");
  if (path === "/" && pattern === "/") return {};
  if (a.length !== b.length) return null;
  const out: Record<string, string> = {};
  for (let i = 0; i < a.length; i++) {
    if (a[i]!.startsWith(":")) {
      try {
        out[a[i]!.slice(1)] = decodeURIComponent(b[i]!);
      } catch {
        return null;
      }
    } else if (a[i] !== b[i]) return null;
  }
  return out;
}

/** Link is an in-app link. */
export function Link({ to, onClick, ...props }: Omit<ComponentProps<"a">, "href"> & { to: string }) {
  const { navigate } = useRouter();
  const href = safePath(to);
  return (
    <a
      // eslint-disable-next-line no-restricted-syntax -- href is an app path checked by safePath, built with p``
      href={href}
      onClick={(e: MouseEvent<HTMLAnchorElement>) => {
        onClick?.(e);
        if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        navigate(href);
      }}
      {...props}
    />
  );
}
