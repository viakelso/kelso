import { Button, cn } from "@kelso/ui";
import { type ReactNode, useEffect, useMemo, useState } from "react";

import { pageLang } from "./lib/connstate";
import { Link, useRouter } from "./lib/router";
import { useSession } from "./lib/session";
import { shellText, type ShellText } from "./lib/shell-i18n";
import { MethodNotice, PasskeyNeeded } from "./screens/confirm";
import { SetupModeBanner } from "./screens/setup-mode";

const nav: { to: keyof ShellText["nav"]; also?: string[] }[] = [
  // Withheld content is about release requests, which wait in the inbox; the team is part of one's account.
  { to: "/approvals", also: ["/content"] },
  { to: "/connections" },
  { to: "/browser-profiles" },
  { to: "/health" },
  { to: "/brokers" },
  { to: "/apps" },
  { to: "/settings/permissions", also: ["/policy", "/change-sets", "/setup-mode"] },
  { to: "/watches", also: ["/subscriptions"] },
  { to: "/devices", also: ["/device", "/connect"] },
  { to: "/audit" },
  { to: "/account", also: ["/settings/identity", "/team"] },
];

type Theme = "system" | "light" | "dark";

// Theme is a UI preference, the only kind of value the admin keeps in browser storage (22 Browser storage).
function useTheme(): [Theme, (t: Theme) => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      const t = localStorage.getItem("kelso.theme");
      return t === "light" || t === "dark" ? t : "system";
    } catch {
      return "system";
    }
  });
  useEffect(() => {
    const el = document.documentElement;
    el.classList.toggle("dark", theme === "dark");
    el.classList.toggle("light", theme === "light");
    try {
      if (theme === "system") localStorage.removeItem("kelso.theme");
      else localStorage.setItem("kelso.theme", theme);
    } catch {
      // storage unavailable: the preference lasts for this page only
    }
  }, [theme]);
  return [theme, setTheme];
}

export function Shell({ children }: { children: ReactNode }) {
  const { loc } = useRouter();
  const { me, signOut } = useSession();
  const [theme, setTheme] = useTheme();
  const lang = useMemo(() => pageLang(), []);
  const t = shellText[lang];
  return (
    <div className="flex min-h-dvh flex-col">
      <a lang={lang} href="#main" className="sr-only focus:not-sr-only focus:absolute focus:m-2 focus:rounded-md focus:bg-background focus:p-2">
        {t.skip}
      </a>
      {/* Sticky from the tablet width up: on a phone the wrapped navigation would cover a third of the screen.
          Nearly opaque: a dark button scrolled under a clearer header takes the links below 4.5:1. */}
      <header lang={lang} className="z-40 border-b bg-background/95 backdrop-blur sm:sticky sm:top-0">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 sm:px-6">
          {me ? (
            // The wordmark is the way home (the owner's overview), as on most sites; the navigation keeps to the areas.
            <Link
              to="/"
              aria-label={t.home}
              aria-current={loc.path === "/" ? "page" : undefined}
              className="-mx-1 rounded-md px-1 text-lg font-semibold tracking-tight focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
            >
              kelso
            </Link>
          ) : (
            <span className="text-lg font-semibold tracking-tight">kelso</span>
          )}
          {me ? (
            <nav aria-label={t.main} className="order-3 -mx-1 flex w-full flex-wrap gap-x-0.5 gap-y-0 lg:order-none lg:w-auto lg:gap-x-0">
              {nav.map((n) => {
                const active = [n.to, ...(n.also ?? [])].some((t) => loc.path === t || loc.path.startsWith(t + "/"));
                return (
                  <Link
                    key={n.to}
                    to={n.to}
                    aria-current={active ? "page" : undefined}
                    className={cn(
                      "rounded-md px-2 py-2 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors hover:bg-accent hover:text-foreground",
                      active && "bg-accent text-foreground",
                    )}
                  >
                    {t.nav[n.to]}
                  </Link>
                );
              })}
            </nav>
          ) : null}
          <div className="ms-auto flex items-center gap-2">
            <label className="sr-only" htmlFor="theme">
              {t.theme}
            </label>
            <select id="theme" value={theme} onChange={(e) => setTheme(e.target.value as Theme)} className="h-8 rounded-md border border-input bg-background px-2 text-xs">
              <option value="system">{t.themes.system}</option>
              <option value="light">{t.themes.light}</option>
              <option value="dark">{t.themes.dark}</option>
            </select>
            {me ? (
              <Button size="sm" variant="ghost" onClick={() => void signOut()}>
                {t.signOut}
              </Button>
            ) : null}
          </div>
        </div>
      </header>
      {me ? <SetupModeBanner /> : null}
      {me ? <MethodNotice /> : null}
      {me ? <PasskeyNeeded /> : null}
      <main id="main" className="mx-auto w-full max-w-5xl grow px-3 py-4 sm:px-6 sm:py-6">
        {children}
      </main>
    </div>
  );
}
