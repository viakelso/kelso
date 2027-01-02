// Small pieces the screens share.

import { Alert, Button, cn, Code, Spinner } from "@kelso/ui";
import { createContext, type ReactNode, useContext, useId, useState } from "react";

import { changeSetsText } from "./changesets-i18n";
import { describe } from "./errors";
import { hostCommand, withCLI } from "./install";
import type { Lang } from "./permissions";
import { Link } from "./router";
import { useInstall } from "./session";

export function Page({ title, description, actions, children }: { title: string; description?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div className="flex min-w-0 flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight [overflow-wrap:anywhere]">{title}</h1>
          {description ? <p className="text-sm text-muted-foreground [overflow-wrap:anywhere]">{description}</p> : null}
        </div>
        {actions ? <div className="flex flex-wrap gap-2">{actions}</div> : null}
      </div>
      {children}
    </div>
  );
}

/** BackLink goes up to a page's list ("All apps"), in a Page's actions, with a target a finger can hit. */
export function BackLink({ to, children }: { to: string; children: ReactNode }) {
  return (
    <Link to={to} className="inline-flex min-h-9 items-center gap-1 rounded-md text-sm font-medium text-muted-foreground underline-offset-4 hover:text-foreground hover:underline">
      <span aria-hidden="true">←</span>
      {children}
    </Link>
  );
}

/**
 * PermissionTabs switches between the pages under Permissions in the navigation: the settings people use
 * (/settings/permissions), the policy editor's rules (/policy) and the changes agents proposed or made in setup mode
 * (/change-sets, 30 Agent-driven setup).
 */
export function PermissionTabs({ current, labels = ["What agents may do", "Policy rules"] }: { current: "settings" | "policy" | "changes"; labels?: readonly [string, string, string?] }) {
  const tabs = [
    { to: "/settings/permissions", key: "settings", label: labels[0] },
    { to: "/policy", key: "policy", label: labels[1] },
    { to: "/change-sets", key: "changes", label: labels[2] ?? changeSetsText.en.title },
  ] as const;
  return (
    <nav aria-label="Permissions" className="inline-flex max-w-full rounded-lg border border-input bg-muted/50 p-0.5">
      {tabs.map((t) => (
        <Link
          key={t.key}
          to={t.to}
          aria-current={current === t.key ? "page" : undefined}
          className={cn(
            "inline-flex min-h-9 items-center rounded-md px-3 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring",
            current === t.key && "bg-background text-foreground shadow-sm ring-1 ring-border",
          )}
        >
          {t.label}
        </Link>
      ))}
    </nav>
  );
}

/** Empty is a list's empty state: what would be here, and the action that adds the first one. */
export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-start gap-2 rounded-xl border border-dashed p-6 text-sm sm:items-center sm:text-center">
      <p className="font-medium">{title}</p>
      {children ? <p className="max-w-prose text-muted-foreground">{children}</p> : null}
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}

export function ErrorAlert({ error }: { error: unknown }) {
  if (error === undefined || error === null) return null;
  return <Alert variant="destructive">{describe(error)}</Alert>;
}

/**
 * PageLang is the language of the translated page around a shared piece (Command, Loading): a screen that speaks
 * the browser's language provides it (<PageLang value={lang}>); everywhere else the pieces stay English, so an
 * English page never gets a button in another language.
 */
export const PageLang = createContext<Lang>("en");

/** The shared pieces' own words (Loading, relative), one entry per locale. */
const pieceText = {
  en: {
    loading: (what: string) => `Loading ${what}…`,
    justNow: "just now",
    units: ["s", "min", "h", "d"],
    future: (v: string) => `in\u00a0${v}`,
    past: (v: string) => `${v}\u00a0ago`,
  },
} satisfies Record<Lang, { loading: (what: string) => string; justNow: string; units: [string, string, string, string]; future: (v: string) => string; past: (v: string) => string }>;

/** Loading says what is loading; what is in the page's language ("the connection"). */
export function Loading({ what, lang }: { what: string; lang?: Lang }) {
  const ctx = useContext(PageLang);
  return <Spinner label={pieceText[lang ?? ctx].loading(what)} />;
}

/**
 * shellSafe reports whether a command is safe to show for pasting into a root shell: printable ASCII only, and no
 * shell metacharacters that would chain, substitute or redirect. Every command comes from the API (the broker blocks
 * own the syntax), so a bug can't slip a hidden character or a second command into what the person copies.
 */
export function shellSafe(command: string): boolean {
  return /^[\x20-\x7e]+$/.test(command) && !/[;&|$`<>()\\!*?[\]{}'"]/.test(command);
}

const commandText = {
  en: {
    copy: "Copy",
    copied: "Copied",
    folder: "Run it in kelso's install folder on its host.",
    folderBroker: "Run it in kelso's install folder on its host. If the broker runs on another host, without Docker Compose, leave out ./",
    missing: "the gateway didn't supply the command; see the broker's documentation.",
    unsafe: "the gateway supplied a command with characters that are not safe to paste into a shell. Don't run it.",
  },
} satisfies Record<Lang, Record<string, string>>;

/**
 * Command shows a command to run on a host, with a copy button. Missing or unsafe commands are not shown. lang is
 * the page's language (PageLang by default), for the button and the warnings; the command is never translated.
 */
export function Command({ command: given, label, lang }: { command: string | undefined; label: string; lang?: Lang }) {
  const install = useInstall();
  const command = given && withCLI(hostCommand(given, install), install);
  const compose = given && !install ? hostCommand(given, { compose: true, private_ca: false }) : given;
  const [copied, setCopied] = useState(false);
  const ctx = useContext(PageLang);
  const t = commandText[lang ?? ctx];
  if (command === undefined || command === "") {
    return (
      <p className="text-sm text-muted-foreground">
        {label} <span className="italic">{t.missing}</span>
      </p>
    );
  }
  if (!shellSafe(command)) {
    return (
      <Alert variant="destructive">
        {label} {t.unsafe}
      </Alert>
    );
  }
  return (
    <div className="flex flex-col gap-1.5">
      <span className="text-sm font-medium">{label}</span>
      <div className="flex items-start gap-2">
        <Code className="block grow p-2" data-command="">
          {command}
        </Code>
        <Button
          className="shrink-0"
          size="sm"
          variant="outline"
          onClick={() => {
            void navigator.clipboard?.writeText(command).then(() => setCopied(true));
          }}
        >
          {copied ? t.copied : t.copy}
        </Button>
      </div>
      {command.startsWith("./") ? <p className="text-xs text-muted-foreground">{command.startsWith("./kelso-broker") ? t.folderBroker : t.folder}</p> : null}
      {compose && compose !== given ? <Command command={compose} label="With Docker Compose, run in the install folder:" lang={lang} /> : null}
    </div>
  );
}

/** HostCode is such a command in the middle of a sentence. */
export function HostCode({ command }: { command: string }) {
  const install = useInstall();
  const compose = hostCommand(command, { compose: true, private_ca: false });
  return <><Code>{hostCommand(command, install)}</Code>{!install && compose !== command ? <> or <Code>{compose}</Code> (Docker Compose, in the install folder)</> : null}</>;
}

/** when formats an RFC 3339 time for display. */
export function when(t: string | undefined): string {
  if (!t) return "—";
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString();
}

/** relative formats the time until t ("in 4 min", "2 h ago"), with no-break spaces so it never wraps inside. */
export function relative(t: string, now = Date.now(), lang: Lang = "en"): string {
  const s = Math.round((Date.parse(t) - now) / 1000);
  const a = Math.abs(s);
  const w = pieceText[lang];
  if (a < 10) return w.justNow;
  const [sec, min, h, d] = w.units;
  const v = a < 60 ? `${a}\u00a0${sec}` : a < 3600 ? `${Math.round(a / 60)}\u00a0${min}` : a < 86400 ? `${Math.round(a / 3600)}\u00a0${h}` : `${Math.round(a / 86400)}\u00a0${d}`;
  return s >= 0 ? w.future(v) : w.past(v);
}

/** newKey returns a fresh Idempotency-Key. */
export function newKey(): string {
  return crypto.randomUUID();
}

/** Choice is one of several radio buttons with a line that says what it does. */
export function Choice({ name, value, checked, onChange, title, detail, testid }: { name: string; value: string; checked: boolean; onChange: () => void; title: string; detail: string; testid?: string }) {
  const id = useId();
  return (
    <label htmlFor={id} className="flex items-start gap-2 rounded-md border p-2 text-sm" data-testid={testid}>
      <input id={id} type="radio" name={name} value={value} checked={checked} onChange={onChange} className="mt-1" />
      <span className="flex flex-col">
        <span className="font-medium">{title}</span>
        <span className="text-muted-foreground">{detail}</span>
      </span>
    </label>
  );
}
