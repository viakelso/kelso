// The shell's words (22 Screens: navigation), one table per locale: the main navigation, the skip link, the theme
// and Sign out. The language follows the browser's (pageLang), as the translated screens do; it is the same on every
// page, so the navigation reads the same throughout.

import type { Lang } from "./permissions";

const en = {
  skip: "Skip to content",
  home: "kelso home",
  main: "Main",
  nav: {
    "/approvals": "Approvals",
    "/connections": "Connections",
    "/browser-profiles": "Browsers",
    "/health": "Health",
    "/brokers": "Brokers",
    "/apps": "Apps",
    "/settings/permissions": "Permissions",
    "/watches": "Watches",
    "/devices": "Devices",
    "/audit": "Audit",
    "/account": "Account",
  },
  theme: "Theme",
  themes: { system: "System", light: "Light", dark: "Dark" },
  signOut: "Sign out",
};

export type ShellText = typeof en;

export const shellText: Record<Lang, ShellText> = { en };
