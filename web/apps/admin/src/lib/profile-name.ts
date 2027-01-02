/** profileNameRule is what the gateway takes as a browser profile's name, for the hint beside the field. */
export const profileNameRule = "Lowercase letters, digits and hyphens, at most 63, for example my-shop.";

const profileNameRE = /^[a-z0-9][a-z0-9-]{0,62}$/; // labelRe in pkg/brokerlocal/validate.go

/** profileName is what was typed as a name that the gateway takes, or "" when nothing of it can stay. A valid one stays as it is. */
export function profileName(typed: string): string {
  const t = typed.trim();
  if (profileNameRE.test(t)) return t;
  return t
    .normalize("NFKD")
    .replace(/\p{M}+/gu, "") // the accents that NFKD split off: é is e
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+/, "")
    .slice(0, 63)
    .replace(/-+$/, "");
}
