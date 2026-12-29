// The links of the connectors' setup guides (steps and troubleshooting) (api/manifests/<id>/setup.yaml), taken from the repository at build time.
// A guide comes from the gateway, and links are never built from data (22 Untrusted text): a step's link is shown
// only when it is one of these, and the href is this bundle's string, not the gateway's.

type Link = { link?: { url: string } };
type Guide = { variants: { steps: Link[]; troubleshooting?: Link[] }[] };

const guides = import.meta.glob<Guide>("../../../../../api/manifests/*/setup.json", { eager: true, import: "default" });

const known = new Map<string, string>();
for (const g of Object.values(guides))
  for (const v of g.variants)
    for (const s of [...v.steps, ...(v.troubleshooting ?? [])]) if (s.link && s.link.url.startsWith("https://")) known.set(s.link.url, s.link.url);

/** guideHref returns the bundled https URL equal to a guide link's, or undefined when the bundle doesn't have it. */
export const guideHref = (url: string): string | undefined => known.get(url);
