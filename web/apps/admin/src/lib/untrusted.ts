/**
 * untrustedText splits a value the gateway wrapped in its untrusted delimiters (10 Markers: "⟦untrusted:KEY⟧ …
 * ⟦/untrusted:KEY⟧", one random 8-character key per response) into the text and whether it was wrapped, so a page
 * shows it as text the service wrote rather than with the markers agents read. Anything else is returned as it is.
 */
export function untrustedText(s: string): { text: string; untrusted: boolean } {
  const m = /^⟦untrusted:([A-Za-z0-9]{8})⟧([\s\S]*)⟦\/untrusted:\1⟧$/.exec(s);
  return m ? { text: m[2]!, untrusted: true } : { text: s, untrusted: false };
}
