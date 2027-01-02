// Bringing what comes next into view: a card that appears far from where the person looks, or below the edge.

let typedAt = 0;
if (typeof document !== "undefined") {
  document.addEventListener("input", () => (typedAt = Date.now()), true);
  document.addEventListener("submit", () => (typedAt = 0), true); // sent: nobody types any more
}

/** typing reports whether somebody is in the middle of writing into a field. */
function typing(): boolean {
  const a = document.activeElement;
  return a instanceof HTMLElement && (a.matches("input, textarea, select") || a.isContentEditable) && Date.now() - typedAt < 3_000;
}

/**
 * bringIntoView scrolls card to the top of the window and gives heading the focus, so that a screen reader is there too.
 * It moves nothing while somebody types, and doesn't glide for who asked for less motion.
 */
export function bringIntoView(card: HTMLElement | null, heading: HTMLElement | null): void {
  if (!card || typing()) return;
  card.scrollIntoView({ block: "start", behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth" });
  heading?.focus({ preventScroll: true });
}
