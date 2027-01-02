import { canSeal, Fault, type Kind, seal, secretOf, type Target } from "./seal";

/** run makes the page's form work: it stays off without this script, and the field has no name, so nothing else can send what is typed there. */
export async function run(page: Document, at: Location): Promise<void> {
  const form = page.querySelector<HTMLFormElement>("#seal")!;
  const field = form.querySelector<HTMLInputElement>("#secret")!;
  const button = form.querySelector<HTMLButtonElement>("button")!;
  const fault = form.querySelector<HTMLElement>("#fault")!;
  const hidden = (name: string) => form.querySelector<HTMLInputElement>(`input[name="${name}"]`)!;
  const kind = form.dataset["what"] as Kind;
  const label = button.textContent;
  const busy = (now: boolean) => {
    button.disabled = now;
    button.textContent = now ? "One moment…" : label;
  };

  async function target(): Promise<Target> {
    let r: Response;
    try {
      r = await fetch(at.pathname, { method: "POST", redirect: "error", body: new URLSearchParams({ do: "prepare", try: hidden("try").value }) });
    } catch {
      throw new Fault("This page can't reach kelso right now. Nothing was sent; please try again.");
    }
    if (r.ok) return (await r.json()) as Target;
    if (r.status === 409 || r.status === 404 || r.status === 403) {
      field.value = "";
      at.replace(at.pathname + "?again"); // the session went on without this page, which then says that nothing was used
    }
    throw new Fault("kelso can't answer right now. Nothing was sent; please try again in a moment.");
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (button.disabled) return;
    busy(true);
    fault.textContent = "";
    (async () => {
      secretOf(kind, field.value).fill(0); // before kelso is asked for anything
      const to = await target();
      hidden("sealed").value = await seal(to, JSON.parse(form.dataset["servers"]!) as string[], secretOf(kind, field.value));
      field.value = "";
      form.submit();
    })().catch((e: unknown) => {
      busy(false);
      fault.textContent = e instanceof Fault ? e.message : `The ${kind} couldn't be encrypted safely, so nothing was sent. Reload the page and try again.`;
      field.focus();
    });
  });

  // Neither the secret nor its ciphertext stays in a page that the browser keeps for its back button.
  const forget = () => {
    field.value = "";
    hidden("sealed").value = "";
  };
  addEventListener("pagehide", forget);
  addEventListener("pageshow", (e) => {
    if (e.persisted) at.replace(at.pathname);
  });

  if (!(await canSeal())) {
    fault.textContent = `This browser can't encrypt the ${kind}, so this page can't take it. Use a current version of Chrome, Edge, Firefox or Safari.`;
    return;
  }
  forget();
  field.disabled = false;
  button.disabled = false;
}
