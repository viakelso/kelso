import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, expect, it, vi } from "vitest";

const gateway = vi.hoisted(() => ({ private_ca: false }));
vi.mock("../lib/session", async (original) => ({ ...(await original<object>()), useInstall: () => ({ compose: false, ...gateway }) }));

import { givenCode, KeyCode } from "./new-key";

afterEach(() => vi.unstubAllGlobals());

it.each([true, false])("the command for a new key fits the gateway's certificate (private: %s)", (private_ca) => {
  gateway.private_ca = private_ca;
  vi.stubGlobal("window", { location: { origin: "https://kelso.example.org" } });
  const given = givenCode({ code: "BCDF-GHJK", expires_at: "2030-01-01T00:00:00Z" }, "agt_a", "Nightly job", "kelso-gw:a");
  const html = renderToStaticMarkup(<KeyCode given={given} watches={false} onDone={() => undefined} />);
  expect(html).toContain(`kelso agent key agt_a --out ~/.config/kelso-agent-nightly-job --gateway https://kelso.example.org --gateway-identity kelso-gw:a${private_ca ? " --tls-binding-only" : ""}<`);
});
