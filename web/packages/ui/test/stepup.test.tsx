import { b64url, stepup, webauthn } from "@kelso/sdk-ts";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { type Change, type StepUpDeps, StepUpCancelled, StepUpProvider, summaryText, useStepUp } from "../src/security/stepup";

const target: stepup.StepUpTarget = { workspace: "wsp_1", method: "POST", route: "/v1/admin/connections/{connection}/remove", params: { connection: "con_1" }, body: null, expected_version: null };
const change: Change = { title: "Remove connection", lines: [{ label: "Connection", value: "work-github" }] };

function fakeCredential(): PublicKeyCredential {
  const buf = (s: string) => new TextEncoder().encode(s).buffer;
  return { id: "Y3JlZA", rawId: buf("cred"), type: "public-key", response: { authenticatorData: buf("ad"), clientDataJSON: buf("cdj"), signature: buf("sig") }, getClientExtensionResults: () => ({}), authenticatorAttachment: null } as unknown as PublicKeyCredential;
}

function Harness({ onSigned, with: c = change }: { onSigned: (h: string | Error) => void; with?: Change }) {
  const signer = useStepUp();
  return (
    <button type="button" onClick={() => signer(c)(target).then(onSigned, onSigned)}>
      go
    </button>
  );
}

type Options = Awaited<ReturnType<StepUpDeps["options"]>>;
const optionsReply = (): Options => ({ challenge_id: "cch_1", public_key: { challenge: b64url.encode(new Uint8Array(32)), rpId: "kelso.example.org" } });
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((r, j) => { resolve = r; reject = j; });
  return { promise, resolve, reject };
}

describe("StepUpProvider", () => {
  it("loads bound options before one confirmation, then runs the ceremony", async () => {
    const options = vi.fn(async () => ({ challenge_id: "cch_1", public_key: { challenge: b64url.encode(new Uint8Array(32)), rpId: "kelso.example.org" } }));
    const get = vi.fn(async () => fakeCredential());
    const ceremonies: webauthn.Ceremonies = { create: vi.fn(), get };
    const signed = vi.fn();
    render(
      <StepUpProvider deps={{ options, ceremonies }}>
        <Harness onSigned={signed} />
      </StepUpProvider>,
    );
    fireEvent.click(screen.getByText("go"));
    await screen.findByTestId("step-up-dialog");
    await waitFor(() => expect(options).toHaveBeenCalled());
    await screen.findByRole("button", { name: "Confirm with passkey" });
    expect(screen.getByTestId("step-up-dialog").textContent).toContain("work-github");
    expect(get).not.toHaveBeenCalled();
    await act(async () => fireEvent.click(screen.getByText("Confirm with passkey")));
    await waitFor(() => expect(signed).toHaveBeenCalled());
    expect(options).toHaveBeenCalledWith(target, await stepup.requestHash(target), "Remove connection; Connection: work-github", undefined);
    const header = signed.mock.calls[0]![0] as string;
    expect(JSON.parse(new TextDecoder().decode(b64url.decode(header)))).toEqual({
      challenge_id: "cch_1",
      credential_id: b64url.encodeText("cred"),
      authenticator_data: b64url.encodeText("ad"),
      client_data_json: b64url.encodeText("cdj"),
      signature: b64url.encodeText("sig"),
    });
  });

  it.each(["answer", "error"])("cancel during loading starts no ceremony with a late %s", async (late) => {
    const reply = deferred<Options>();
    const options = vi.fn(() => reply.promise);
    const get = vi.fn();
    const signed = vi.fn();
    render(<StepUpProvider deps={{ options, ceremonies: { create: vi.fn(), get } }}><Harness onSigned={signed} /></StepUpProvider>);
    fireEvent.click(screen.getByText("go"));
    await waitFor(() => expect(options).toHaveBeenCalled());
    expect((screen.getByRole("button", { name: "Loading what you will confirm…" }) as HTMLButtonElement).disabled).toBe(true);
    await act(async () => fireEvent.click(screen.getByText("Cancel")));
    expect(screen.queryByTestId("step-up-dialog")).toBeNull();
    await act(async () => { if (late === "answer") reply.resolve(optionsReply()); else reply.reject(new Error("Unavailable")); });
    await waitFor(() => expect(signed).toHaveBeenCalled());
    expect(signed.mock.calls[0]![0]).toBeInstanceOf(StepUpCancelled);
    expect(get).not.toHaveBeenCalled();
  });

  it("shows the complete review in one list and signs only on its single confirmation", async () => {
    const details = ["Это расширяет то, что могут делать агенты:", ...Array.from({ length: 12 }, (_, i) => `- Сервис s${i}: действие ${"x".repeat(80)}.op${i} разрешено без вопросов`)];
    const options = vi.fn(async () => ({ challenge_id: "cch_2", public_key: { challenge: b64url.encode(new Uint8Array(32)), rpId: "kelso.example.org" }, details }));
    const get = vi.fn(async () => fakeCredential());
    const signed = vi.fn();
    render(
      <StepUpProvider deps={{ options, ceremonies: { create: vi.fn(), get } }}>
        <Harness onSigned={signed} with={{ ...change, locale: "ru" }} />
      </StepUpProvider>,
    );
    fireEvent.click(screen.getByText("go"));
    await screen.findByTestId("step-up-dialog");
    const shown = await screen.findByTestId("step-up-details");
    expect(options).toHaveBeenCalledWith(target, await stepup.requestHash(target), "Remove connection; Connection: work-github", "ru");
    for (const l of details) expect(shown.textContent).toContain(l);
    // Cyrillic lines naming Latin identifiers raise no look-alike warning: scripts are checked word by word (a
    // security check, so its fixture keeps non-Latin text although kelso ships English only).
    expect(shown.querySelector("[data-mixed-scripts]")).toBeNull();
    expect(shown.textContent).toContain("work-github");
    expect(screen.getByTestId("step-up-dialog").querySelectorAll("ul")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "Confirm with passkey" })).toBeNull();
    expect(get).not.toHaveBeenCalled();
    await act(async () => fireEvent.click(screen.getByText("Sign with passkey")));
    await waitFor(() => expect(signed).toHaveBeenCalled());
    expect(get).toHaveBeenCalledTimes(1);
    expect(typeof signed.mock.calls[0]![0]).toBe("string");
  });

  it("cancel while the details are shown rejects with StepUpCancelled and runs no ceremony", async () => {
    const options = vi.fn(async () => ({ challenge_id: "cch_3", public_key: {}, details: ["- permissions.write is looser"] }));
    const get = vi.fn();
    const signed = vi.fn();
    render(
      <StepUpProvider deps={{ options, ceremonies: { create: vi.fn(), get } }}>
        <Harness onSigned={signed} />
      </StepUpProvider>,
    );
    fireEvent.click(screen.getByText("go"));
    await screen.findByTestId("step-up-dialog");
    await screen.findByTestId("step-up-details");
    await act(async () => fireEvent.click(screen.getByText("Cancel")));
    await waitFor(() => expect(signed).toHaveBeenCalled());
    expect(signed.mock.calls[0]![0]).toBeInstanceOf(StepUpCancelled);
    expect(get).not.toHaveBeenCalled();
  });

  it("a failed details read rejects without starting a ceremony", async () => {
    const error = new Error("Unavailable");
    const options = vi.fn().mockRejectedValue(error);
    const get = vi.fn();
    const signed = vi.fn();
    render(<StepUpProvider deps={{ options, ceremonies: { create: vi.fn(), get } }}><Harness onSigned={signed} /></StepUpProvider>);
    fireEvent.click(screen.getByText("go"));
    await waitFor(() => expect(signed).toHaveBeenCalledWith(error));
    expect(get).not.toHaveBeenCalled();
    expect(screen.queryByTestId("step-up-dialog")).toBeNull();
  });

  it("a cancelled late answer cannot close a new review", async () => {
    const first = deferred<Options>();
    const options = vi.fn().mockImplementationOnce(() => first.promise).mockResolvedValue(optionsReply());
    const get = vi.fn(async () => fakeCredential());
    const signed = vi.fn();
    render(<StepUpProvider deps={{ options, ceremonies: { create: vi.fn(), get } }}><Harness onSigned={signed} /></StepUpProvider>);
    fireEvent.click(screen.getByText("go"));
    await waitFor(() => expect(options).toHaveBeenCalledTimes(1));
    fireEvent.click(screen.getByText("Cancel"));
    fireEvent.click(screen.getByText("go"));
    await waitFor(() => expect(options).toHaveBeenCalledTimes(2));
    await screen.findByRole("button", { name: "Confirm with passkey" });
    await act(async () => first.resolve(optionsReply()));
    await waitFor(() => expect(signed).toHaveBeenCalledTimes(1));
    expect(signed.mock.calls[0]![0]).toBeInstanceOf(StepUpCancelled);
    expect(screen.getByTestId("step-up-dialog")).toBeTruthy();
    fireEvent.click(screen.getByText("Confirm with passkey"));
    await waitFor(() => expect(signed).toHaveBeenCalledTimes(2));
    expect(get).toHaveBeenCalledTimes(1);
  });

  it("shows long page values whole before confirmation", async () => {
    const value = "A changed action ".repeat(80) + "last-action";
    const get = vi.fn(async () => fakeCredential());
    const signed = vi.fn();
    render(<StepUpProvider deps={{ options: async () => optionsReply(), ceremonies: { create: vi.fn(), get } }}><Harness onSigned={signed} with={{ ...change, lines: [{ label: "Every action", value }] }} /></StepUpProvider>);
    fireEvent.click(screen.getByText("go"));
    await screen.findByRole("button", { name: "Confirm with passkey" });
    expect(screen.getByTestId("step-up-details").textContent).toContain(value);
    expect(get).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText("Cancel"));
    await waitFor(() => expect(signed).toHaveBeenCalled());
  });

  it("summaryText is capped at 500 characters", () => {
    expect(Array.from(summaryText({ title: "x".repeat(600), lines: [] }))).toHaveLength(500);
  });
});
