import type { Schemas } from "@kelso/sdk-ts";
import { act, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { inconsistencies, StatementFields } from "../src/security/approval-view";
import { IdleWarning, secondsLeft } from "../src/security/idle";
import { markerLabel, ScreeningMarkers } from "../src/security/screening";

describe("IdleWarning", () => {
  it("appears two minutes before expiry and calls onExpired at zero", () => {
    vi.useFakeTimers();
    let now = 0;
    const onExpired = vi.fn();
    render(<IdleWarning deadline={200_000} now={() => now} onStay={vi.fn()} onExpired={onExpired} onSignOut={vi.fn()} />);
    expect(screen.queryByRole("alert")).toBeNull();
    now = 81_000;
    act(() => vi.advanceTimersByTime(1000));
    expect(screen.getByRole("alert").textContent).toContain("1:59");
    now = 200_000;
    act(() => vi.advanceTimersByTime(1000));
    expect(onExpired).toHaveBeenCalled();
    vi.useRealTimers();
  });
  it("secondsLeft never goes negative", () => {
    expect(secondsLeft(1000, 5000)).toBe(0);
    expect(secondsLeft(5000, 1000)).toBe(4);
  });
});

describe("ScreeningMarkers", () => {
  it("renders markers from the screening block as tokens", () => {
    const s: Schemas["Screening"] = { pipeline: "p1", fields: [{ path: "/messages/0/body", actions: [{ kind: "otp", action: "drop", count: 2 }] }], unscreened: [], escaped_markers: 1 };
    render(<ScreeningMarkers screening={s} />);
    expect(screen.getByText(/\[kelso:removed otp\] ×2/)).toBeTruthy();
    expect(markerLabel({ kind: "email", action: "mask", count: 1 })).toBe("kelso:masked email");
  });
});

describe("inconsistencies", () => {
  // The approval's bind is display-escaped by the gateway; the statement's is raw.
  const bind: Record<string, string> = { repo: "acme/ap\\u{0456}", "path\\u{000A}": "C:\\x" };
  const a = { id: "apr_1", connection: "con_1", target: "con_1", op: "github.pull.merge@1", effects: ["outward"], bind } as unknown as Schemas["Approval"];
  const s = { aid: "apr_1", con: "con_1", op: "github.pull.merge@1", eff: ["outward"], bind: { repo: "acme/apі", "path\n": "C:\\x" } } as never;
  it("is empty when statement and approval agree, and names each difference", () => {
    expect(inconsistencies(a, s)).toEqual([]);
    expect(inconsistencies({ ...a, connection: "con_2", target: "con_2" }, s)).toEqual(["the statement names another connection"]);
    expect(inconsistencies({ ...a, op: "github.repo.delete@1", effects: ["destructive"] }, s)).toHaveLength(2);
    // A value the gateway showed differently from what the passkey would sign, or a missing or extra target.
    for (const other of [{ ...bind, repo: "acme/api" }, { repo: bind.repo! }, { ...bind, extra: "x" }]) {
      expect(inconsistencies({ ...a, bind: other }, s)).toEqual(["the statement binds other targets"]);
    }
  });
  // A change held for the workspace itself (the two-person rule) names no connection; its statement names the
  // workspace, as the approval's target does, so the two agree and the page lets it be approved.
  it("compares a workspace-level hold by its target", () => {
    const held = { ...a, connection: "", target: "wsp_1", op: "kelso.settings.idp@1", effects: ["internal"], bind: {} } as unknown as Schemas["Approval"];
    const st = { aid: "apr_1", con: "wsp_1", op: "kelso.settings.idp@1", eff: ["internal"], bind: {} } as never;
    expect(inconsistencies(held, st)).toEqual([]);
    expect(inconsistencies({ ...held, target: "wsp_2" }, st)).toEqual(["the statement names another connection"]);
  });
});

describe("StatementFields", () => {
  const h = new Uint8Array(32);
  const base = { v: 2, ten: "wsp_1", aid: "apr_1", nonce: new Uint8Array(16), iat: 100, exp: 400, brk: "brk_1", con: "con_1", op: "github.repo.delete@1", eff: ["destructive"], root: "usr_1", ch: h, dh: h, bind: {}, n: 1, dec: "approve" } as never;
  // A floor action's statement says so: the page shows everything it signs.
  it("shows a floor action, and nothing for any other statement", () => {
    const { unmount } = render(<StatementFields s={{ ...(base as object), floor: true } as never} now={200_000} />);
    expect(screen.getByTestId("statement-fields").textContent).toContain("Floor action");
    unmount();
    render(<StatementFields s={base} now={200_000} />);
    expect(screen.getByTestId("statement-fields").textContent).not.toContain("Floor action");
  });
});
