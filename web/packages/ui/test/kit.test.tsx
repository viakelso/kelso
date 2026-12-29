// The admin kit: the JSON diff and the write-only secret field (no way to prefill it;
// masked; autocomplete off). The step-up hash and header tests live in @kelso/sdk-ts (test/stepup.test.ts), where
// the hash is SHA-256(JCS({workspace, method, route, params, body, expected_version})) per 05 Human authentication.
import { render, screen } from "@testing-library/react";
import { createRef } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { jsonDiff } from "../src/security/json-diff";
import { SecretField, type SecretFieldHandle, type SecretFieldProps } from "../src/security/secret-field";

const canary = "KELSOCANARY_ui_secret_field_5f2c9a";

describe("jsonDiff", () => {
  it("lists added, removed and changed paths", () => {
    const a = { access: "read", visibility: { kinds: ["owner", "agent"] }, operations: { byRisk: { 1: "allow", 2: "deny" } } };
    const b = { access: "read_write", visibility: { kinds: ["owner"] }, operations: { byRisk: { 1: "allow", 2: "approval" }, byOp: { "jira.comment.*": "allow" } } };
    expect(jsonDiff(a, b)).toEqual([
      { path: "access", kind: "changed", before: "read", after: "read_write" },
      { path: "operations.byOp", kind: "added", after: { "jira.comment.*": "allow" } },
      { path: "operations.byRisk.2", kind: "changed", before: "deny", after: "approval" },
      { path: "visibility.kinds[1]", kind: "removed", before: "agent" },
    ]);
    expect(jsonDiff(a, structuredClone(a))).toEqual([]);
  });
});

describe("SecretField", () => {
  it("cannot be prefilled and renders masked with autocomplete off", () => {
    // @ts-expect-error value is not a prop of SecretField
    const bad: SecretFieldProps = { name: "token", label: "Token", value: "xoxp-1" };
    void bad;
    const html = renderToStaticMarkup(<SecretField name="token" label="Token" {...({ value: canary, defaultValue: canary } as object)} />);
    expect(html).not.toContain(canary);
    expect(html).toMatch(/type="password"/);
    expect(html).toMatch(/autocomplete="off"/i);
    expect(html).not.toMatch(/ value="/);
  });

  it("take returns the bytes once and clears the input", () => {
    const ref = createRef<SecretFieldHandle>();
    render(<SecretField ref={ref} name="token" label="Token" />);
    const input = screen.getByLabelText("Token") as HTMLInputElement;
    input.value = canary;
    expect(new TextDecoder().decode(ref.current!.take()!)).toBe(canary);
    expect(input.value).toBe("");
    expect(ref.current!.take()).toBeNull();
  });

  it("clears the input on unmount and keeps the value out of the DOM attributes and storage", () => {
    const ref = createRef<SecretFieldHandle>();
    const { unmount, container } = render(<SecretField ref={ref} name="token" label="Token" />);
    const input = screen.getByLabelText("Token") as HTMLInputElement;
    input.value = canary;
    expect(container.innerHTML).not.toContain(canary);
    unmount();
    expect(input.value).toBe("");
    expect(JSON.stringify({ ...localStorage })).not.toContain(canary);
    expect(JSON.stringify({ ...sessionStorage })).not.toContain(canary);
  });
});
