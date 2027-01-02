// Copy the code (05 Access levels: `kelso login --admin --remote`). When the browser runs on another machine than the
// CLI, the authorization response comes back here instead of to a loopback listener: the page shows the code and the
// state as one line for the user to paste into the terminal. The code alone is useless: it is redeemed only with the
// CLI's PKCE verifier and DPoP key (dpop_jkt), within 60 seconds, once. Anyone can link here with any query, so the
// page shows only a well-formed code and the gateway's known error codes, in its own words.

import { Alert, Card, CardContent, CardDescription, CardHeader } from "@kelso/ui";
import { useEffect, useState } from "react";

import { useRouter } from "../lib/router";
import { Command } from "../lib/ui";

const token = /^[A-Za-z0-9_-]{16,512}$/;

/** The errors the gateway sends back to this page, with what they mean. Anything else is shown as unknown: the
 * query is anyone's to write, so the page shows no text from it (no error_description). */
const errors: Record<string, string> = {
  access_denied: "the sign-in was denied, or it was not started by one of your signed-in devices in the last 10 minutes",
  invalid_request: "the request was malformed",
  invalid_scope: "your roles allow none of the requested scopes",
  invalid_target: "the request named another gateway",
  unauthorized_client: "the client may not use this sign-in",
  server_error: "the gateway failed",
};

export type CliCode = { kind: "code"; paste: string } | { kind: "error"; error: string; meaning: string } | { kind: "none" };

/** cliCode reads an authorization response: the line to paste is `<code>.<state>`, both base64url. */
export function cliCode(q: URLSearchParams, origin: string): CliCode {
  const iss = q.get("iss");
  if (iss !== null && iss !== origin) return { kind: "none" };
  const error = q.get("error");
  if (error) {
    const meaning = errors[error];
    return meaning ? { kind: "error", error, meaning } : { kind: "error", error: "unknown", meaning: "the gateway sent an error this page doesn't know" };
  }
  const code = q.get("code") ?? "";
  const state = q.get("state") ?? "";
  if (!token.test(code) || !token.test(state)) return { kind: "none" };
  return { kind: "code", paste: `${code}.${state}` };
}

export function CliCodePage() {
  const { loc } = useRouter();
  // Read once, then drop the code from the address bar and the history.
  const [got] = useState(() => cliCode(loc.query, window.location.origin));
  useEffect(() => {
    if (window.location.search) window.history.replaceState(null, "", "/cli/code");
  }, []);
  return (
    <div className="mx-auto flex max-w-xl flex-col gap-4">
      <h1 className="text-2xl font-semibold tracking-tight">Finish signing in the CLI</h1>
      <Card>
        {got.kind === "code" ? (
          <CardHeader>
            <CardDescription>
              Paste this line into the terminal where you ran <code>kelso login --admin --remote</code> or <code>kelso browser setup</code>. It works only there, once, within a minute.
            </CardDescription>
          </CardHeader>
        ) : null}
        <CardContent className="flex flex-col gap-3" data-testid="cli-code">
          {got.kind === "code" ? (
            <>
              <Command command={got.paste} label="Code for your terminal" />
              <Alert variant="destructive">Never send this line to anyone, and never paste it anywhere but your own terminal: it signs that terminal in as an admin.</Alert>
            </>
          ) : got.kind === "error" ? (
            <Alert variant="destructive">
              The sign-in did not finish ({got.error}): {got.meaning}. If you started it, run the same command in your terminal again.
            </Alert>
          ) : (
            <Alert>There is no code here. This page shows one only after you confirm a sign-in that <code>kelso login --admin --remote</code> or <code>kelso browser setup</code> started.</Alert>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
