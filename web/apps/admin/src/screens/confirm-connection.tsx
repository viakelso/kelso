// An owner's confirmation handed off by the CLI (28 Owner confirmations from the CLI): `kelso connections create`
// for a self-hosted host prints the statement it decoded with a check code, and the link
// <origin>/confirm-connection/<challenge_id>. Signed in here as the same owner, the page decodes the statement from its
// own bytes, refuses options over another challenge, shows everything the passkey confirms, and enables the passkey
// only once the person typed the check code their terminal shows. The assertion is deposited for the CLI, which
// creates the connection with it; the gateway and the broker verify it.

import { Alert, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Field, Input, PlainText } from "@kelso/ui";
import { ApiError, connstatement, webauthn } from "@kelso/sdk-ts";
import { useState } from "react";

import { useSession } from "../lib/session";
import { ErrorAlert, Loading, Page, relative } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { StatementDetails } from "./connections";
import { requesterLabel } from "./stepup";

export function ConfirmConnectionPage({ id }: { id: string }) {
  const { api, ceremonies } = useSession();
  const [typed, setTyped] = useState("");
  const [done, setDone] = useState(false);
  const [refused, setRefused] = useState(false);
  const h = useLoad(async () => {
    const x = await api.getConnectionConfirmation(id);
    // Decoded and checked here, from the statement's bytes: a mismatch throws, and nothing is offered to sign.
    const { statement, code } = await connstatement.checkHandOffStatement(x.statement, webauthn.challengeOf(x.public_key), new Date());
    return { x, statement, code };
  }, [api, id]);
  const codeOK = !!h.data && connstatement.sameCheckCode(typed, h.data.code);
  const codeWrong = typed.replace(/[\s-]/g, "").length >= 6 && !codeOK;
  const confirm = useAction(async () => {
    const d = h.data!;
    const cred = await ceremonies.get(webauthn.requestOptions(d.x.public_key));
    await api.completeConnectionConfirmation(id, { credential: webauthn.assertionJSON(cred) });
    setDone(true);
  });
  const mismatch = h.error instanceof connstatement.ChallengeMismatchError || h.error instanceof connstatement.ConnectionStatementError;
  return (
    <Page title="Confirm a connection" description="A command in your terminal asks you to confirm a new connection with your passkey. Confirm only one you just asked for yourself.">
      {h.loading && !h.data ? <Loading what="the connection" /> : null}
      {h.error instanceof ApiError && h.error.status === 404 ? (
        <Alert variant="warning" data-testid="confirm-connection-missing">
          There is nothing to confirm here: it was confirmed already, it expired, or another user's command opened it. Run the command again for a new link.
        </Alert>
      ) : mismatch ? (
        <Alert variant="destructive" data-testid="confirm-connection-mismatch">
          This confirmation can't be shown safely: {h.error instanceof Error ? h.error.message : "the statement doesn't decode"}. Don&apos;t confirm it; run the command again.
        </Alert>
      ) : (
        <ErrorAlert error={h.error} />
      )}
      {h.data ? (
        <Card data-testid="confirm-connection">
          <CardHeader>
            <CardTitle>
              New connection <PlainText text={h.data.statement.label} max={64} />
            </CardTitle>
            <CardDescription>
              Asked by <PlainText text={h.data.x.requested_by.principal} mono /> ({requesterLabel(h.data.x.requested_by)}) · expires {relative(h.data.x.expires_at)}. Once
              confirmed, the broker sends this connection's credential to the hosts below and nowhere else.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-sm">
            {h.data.x.requested_by.via !== "cli" ? (
              <Alert variant="warning" data-testid="confirm-connection-requester">
                This request didn&apos;t come from the CLI; don&apos;t confirm unless you know where it came from.
              </Alert>
            ) : null}
            <StatementDetails st={h.data.statement} broker={h.data.statement.brk} />
            <Field label="Check code from your terminal" htmlFor="check-code" hint="The command printed it beside the connection, as XXX-XXX. A link without your own terminal's code isn't yours to confirm.">
              <Input
                id="check-code"
                value={typed}
                onChange={(e) => setTyped(e.target.value)}
                maxLength={9}
                autoComplete="off"
                spellCheck={false}
                className="font-mono uppercase"
                aria-invalid={codeWrong}
                aria-describedby={codeWrong ? "check-code-hint check-code-wrong" : "check-code-hint"}
                disabled={done || refused}
              />
            </Field>
            {codeWrong ? (
              <Alert variant="destructive" id="check-code-wrong" data-testid="confirm-connection-code-wrong">
                That isn&apos;t the code of this connection. Check your terminal: if it shows another connection, or none, this link isn&apos;t yours to confirm.
              </Alert>
            ) : null}
            {done ? <Alert role="status" data-testid="confirm-connection-done">Confirmed. Return to your terminal; the command creates the connection.</Alert> : null}
            {refused ? (
              <Alert data-testid="confirm-connection-refused">
                Nothing was confirmed. The request stays open until it expires {relative(h.data.x.expires_at)}, and the command then fails. If you didn&apos;t run it, a
                device signed in as you may be misused: run <code>kelso logout</code> on it, or tell your administrator.
              </Alert>
            ) : null}
            <ErrorAlert error={confirm.error} />
          </CardContent>
          <CardFooter className="flex gap-2">
            <Button onClick={() => void confirm.run()} disabled={!codeOK || done || refused || confirm.busy}>
              {confirm.busy ? "Waiting for your passkey…" : "Confirm with passkey"}
            </Button>
            <Button variant="outline" onClick={() => setRefused(true)} disabled={done || refused || confirm.busy}>
              I didn&apos;t ask for this
            </Button>
          </CardFooter>
        </Card>
      ) : null}
    </Page>
  );
}
