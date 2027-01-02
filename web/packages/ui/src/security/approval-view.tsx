// The approval page renders the approval statement the passkey signs (22 Screens, 08 Approvals), decoded by the page
// itself from the exact bytes whose challenge it checked (sdk statement.checkStatement), next to the gateway's masked,
// display-escaped preview. Statement values are raw: the page escapes them as the gateway does (sdk display), so both
// render alike and the targets can be compared with the approval's display-escaped bind. Nothing is a link.

import { answerBind, b64url, display, type Schemas, type statement } from "@kelso/sdk-ts";
import type { ReactNode } from "react";

import { Badge } from "../components/feedback";
import { PlainText } from "./plain-text";

type Approval = Schemas["Approval"];
type Statement = statement.Statement;

/** inconsistencies lists where a statement disagrees with the approval it is meant to sign. Approve stays disabled
 * while the list is non-empty. */
export function inconsistencies(a: Approval, s: Statement): string[] {
  const out: string[] = [];
  if (s.aid !== a.id) out.push("the statement names another approval");
  if (s.con !== a.target) out.push("the statement names another connection");
  const op = s.op.split("@")[0];
  if (op !== a.op.split("@")[0]) out.push("the statement names another operation");
  const want = [...a.effects].sort().join(",");
  if ([...s.eff].sort().join(",") !== want) out.push("the statement lists other effects");
  // The approval's bind is display-escaped (keys and values, EscapeLine); the statement's is raw.
  const shown = a.bind ?? {};
  const service = a.kind === "service";
  if ((s.dec === "answer") !== service) out.push(service ? "the statement is an approval, not an answer to the service" : "the statement is an answer to a service, not an approval");
  // The names of the chosen answers are the statement's own; checkServiceStatement compares them with the choice.
  const signed = Object.entries(s.bind).filter(([k]) => !service || !k.startsWith(answerBind)).map(([k, v]) => [display.escapeLine(k).text, display.escapeLine(v).text] as const);
  if (signed.length !== Object.keys(shown).length || signed.some(([k, v]) => !Object.hasOwn(shown, k) || shown[k] !== v)) {
    out.push("the statement binds other targets");
  }
  return out;
}

const short = (b: Uint8Array) => b64url.encode(b).slice(0, 16) + "…";

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-1 gap-0.5 border-b py-2 last:border-b-0 sm:grid-cols-[10rem_1fr] sm:gap-3">
      <dt className="text-xs font-medium tracking-wide text-muted-foreground uppercase">{label}</dt>
      <dd className="min-w-0 text-sm">{children}</dd>
    </div>
  );
}

const effectStyle: Record<string, "destructive" | "warning" | "secondary"> = {
  destructive: "destructive",
  irreversible: "destructive",
  money: "destructive",
  security: "warning",
  outward: "warning",
  cost: "warning",
};

/** ChosenAnswer is one answer as its statement and record name it ("choice 2"), with the service's own words for it
 * where this person may see the question. */
export function ChosenAnswer({ answer, form }: { answer: string; form?: Schemas["ServiceQuestionView"]["questions"][number] }) {
  const n = /^choice ([1-9]\d*)$/.exec(answer)?.[1];
  const label = n ? form?.choices[Number(n) - 1]?.label : undefined;
  if (answer === "decline") return <>decline</>;
  if (answer === "accept") return <>accept</>;
  if (!n) return <PlainText text={answer} />;
  return label === undefined ? <>choice {n}</> : <>{n}. “<PlainText escaped={label} max={200} />”</>;
}

/** StatementFields shows every field of one decoded statement. */
export function StatementFields({ s, approval, now }: { s: Statement; approval?: Approval; now: number }) {
  const left = Math.max(0, s.exp - Math.floor(now / 1000));
  const answers = s.dec === "answer" ? Object.entries(s.bind).filter(([k]) => k.startsWith(answerBind)) : [];
  const targets = Object.entries(s.bind).filter((t) => !answers.some(([k]) => k === t[0]));
  return (
    <dl data-testid="statement-fields">
      {answers.length ? (
        <Row label={answers.length > 1 ? "Your answers" : "Your answer"}>
          <ul className="font-medium">
            {answers.map(([k, v]) => (
              <li key={k}>
                <ChosenAnswer answer={v} form={approval?.service_question?.questions[Number(k.slice(answerBind.length)) - 1]} />
              </li>
            ))}
          </ul>
        </Row>
      ) : null}
      <Row label="Operation">
        <PlainText text={s.op} mono />
      </Row>
      <Row label="Effects">
        <span className="flex flex-wrap gap-1">
          {s.eff.length ? s.eff.map((e) => <Badge key={e} variant={effectStyle[e] ?? "secondary"}>{e}</Badge>) : <span className="text-muted-foreground">none declared</span>}
        </span>
      </Row>
      <Row label="Connection">
        {approval?.connection_label ? (
          <>
            <PlainText text={approval.connection_label} /> <PlainText text={`(${s.con})`} mono className="text-xs text-muted-foreground" />
          </>
        ) : (
          <PlainText text={s.con} mono />
        )}
      </Row>
      <Row label="Targets">
        {targets.length ? (
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
            {targets.map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="font-mono text-xs text-muted-foreground">
                  <PlainText text={k} />
                </dt>
                <dd className="font-mono font-medium">
                  <PlainText text={v} />
                </dd>
              </div>
            ))}
          </dl>
        ) : (
          <span className="text-muted-foreground">none bound (this operation names no target fields; the summary describes the request)</span>
        )}
      </Row>
      {s.bh && Object.keys(s.bh).length ? (
        <Row label="Body fields bound">
          <ul className="font-mono text-xs">
            {Object.entries(s.bh).map(([k, v]) => (
              <li key={k}>
                <PlainText text={k} /> = sha256:{short(v)}
              </li>
            ))}
          </ul>
        </Row>
      ) : null}
      <Row label="Requested by">
        <PlainText text={s.root} mono />
      </Row>
      <Row label="Runs at broker">
        <PlainText text={s.brk} mono />
      </Row>
      <Row label="Requests allowed">{s.n === 1 ? "one request" : `${s.n} requests`}</Row>
      {s.floor ? (
        <Row label="Floor action">
          <Badge variant="destructive">floor</Badge> <span className="text-muted-foreground">a safety floor applies to this action</span>
        </Row>
      ) : null}
      <Row label="Hashes">
        <span className="font-mono text-xs">
          descriptor {short(s.dh)}
          {s.rh ? ` · request ${short(s.rh)}` : ""}
        </span>
      </Row>
      <Row label="Signature valid for">{left > 0 ? `${Math.floor(left / 60)} min ${left % 60} s` : "expired"}</Row>
    </dl>
  );
}

/** WithheldNote says that kept content isn't shown, why, and who can change it. */
export function WithheldNote({ withheld }: { withheld: NonNullable<Approval["withheld"]> }) {
  return (
    <div className="rounded-md bg-warning p-2 text-sm text-warning-foreground" data-testid="withheld">
      <p className="font-medium">The content is withheld.</p>
      <p>
        <PlainText escaped={withheld.detail} />
      </p>
    </div>
  );
}

/** ApprovalPreview shows the gateway's masked, display-escaped preview and context. */
export function ApprovalPreview({ approval }: { approval: Approval }) {
  const p = approval.preview;
  return (
    <div className="flex flex-col gap-3" data-testid="approval-preview">
      <p className="text-base font-medium">
        <PlainText escaped={approval.summary} />
      </p>
      {approval.withheld ? <WithheldNote withheld={approval.withheld} /> : null}
      {p?.before !== undefined || p?.after !== undefined ? (
        <div className="grid gap-2 sm:grid-cols-2">
          {p?.before !== undefined ? (
            <figure className="min-w-0">
              <figcaption className="text-xs font-medium text-muted-foreground">Before</figcaption>
              <PlainText escaped={p.before} multiline mono className="max-h-80 overflow-auto rounded-md border bg-muted/40 p-2 text-xs" />
            </figure>
          ) : null}
          {p?.after !== undefined ? (
            <figure className="min-w-0">
              <figcaption className="text-xs font-medium text-muted-foreground">After</figcaption>
              <PlainText escaped={p.after} multiline mono className="max-h-80 overflow-auto rounded-md border bg-muted/40 p-2 text-xs" />
            </figure>
          ) : null}
        </div>
      ) : null}
      {p?.text !== undefined ? <PlainText escaped={p.text} multiline className="max-h-80 overflow-auto rounded-md border bg-muted/40 p-2 text-sm" /> : null}
      {p?.risk_notes?.length ? (
        <ul className="list-disc ps-5 text-sm">
          {p.risk_notes.map((n, i) => (
            <li key={i}>
              <PlainText escaped={n} />
            </li>
          ))}
        </ul>
      ) : null}
      {approval.context?.escapes?.length ? (
        <div className="rounded-md bg-warning p-2 text-sm text-warning-foreground">
          <p className="font-medium">Characters were escaped in this preview:</p>
          <ul className="list-disc ps-5">
            {approval.context.escapes.map((n, i) => (
              <li key={i}>
                <PlainText escaped={n} />
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {approval.context?.taint && approval.context.taint !== "none" ? (
        <p className="text-sm">
          <Badge variant="warning">session taint: {approval.context.taint}</Badge>
        </p>
      ) : null}
    </div>
  );
}
