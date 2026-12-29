// The file block of a held download's or upload's approval card (25 Approvals). The file name is the preview's
// text (masked and display-escaped by the gateway, rendered by ApprovalPreview); this card adds what the
// metadata step saw: the declared type, the exact size, the class, and how it will be delivered. A binary file is
// not screened by kelso, and an approval covers at most three transfers of this one file (n = 3), so both are said.

import type { Schemas } from "@kelso/sdk-ts";

import { PlainText } from "../security/plain-text";
import { Badge } from "./feedback";

type Approval = Schemas["Approval"];

/** N is the number of file steps one approval of a download covers (the statement's n). */
const N = 3;

const units = ["bytes", "KiB", "MiB", "GiB"] as const;

/** fileSize renders an exact byte count with a binary unit, keeping the exact count when it is rounded. */
export function fileSize(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "unknown";
  let v = n;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  if (u === 0) return `${n} ${n === 1 ? "byte" : "bytes"}`;
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[u]} (${n.toLocaleString("en")} bytes)`;
}

const deliverText: Record<string, string> = {
  metadata: "metadata only",
  inline: "inline, in the result",
  handle: "through a one-time download link",
};

const unscannedText: Record<string, string> = {
  size: "Too large to scan: kelso did not look for secrets or personal data in it.",
  binary: "Binary content: kelso did not look for secrets or personal data in it.",
};

/**
 * UploadCard is the file block of a held upload: the staged file's facts, computed by kelso from the
 * staged bytes. The name is the client's (display-escaped by the gateway). The full SHA-256 is shown because the
 * approval pins it: bytes changed after the approval are refused.
 */
function UploadCard({ approval, f }: { approval: Approval; f: NonNullable<Approval["file"]> }) {
  const binary = f.class !== "text";
  const findings = f.findings ?? [];
  const mismatch = f.type && f.sniffed_type && f.type !== f.sniffed_type;
  return (
    <section aria-labelledby={`file-${approval.id}`} className="rounded-lg border p-3" data-testid="file-card">
      <h3 id={`file-${approval.id}`} className="mb-2 flex flex-wrap items-center gap-2 text-sm font-semibold">
        File to upload
        <Badge variant={binary ? "warning" : "secondary"}>{binary ? "binary" : "text"}</Badge>
        {findings.length > 0 ? <Badge variant="destructive">{findings.length === 1 ? "1 finding" : `${findings.length} findings`}</Badge> : null}
      </h3>
      <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-sm">
        <dt className="text-muted-foreground">Name</dt>
        <dd className="min-w-0 break-all">{f.name ? <PlainText text={f.name} mono /> : "unnamed"}</dd>
        <dt className="text-muted-foreground">Size</dt>
        <dd>{f.size !== undefined ? fileSize(f.size) : "unknown"}</dd>
        <dt className="text-muted-foreground">Detected type</dt>
        <dd className="min-w-0">{f.sniffed_type ? <PlainText text={f.sniffed_type} mono /> : "unknown"}</dd>
        <dt className="text-muted-foreground">Declared type</dt>
        <dd className="min-w-0">{f.type ? <PlainText text={f.type} mono /> : "not declared"}</dd>
        <dt className="text-muted-foreground">SHA-256</dt>
        <dd className="min-w-0 break-all font-mono text-xs" data-testid="file-sha256">{f.sha256 ?? "unknown"}</dd>
        {f.stage ? (
          <>
            <dt className="text-muted-foreground">Stage</dt>
            <dd className="min-w-0 break-all font-mono text-xs">{f.stage}</dd>
          </>
        ) : null}
      </dl>
      {findings.length > 0 ? (
        <div className="mt-2 text-sm">
          <p className="font-medium">Found in the file</p>
          <ul className="list-disc ps-5" data-testid="file-findings">
            {findings.map((x, i) => (
              <li key={i}>
                <PlainText text={x} />
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {f.preview ? (
        <div className="mt-2 text-sm">
          <p className="font-medium">Preview</p>
          <div className="max-h-48 overflow-auto rounded bg-muted p-2 text-xs" data-testid="file-preview">
            <PlainText text={f.preview} multiline mono />
          </div>
        </div>
      ) : null}
      <ul className="mt-2 list-disc ps-5 text-sm text-muted-foreground">
        {f.unscanned ? <li>{unscannedText[f.unscanned] ?? "Not scanned."}</li> : null}
        {mismatch ? <li>The declared type differs from what the bytes look like; kelso sends the detected type.</li> : null}
        <li>The approval pins this exact file: if its bytes change, the upload is refused.</li>
      </ul>
    </section>
  );
}

/** FileCard shows a download's or an upload's file block; it renders nothing for any other approval. */
export function FileCard({ approval }: { approval: Approval }) {
  const f = approval.file;
  if (!f) return null;
  if (f.direction === "upload") return <UploadCard approval={approval} f={f} />;
  const binary = f.class !== "text";
  return (
    <section aria-labelledby={`file-${approval.id}`} className="rounded-lg border p-3" data-testid="file-card">
      <h3 id={`file-${approval.id}`} className="mb-2 flex flex-wrap items-center gap-2 text-sm font-semibold">
        File
        <Badge variant={binary ? "warning" : "secondary"}>{binary ? "binary" : "text"}</Badge>
      </h3>
      <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-sm">
        <dt className="text-muted-foreground">Type</dt>
        <dd className="min-w-0">{f.type ? <PlainText text={f.type} mono /> : "not declared"}</dd>
        <dt className="text-muted-foreground">Size</dt>
        <dd>{f.size !== undefined ? fileSize(f.size) : "unknown"}</dd>
        <dt className="text-muted-foreground">Delivery</dt>
        <dd>{f.deliver ? (deliverText[f.deliver] ?? f.deliver) : "unknown"}</dd>
      </dl>
      <ul className="mt-2 list-disc ps-5 text-sm text-muted-foreground">
        {binary ? <li>Binary content is not screened by kelso: treat it as untrusted.</li> : null}
        <li>This approval covers up to {N} transfers of this file only.</li>
      </ul>
    </section>
  );
}
