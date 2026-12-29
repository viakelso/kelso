import type { Schemas } from "@kelso/sdk-ts";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { FileCard, fileSize } from "../src/components/file-card";

const approval = (file?: Schemas["ApprovalFile"]) => ({ id: "apr_1", file }) as unknown as Schemas["Approval"];

describe("FileCard", () => {
  it("renders nothing without a file", () => {
    const { container } = render(<FileCard approval={approval()} />);
    expect(container.textContent).toBe("");
  });
  it("shows the type, the exact size, the class and the transfer count", () => {
    render(<FileCard approval={approval({ deliver: "handle", class: "binary", type: "application/pdf", size: 6 * 1024 * 1024 })} />);
    const card = screen.getByTestId("file-card");
    expect(card.textContent).toContain("application/pdf");
    expect(card.textContent).toContain("6.0 MiB (6,291,456 bytes)");
    expect(card.textContent).toContain("binary");
    expect(card.textContent).toContain("not screened");
    expect(card.textContent).toContain("up to 3 transfers");
  });
  it("escapes a hostile type", () => {
    render(<FileCard approval={approval({ deliver: "inline", class: "text", type: "text/plain‮gnp.exe" })} />);
    const card = screen.getByTestId("file-card");
    expect(card.textContent).not.toContain("‮");
    expect(card.textContent).not.toContain("not screened");
  });
});

describe("FileCard for an upload", () => {
  const sha = "a".repeat(64);
  it("shows the staged file's facts and the full hash", () => {
    render(
      <FileCard
        approval={approval({
          direction: "upload",
          class: "text",
          name: "report.txt",
          size: 26,
          stage: "stg_" + "b".repeat(26),
          sha256: sha,
          type: "text/plain",
          sniffed_type: "text/plain; charset=utf-8",
          findings: ["secret: AWS access key"],
          preview: "nightly report: all green",
        })}
      />,
    );
    const card = screen.getByTestId("file-card");
    expect(card.textContent).toContain("File to upload");
    expect(card.textContent).toContain("report.txt");
    expect(card.textContent).toContain("26 bytes");
    expect(screen.getByTestId("file-sha256").textContent).toBe(sha);
    expect(screen.getByTestId("file-findings").textContent).toContain("AWS access key");
    expect(screen.getByTestId("file-preview").textContent).toContain("nightly report");
    expect(card.textContent).toContain("1 finding");
    expect(card.textContent).toContain("bytes change, the upload is refused");
    expect(card.textContent).toContain("declared type differs");
    expect(card.textContent).not.toContain("transfers");
  });
  it("says why a file was not scanned and escapes a hostile name", () => {
    render(<FileCard approval={approval({ direction: "upload", class: "binary", name: "invoice‮fdp.exe", size: 30 << 20, sha256: sha, unscanned: "size" })} />);
    const card = screen.getByTestId("file-card");
    expect(card.textContent).not.toContain("‮");
    expect(card.textContent).toContain("Too large to scan");
    expect(card.textContent).toContain("binary");
    expect(screen.queryByTestId("file-preview")).toBeNull();
  });
});

describe("fileSize", () => {
  it("keeps exact counts", () => {
    expect(fileSize(1)).toBe("1 byte");
    expect(fileSize(512)).toBe("512 bytes");
    expect(fileSize(1536)).toBe("1.5 KiB (1,536 bytes)");
    expect(fileSize(-1)).toBe("unknown");
  });
});
