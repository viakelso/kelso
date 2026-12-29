import { describe, expect, it } from "vitest";

import { auditFilterOf, auditListQuery, auditQueryOf, auditRangeError, noAuditFilter } from "./audit-filter";

describe("audit filters", () => {
  it("reads only well-formed filters from the query", () => {
    const f = auditFilterOf(new URLSearchParams("kind=approval&since=2026-12-01&until=12/02/2026"));
    expect(f).toEqual({ kind: "approval", connection: "", since: "2026-12-01", until: "" });
    expect(auditFilterOf(new URLSearchParams("kind=nope&since=yesterday"))).toEqual(noAuditFilter);
    expect(auditFilterOf(new URLSearchParams(auditQueryOf(f)))).toEqual(f);
    expect(auditQueryOf(noAuditFilter)).toBe("");
  });
  it("keeps a well-formed connection id and passes it to the list", () => {
    const f = auditFilterOf(new URLSearchParams("connection=con_bbbbbbbbbbbbbbbbbbbbbbbbbb"));
    expect(f.connection).toBe("con_bbbbbbbbbbbbbbbbbbbbbbbbbb");
    expect(auditQueryOf(f)).toBe("connection=con_bbbbbbbbbbbbbbbbbbbbbbbbbb");
    expect(auditListQuery(f)).toEqual({ connection: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb" });
    for (const bad of ["github@work", "con_", "con_A'B", "apr_bbbbbbbb"]) expect(auditFilterOf(new URLSearchParams({ connection: bad })).connection).toBe("");
  });
  it("turns local days into a half-open range, the To day included", () => {
    const q = auditListQuery({ ...noAuditFilter, since: "2026-12-01", until: "2026-12-02" });
    expect(Date.parse(q.until!) - Date.parse(q.since!)).toBe(2 * 24 * 3600_000);
    expect(new Date(q.since!).getHours()).toBe(0);
    expect("kind" in q).toBe(false);
    expect(auditListQuery(noAuditFilter)).toEqual({});
    expect(auditListQuery({ ...noAuditFilter, kind: "admin", until: "2026-12-01" })).toEqual({ kind: "admin", until: new Date("2026-12-02T00:00:00").toISOString() });
  });
  it("refuses a From day after the To day, not the same day", () => {
    expect(auditRangeError({ ...noAuditFilter, since: "2026-12-02", until: "2026-12-01" })).toBe("From is after To.");
    expect(auditRangeError({ ...noAuditFilter, since: "2026-12-01", until: "2026-12-01" })).toBeUndefined();
    expect(auditRangeError({ ...noAuditFilter, since: "2026-12-01", until: "" })).toBeUndefined();
  });
});
