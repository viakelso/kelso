// Date filters (approvals history, audit log): the page keeps local days (yyyy-mm-dd, as a date input gives them);
// the API takes the half-open range [since, until) of instants.

export const day = /^\d{4}-\d{2}-\d{2}$/;

/** dayRange turns local days into the API's range: since starts at its midnight, until is included (the range ends
 * at the next midnight). An empty day is no bound. */
export function dayRange(since: string, until: string): { since?: string; until?: string } {
  const start = (d: string) => new Date(`${d}T00:00:00`);
  const end = until ? start(until) : undefined;
  if (end) end.setDate(end.getDate() + 1);
  return { ...(since ? { since: start(since).toISOString() } : {}), ...(end ? { until: end.toISOString() } : {}) };
}
