import fc from "fast-check";
import { describe, expect, it, vi } from "vitest";

import { generateClientKey } from "../../src/app/assertion";
import { memoryKeyStore } from "../../src/app/keystore";
import { AppClient, memoryTokenStore } from "../../src/app/oauth";
import { ApiError } from "../../src/client";
import { SeenEvents, SSEParser, StreamReplacedError, Subscription, type Delivery } from "../../src/app/subscription";

describe("the SSE parser", () => {
  it("parses ids, events, multi-line data, CRLF and comments", () => {
    const p = new SSEParser();
    const msgs = p.pushText(": heartbeat\r\n\r\nid: cur_1\r\ndata: {\"a\":\ndata: 1}\r\n\r\nevent: replaced\ndata:\n\n");
    expect(msgs).toEqual([
      { id: "cur_1", event: "", data: '{"a":\n1}' },
      { id: "cur_1", event: "replaced", data: "" },
    ]);
  });

  it("gives the same messages however the bytes are split", () => {
    const stream = "id: cur_a\ndata: {\"id\":\"evt_1\"}\n\n: ping\n\nid: cur_b\r\ndata: x\r\n\r\nid: cur_c\rdata: y\r\rid: cur_d\ndata: z\r\n\nid: cur_e\ndata: w\n\n";
    const whole = new SSEParser().pushText(stream);
    expect(whole.map((m) => m.id)).toEqual(["cur_a", "cur_b", "cur_c", "cur_d", "cur_e"]);
    const bytes = new TextEncoder().encode(stream);
    fc.assert(
      fc.property(fc.array(fc.integer({ min: 0, max: bytes.length }), { maxLength: 12 }), (cuts) => {
        const p = new SSEParser();
        const points = [...new Set(cuts)].sort((a, b) => a - b);
        const got = [];
        let last = 0;
        for (const c of [...points, bytes.length]) {
          got.push(...p.push(bytes.slice(last, c)));
          last = c;
        }
        expect(got).toEqual(whole);
      }),
    );
  });

  it("a CRLF split across chunks, then an LF, ends the event (no merge with the next)", () => {
    const p = new SSEParser();
    const got = [
      ...p.pushText('id: cur_1\ndata: {"id":"a"}\r'),
      ...p.pushText("\n"),
      ...p.pushText("\n"),
      ...p.pushText('event: event\nid: cur_2\ndata: {"id":"b"}\n\n'),
    ];
    expect(got).toEqual([
      { id: "cur_1", event: "", data: '{"id":"a"}' },
      { id: "cur_2", event: "event", data: '{"id":"b"}' },
    ]);
  });

  it("refuses an event over the size limit, also when it never ends a line", () => {
    expect(() => new SSEParser(64).pushText(`data: ${"x".repeat(100)}\n\n`)).toThrow(/too large/);
    expect(() => new SSEParser(64).pushText("x".repeat(100))).toThrow(/too large/);
    const p = new SSEParser(64);
    expect(() => {
      for (let i = 0; i < 20; i++) p.pushText("data: 12345\n");
    }).toThrow(/too large/);
  });

  it("never throws anything but its own errors on arbitrary input", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 512 }), (b) => {
        try {
          new SSEParser(256).push(b);
        } catch (e) {
          expect(String(e)).toMatch(/sse: event too large/);
        }
      }),
    );
  });
});

describe("SeenEvents", () => {
  it("forgets the oldest beyond its size", () => {
    const s = new SeenEvents(2);
    s.mark("a");
    s.mark("b");
    s.mark("c");
    expect([s.has("a"), s.has("b"), s.has("c")]).toEqual([false, true, true]);
  });
});

/** A gateway's subscription routes in memory: pulls deliver the oldest unacked, acks are cumulative. */
async function fakeGateway() {
  const events = Array.from({ length: 5 }, (_, i) => ({ id: `evt_${i}`, type: "service.issue.updated", time: "2026-01-01T00:00:00Z" }));
  const st = {
    acked: -1,
    acks: [] as string[],
    pulls: 0,
    streams: [] as string[],
    end: "replaced" as "replaced" | "error" | "live" | "closed",
    hold: 0, // ms a stream that ends with 401 stays open first
    refuse: 0, // streams that end with 401 while open; further ones are refused with it
    current: undefined as undefined | (() => void),
    opened: [] as number[], // when each pull or stream was requested (performance.now)
    onOpen: undefined as undefined | (() => void),
  };
  const opened = () => {
    st.opened.push(performance.now());
    st.onOpen?.();
  };
  const json = (status: number, body: unknown) => new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const fetchFn: typeof fetch = (input, init) => {
    const u = new URL(input instanceof Request ? input.url : input.toString());
    if (u.pathname.endsWith("/events")) {
      st.pulls++;
      opened();
      const limit = Number(u.searchParams.get("limit") ?? 100);
      const page = events.slice(st.acked + 1, st.acked + 1 + limit);
      const last = st.acked + page.length;
      return Promise.resolve(json(200, { events: page, more: last < events.length - 1, ...(page.length ? { cursor: `cur_${last}` } : {}) }));
    }
    if (u.pathname.endsWith("/ack")) {
      const c = (JSON.parse(init!.body as string) as { cursor: string }).cursor;
      st.acks.push(c);
      st.acked = Math.max(st.acked, Number(c.slice(4)));
      return Promise.resolve(json(204, undefined));
    }
    if (u.pathname.endsWith("/stream")) {
      st.streams.push(new Headers(init?.headers).get("Last-Event-ID") ?? "");
      opened();
      if (st.refuse > 0) {
        const problem = { code: "unauthenticated", title: "Unauthenticated", status: 401 };
        if (st.streams.length > st.refuse) return Promise.resolve(json(401, problem));
        const held = new ReadableStream<Uint8Array>({
          async start(c) {
            if (st.hold > 0) await new Promise((r) => setTimeout(r, st.hold));
            c.enqueue(new TextEncoder().encode(`event: error\ndata: ${JSON.stringify(problem)}\n\n`));
            c.close();
          },
        });
        return Promise.resolve(new Response(held, { status: 200, headers: { "Content-Type": "text/event-stream" } }));
      }
      const frames = [": stream\nretry: 3000\n\n", ": heartbeat\n\n", 'event: other\ndata: {"id":"evt_x"}\n\n'];
      for (let i = st.acked + 1; i < events.length; i++) frames.push(`id: cur_${i}\nevent: event\ndata: ${JSON.stringify(events[i])}\n\n`);
      const sse = { status: 200, headers: { "Content-Type": "text/event-stream" } };
      if (st.end === "live") {
        // As the gateway: the stream stays open, and a newer stream on the subscription replaces it.
        st.current?.();
        const enc = new TextEncoder();
        return Promise.resolve(
          new Response(
            new ReadableStream<Uint8Array>({
              start(c) {
                c.enqueue(enc.encode(frames.join("")));
                const end = () => {
                  try {
                    c.enqueue(enc.encode("event: replaced\ndata: {}\n\n"));
                    c.close();
                  } catch {
                    // already cancelled
                  }
                };
                st.current = end;
                init?.signal?.addEventListener("abort", () => {
                  if (st.current === end) st.current = undefined;
                  try {
                    c.close();
                  } catch {
                    // already closed
                  }
                });
              },
            }),
            sse,
          ),
        );
      }
      if (st.end !== "closed") frames.push(st.end === "error" ? 'event: error\ndata: {"code":"not_found","title":"Not found","status":404}\n\n' : "event: replaced\ndata: {}\n\n");
      return Promise.resolve(new Response(frames.join(""), sse));
    }
    return Promise.resolve(json(404, { code: "not_found" }));
  };
  const tokens = memoryTokenStore();
  await tokens.save({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 3_600_000 });
  const app = new AppClient({ issuer: "https://kelso.test", clientId: "app_t", redirectUri: "https://a/cb", clientKey: (await generateClientKey()).key, dpopKey: await memoryKeyStore().loadOrCreate(), fetch: fetchFn, tokens });
  return { sub: new Subscription(app, "sub_abc"), st, events };
}

describe("the consumer", () => {
  it("acks a batch only after the handler finished, and a failed batch comes again", async () => {
    const { sub, st } = await fakeGateway();
    const ac = new AbortController();
    const seen: string[] = [];
    let fail = 1;
    const errors: unknown[] = [];
    await sub.consume(
      (batch: Delivery[]) => {
        if (fail-- > 0) throw new Error("handler down");
        seen.push(...batch.map((d) => d.event.id));
        if (seen.length >= 5) ac.abort();
      },
      { limit: 2, wait: 0, signal: ac.signal, minBackoff: 1, onError: (e) => errors.push(e) },
    );
    expect(seen).toEqual(["evt_0", "evt_1", "evt_2", "evt_3", "evt_4"]);
    expect(st.acks).toEqual(["cur_1", "cur_3", "cur_4"]);
    expect(errors).toHaveLength(1);
  });

  it("skips redelivered event ids it handled before an ack was lost", async () => {
    const { sub, st } = await fakeGateway();
    const seen = new SeenEvents();
    seen.mark("evt_0");
    seen.mark("evt_1");
    const got: string[] = [];
    const ac = new AbortController();
    await sub.consume(
      (b) => {
        got.push(...b.map((d) => d.event.id));
        ac.abort();
      },
      { limit: 3, wait: 0, signal: ac.signal, dedupe: seen },
    );
    expect(got).toEqual(["evt_2"]);
    expect(st.acks).toEqual(["cur_2"]);
  });

  it("streams the event frames only, and ends on replaced", async () => {
    const { sub } = await fakeGateway();
    const got: Delivery[] = [];
    const it = sub.stream();
    let r = await it.next();
    while (!r.done) {
      got.push(r.value);
      r = await it.next();
    }
    expect(r.value).toBe("replaced");
    expect(got.map((d) => [d.event.id, d.cursor])).toEqual([0, 1, 2, 3, 4].map((i) => [`evt_${i}`, `cur_${i}`]));
  });

  it("an error frame ends the stream with the problem", async () => {
    const { sub, st } = await fakeGateway();
    st.end = "error";
    const err = await (async () => {
      for await (const d of sub.stream()) void d;
    })().catch((e: unknown) => e as ApiError);
    expect(err).toBeInstanceOf(ApiError);
    expect(err!.code).toBe("not_found");
    expect(err!.status).toBe(404);
  });

  it("over SSE acks every handled event, also when the handler stops the consumer, and resumes after the ack", async () => {
    const { sub, st } = await fakeGateway();
    const got: string[] = [];
    let ac = new AbortController();
    await sub.consume(
      (b) => {
        got.push(...b.map((d) => d.event.id));
        if (got.length === 2) ac.abort();
      },
      { mode: "sse", signal: ac.signal, minBackoff: 1 },
    );
    expect(got).toEqual(["evt_0", "evt_1"]);
    expect(st.acks).toEqual(["cur_0", "cur_1"]);
    ac = new AbortController();
    await sub.consume(
      (b) => {
        got.push(...b.map((d) => d.event.id));
        if (got.length === 5) ac.abort();
      },
      { mode: "sse", signal: ac.signal, resumeAfter: "cur_1", minBackoff: 1 },
    );
    expect(got).toEqual(["evt_0", "evt_1", "evt_2", "evt_3", "evt_4"]);
    expect(st.streams).toEqual(["", "cur_1"]);
  });

  it("over SSE, a consumer whose stream another replaced stops with StreamReplacedError instead of taking it back", async () => {
    const { sub, st } = await fakeGateway();
    st.end = "live";
    const a: string[] = [];
    const b: string[] = [];
    const first = sub.consume((x) => void a.push(...x.map((d) => d.event.id)), { mode: "sse", minBackoff: 1 });
    // The first consumer has all five events and acked them before the second takes the stream over: wait for that,
    // not for a fixed time, which a loaded machine outruns.
    await vi.waitFor(
      () => {
        expect(a).toHaveLength(5);
        expect(st.acked).toBe(4);
      },
      { timeout: 10_000, interval: 5 },
    );
    const ac = new AbortController();
    const second = sub.consume((x) => void b.push(...x.map((d) => d.event.id)), { mode: "sse", signal: ac.signal, minBackoff: 1 });
    await expect(first).rejects.toBeInstanceOf(StreamReplacedError);
    await new Promise((r) => setTimeout(r, 50));
    expect(st.streams).toHaveLength(2); // no ping-pong: the replaced consumer didn't reconnect
    ac.abort();
    await second;
    expect(b).toEqual([]); // everything was acked by the first
  });

  // Backoff is checked by the gaps between requests, not by counting them in a time window: a consumer that retries
  // in a loop requests again at once, and a loaded machine only makes the gaps longer.
  const backoffGaps = (opened: number[]) => opened.slice(1).map((t, i) => t - opened[i]!);
  // setTimeout may fire up to a millisecond early (its clock rounds); the gaps are at least the backoff less that.
  const atLeast = (want: number[]) => (gaps: number[]) => gaps.forEach((g, i) => expect(g, `gap ${i + 1}`).toBeGreaterThanOrEqual(want[i]! - 2));

  it("over SSE, a stream the server closes without events is reopened after a backoff, not in a loop", async () => {
    const { sub, st } = await fakeGateway();
    st.end = "closed";
    st.acked = 4; // nothing left to deliver
    const ac = new AbortController();
    st.onOpen = () => st.streams.length === 4 && ac.abort();
    await sub.consume(() => undefined, { mode: "sse", signal: ac.signal, minBackoff: 20, maxBackoff: 40 });
    expect(st.streams).toHaveLength(4);
    atLeast([20, 40, 40])(backoffGaps(st.opened)); // doubled, up to maxBackoff
  });

  it("over SSE, a stream whose access ended is opened again, and a refusal to open it ends the consumer", async () => {
    const { sub, st } = await fakeGateway();
    st.refuse = 2;
    const err = await sub.consume(() => undefined, { mode: "sse", minBackoff: 1, maxBackoff: 1 }).catch((e: unknown) => e as ApiError);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(401);
    expect(st.streams.length).toBeGreaterThan(2);
  });

  it("over SSE, streams that held before they ended don't grow the backoff", async () => {
    const { sub, st } = await fakeGateway();
    st.refuse = 5;
    st.hold = 25;
    const waits = vi.spyOn(globalThis, "setTimeout");
    try {
      await sub.consume(() => undefined, { mode: "sse", minBackoff: 5, maxBackoff: 20 }).catch(() => undefined);
      const ms = waits.mock.calls.map((c) => c[1]).filter((d) => d === 5 || d === 10 || d === 20);
      expect(ms).toEqual([5, 5, 5, 5, 5]);
    } finally {
      waits.mockRestore();
    }
  });

  it("a long-poll without a hold backs off on an empty subscription", async () => {
    const { sub, st } = await fakeGateway();
    st.acked = 4;
    const ac = new AbortController();
    st.onOpen = () => st.pulls === 4 && ac.abort();
    await sub.consume(() => undefined, { wait: 0, signal: ac.signal, minBackoff: 20, maxBackoff: 40 });
    expect(st.pulls).toBe(4);
    atLeast([20, 40, 40])(backoffGaps(st.opened));
  });

  it("refuses options outside the documented ranges", async () => {
    const { sub } = await fakeGateway();
    for (const o of [{ limit: 0 }, { limit: 501 }, { limit: 1.5 }, { wait: -1 }, { wait: 61 }, { minBackoff: 0 }, { minBackoff: 10, maxBackoff: 5 }]) {
      await expect(sub.consume(() => undefined, o)).rejects.toBeInstanceOf(RangeError);
    }
  });

  it("refuses a subscription id that is not one", async () => {
    const { sub } = await fakeGateway();
    expect(() => new Subscription((sub as unknown as { app: AppClient }).app, "../admin")).toThrow(/subscription id/);
  });
});
