// Consuming a subscription (23 Events and watches; 13 Subscriptions): pull with long-poll, or a server-sent event
// stream, with explicit, cumulative acks. Delivery is at least once: an event is acked only after the handler
// finished with it, so a crash between delivery and ack delivers it again; handlers are idempotent on event ids
// (SeenEvents helps). Resuming a stream is not acking: the consumer acks what it handled, then resumes after it.

import type { components } from "../gen/kelso.v1";
import type { AppClient } from "./oauth";
import { readCapped } from "./oauth";
import { ApiError } from "../client";

/** Event is a delivered event (api/schemas/event.v1.json). */
export type Event = components["schemas"]["Event"];

/** EventPage is one pull. */
export type EventPage = components["schemas"]["EventPage"];

/** Delivery is an event with the subscription cursor just after it. */
export interface Delivery {
  event: Event;
  cursor: string;
}

/** MaxSSEEvent bounds one server-sent event's size (bytes of its lines). */
export const MaxSSEEvent = 4 << 20;

/** SSEMessage is one parsed server-sent event. */
export interface SSEMessage {
  id: string;
  event: string;
  data: string;
}

/**
 * SSEParser parses text/event-stream (WHATWG HTML §9.2.6) incrementally: push chunks, take complete messages.
 * Comments (heartbeats) are skipped; an event larger than MaxSSEEvent is an error, so an endless line can't grow
 * memory without bound.
 */
export class SSEParser {
  private buf = "";
  private id = "";
  private event = "";
  private data: string[] = [];
  private size = 0;
  private started = false;
  private afterCR = false;
  private readonly decoder = new TextDecoder();

  constructor(private readonly max = MaxSSEEvent) {}

  /** push adds bytes and returns the messages they completed. */
  push(chunk: Uint8Array): SSEMessage[] {
    return this.pushText(this.decoder.decode(chunk, { stream: true }));
  }

  /** pushText adds text and returns the messages it completed. */
  pushText(text: string): SSEMessage[] {
    // A \r ends a line at once; a \n right after it (perhaps in the next chunk) is the same line end.
    // Any text at all ends the pending CR, also a lone "\n" that the strip leaves empty: a further "\n" is a line.
    const had = text !== "";
    if (this.afterCR && text.startsWith("\n")) text = text.slice(1);
    if (had) this.afterCR = false;
    this.buf += text;
    const out: SSEMessage[] = [];
    for (;;) {
      const i = this.buf.search(/\r\n|\r|\n/);
      if (i < 0) {
        if (this.size + this.buf.length > this.max) throw new Error("sse: event too large");
        return out;
      }
      let eol = this.buf.startsWith("\r\n", i) ? 2 : 1;
      if (this.buf[i] === "\r" && i === this.buf.length - 1) {
        this.afterCR = true;
        eol = 1;
      }
      const line = this.buf.slice(0, i);
      this.buf = this.buf.slice(i + eol);
      this.size += line.length + eol;
      if (this.size > this.max) throw new Error("sse: event too large");
      const m = this.line(line);
      if (m) out.push(m);
    }
  }

  private line(line: string): SSEMessage | undefined {
    if (line === "") {
      const had = this.started;
      const m: SSEMessage = { id: this.id, event: this.event, data: this.data.join("\n") };
      this.event = "";
      this.data = [];
      this.size = 0;
      this.started = false;
      return had ? m : undefined;
    }
    if (line.startsWith(":")) return undefined;
    const c = line.indexOf(":");
    const field = c < 0 ? line : line.slice(0, c);
    let value = c < 0 ? "" : line.slice(c + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    switch (field) {
      case "id":
        if (!value.includes("\0")) this.id = value;
        this.started = true;
        break;
      case "event":
        this.event = value;
        this.started = true;
        break;
      case "data":
        this.data.push(value);
        this.started = true;
        break;
      default: // retry and unknown fields are ignored
    }
    return undefined;
  }
}

/** SeenEvents remembers the last n event ids handled, for handlers that must not act twice on a redelivery. */
export class SeenEvents {
  private readonly ids = new Set<string>();
  constructor(private readonly n = 10_000) {}
  /** has reports whether id was marked. */
  has(id: string): boolean {
    return this.ids.has(id);
  }
  /** mark records id, forgetting the oldest beyond n. */
  mark(id: string): void {
    this.ids.delete(id);
    this.ids.add(id);
    while (this.ids.size > this.n) this.ids.delete(this.ids.values().next().value!);
  }
}

/** ConsumerOptions configure Subscription.consume. */
export interface ConsumerOptions {
  /** "poll" (long-poll, default) or "sse". */
  mode?: "poll" | "sse";
  /** Events per pull (an integer 1-500, default 100). */
  limit?: number;
  /** Long-poll hold in seconds (an integer 0-60, default 30); with 0, an empty pull backs off before the next. */
  wait?: number;
  signal?: AbortSignal;
  /** Skip events whose id was handled before (the at-least-once helper; default on). */
  dedupe?: SeenEvents | false;
  /**
   * Called for an error the consumer recovers from by retrying (after a backoff). A stream ends with a 401 each time its
   * access token expires, about every 10 minutes: that is no fault, and the next stream takes a new token.
   */
  onError?: (err: unknown) => void;
  /** Called after every ack with the acked cursor (an app may keep it to resume a stream after a restart). */
  onAck?: (cursor: string) => void;
  /** Resume a stream after this cursor (acked or not): Last-Event-ID. */
  resumeAfter?: string;
  /** Backoff bounds in ms (default 500 to 30000). */
  minBackoff?: number;
  maxBackoff?: number;
}

/** Handler handles a batch of deliveries; the consumer acks through the last one when it returns. */
export type Handler = (batch: Delivery[]) => Promise<void> | void;

/** ackTimeout bounds one ack (ms). */
const ackTimeout = 30_000;

function subPath(id: string): string {
  if (!/^sub_[a-z0-9]+$/.test(id)) throw new Error("kelso app: not a subscription id");
  return `/v1/subscriptions/${id}`;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(done, ms);
    function done() {
      clearTimeout(t);
      signal?.removeEventListener("abort", done);
      resolve();
    }
    signal?.addEventListener("abort", done, { once: true });
  });
}

/**
 * StreamReplacedError ends an SSE consumer whose stream a newer stream on the same subscription replaced (23
 * Server-sent events: one stream per subscription, so two readers can't ack each other's events). The consumer
 * doesn't reconnect: two consumers that did would replace each other in a loop. Run one SSE reader per
 * subscription; an app that wants to take over again decides so itself (after a delay).
 */
export class StreamReplacedError extends Error {
  constructor() {
    super("kelso app: a newer stream replaced this one");
    this.name = "StreamReplacedError";
  }
}

/**
 * AccessEndedError ends a stream whose access ended while it was open, also because its token expired. Opening another tells whether for good: that
 * request takes a new token if there is one, and is refused otherwise. So the consumer opens another.
 */
class AccessEndedError extends ApiError {}

/** isFatal says whether an error ends consumption: a refused token, a missing subscription, a bad request, a replaced stream. */
export function isFatal(err: unknown): boolean {
  if (err instanceof StreamReplacedError) return true;
  if (err instanceof ApiError) return [400, 401, 403, 404, 410].includes(err.status) && err.code !== "limit_exceeded";
  return false;
}

/** Subscription reads one subscription as the app. */
export class Subscription {
  constructor(
    private readonly app: AppClient,
    readonly id: string,
  ) {
    subPath(id);
  }

  /** poll reads events after a cursor ("" from the oldest unacked), holding up to wait seconds when there are none. */
  poll(o: { after?: string; limit?: number; wait?: number; signal?: AbortSignal } = {}): Promise<EventPage> {
    return this.app.call<EventPage>("GET", `${subPath(this.id)}/events`, {
      query: { after: o.after || undefined, limit: o.limit, wait: o.wait },
      ...(o.signal ? { signal: o.signal } : {}),
    });
  }

  /** ack acknowledges every event up to and including cursor. */
  async ack(cursor: string, signal?: AbortSignal): Promise<void> {
    await this.app.call<undefined>("POST", `${subPath(this.id)}/ack`, { body: { cursor }, ...(signal ? { signal } : {}) });
  }

  /**
   * stream opens the SSE stream and yields deliveries ("event: event" frames) until it ends ("replaced" by a newer
   * stream, or closed); "event: error" ends it with the problem as an ApiError. With
   * lastEventID it resumes after that cursor; with ackOnResume the server acks through it first.
   */
  async *stream(o: { lastEventID?: string; ackOnResume?: boolean; signal?: AbortSignal } = {}): AsyncGenerator<Delivery, "replaced" | "closed"> {
    const headers: Record<string, string> = { Accept: "text/event-stream" };
    if (o.lastEventID) headers["Last-Event-ID"] = o.lastEventID;
    const res = await this.app.fetch("GET", `${subPath(this.id)}/stream`, {
      headers,
      ...(o.ackOnResume ? { query: { ack: "on_resume" } } : {}),
      ...(o.signal ? { signal: o.signal } : {}),
    });
    if (!res.ok) {
      let problem;
      try {
        problem = JSON.parse(await readCapped(res, 1 << 16)) as components["schemas"]["Problem"];
      } catch {
        problem = undefined;
      }
      throw new ApiError(res.status, problem);
    }
    if (!/^text\/event-stream\b/.test(res.headers.get("Content-Type") ?? "") || !res.body) throw new ApiError(res.status);
    const reader = res.body.getReader();
    const parser = new SSEParser();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) return "closed";
        for (const m of parser.push(value)) {
          if (m.event === "replaced") return "replaced";
          if (m.event === "error") {
            // The stream ended with a problem (a revoked token, a deleted subscription).
            let problem: components["schemas"]["Problem"] | undefined;
            try {
              problem = JSON.parse(m.data) as components["schemas"]["Problem"];
            } catch {
              problem = undefined;
            }
            const status = typeof problem?.status === "number" ? problem.status : 500;
            throw status === 401 ? new AccessEndedError(status, problem) : new ApiError(status, problem);
          }
          if (m.event !== "event") continue;
          if (!m.id.startsWith("cur_")) throw new Error("sse: an event without a cursor");
          let ev: Event;
          try {
            ev = JSON.parse(m.data) as Event;
          } catch {
            throw new Error("sse: an event that is not JSON");
          }
          if (typeof ev !== "object" || ev === null || typeof ev.id !== "string") throw new Error("sse: an event without an id");
          yield { event: ev, cursor: m.id };
        }
      }
    } finally {
      await reader.cancel().catch(() => undefined);
    }
  }

  /**
   * consume hands events to handler until the signal aborts, acking each batch after the handler returns. A handler
   * that throws leaves the batch unacked: it is delivered again after a backoff. Transient errors (network, 5xx,
   * limit_exceeded, a stream that closed without events) back off and retry; fatal ones (a refused token, a
   * deleted subscription, a stream replaced by another reader: StreamReplacedError) reject.
   */
  async consume(handler: Handler, o: ConsumerOptions = {}): Promise<void> {
    const limit = o.limit ?? 100;
    const wait = o.wait ?? 30;
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) throw new RangeError("kelso app: limit is an integer 1-500");
    if (!Number.isInteger(wait) || wait < 0 || wait > 60) throw new RangeError("kelso app: wait is an integer 0-60");
    const seen = o.dedupe === false ? undefined : (o.dedupe ?? new SeenEvents());
    const min = o.minBackoff ?? 500;
    const max = o.maxBackoff ?? 30_000;
    if (!(min > 0) || !(max >= min)) throw new RangeError("kelso app: backoff bounds are 0 < minBackoff <= maxBackoff");
    let backoff = min;
    let resume = o.resumeAfter;
    const idle = async () => {
      await sleep(backoff, o.signal);
      backoff = Math.min(max, backoff * 2);
    };
    const handle = async (batch: Delivery[]) => {
      const fresh = seen ? batch.filter((d) => !seen.has(d.event.id)) : batch;
      if (fresh.length > 0) await handler(fresh);
      for (const d of fresh) seen?.mark(d.event.id);
      const last = batch[batch.length - 1]!.cursor;
      // The ack is not tied to the stop signal: a handler that stops the consumer has still handled its batch.
      await this.ack(last, AbortSignal.timeout(ackTimeout));
      resume = last;
      o.onAck?.(last);
    };
    let began = 0;
    // A quiet stream that held is no failure: it ends with its token, every few minutes.
    const held = () => {
      if (o.mode === "sse" && performance.now() - began >= max) backoff = min;
    };
    while (!o.signal?.aborted) {
      began = performance.now();
      try {
        if (o.mode === "sse") {
          // One delivery at a time: the stream has no batches, and an ack per event keeps redelivery small.
          const end = this.stream({ ...(resume ? { lastEventID: resume } : {}), ...(o.signal ? { signal: o.signal } : {}) });
          let got = false;
          let r: IteratorResult<Delivery, "replaced" | "closed">;
          try {
            for (r = await end.next(); !r.done; r = await end.next()) {
              await handle([r.value]);
              got = true;
              backoff = min;
              if (o.signal?.aborted) return;
            }
          } finally {
            await end.return("closed").catch(() => undefined);
          }
          if (r.value === "replaced") throw new StreamReplacedError();
          // Closed by the server (a restart, a proxy's timeout): reconnect, at once only after a stream that delivered.
          if (!got) {
            held();
            await idle();
          }
        } else {
          // Without a cursor the gateway delivers the oldest unacked events, so a batch the handler failed is
          // delivered again; the cursor is only used to ack.
          const page = await this.poll({ limit, wait, ...(o.signal ? { signal: o.signal } : {}) });
          if (page.events.length > 0) {
            if (!page.cursor) throw new Error("kelso app: a page of events without a cursor");
            // A page has one cursor, after its last event: the batch is acked as a whole.
            await handle(page.events.map((event, i) => ({ event, cursor: i === page.events.length - 1 ? page.cursor! : "" })));
            backoff = min;
          } else if (wait === 0) {
            await idle(); // no long-poll hold: don't spin on an empty subscription
          } else {
            backoff = min;
          }
        }
      } catch (err) {
        if (o.signal?.aborted) return;
        if (isFatal(err) && !(err instanceof AccessEndedError)) throw err;
        o.onError?.(err);
        held();
        await idle();
      }
    }
  }
}
