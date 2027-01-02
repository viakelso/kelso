import { useCallback, useEffect, useRef, useState } from "react";

const same = (a: readonly unknown[], b: readonly unknown[]) => a.length === b.length && a.every((x, i) => Object.is(x, b[i]));

/**
 * useLoad runs load on mount and when deps change; reload() runs it again. reload({ background: true }) tells load
 * the page itself asked (polling), so it can use the background API, which doesn't count as user activity. A reload
 * drops the answer still under way: busy() lets a poll that may be faster than the answers wait for it instead.
 */
export function useLoad<T>(load: (how: { background: boolean }) => Promise<T>, deps: readonly unknown[]): { data: T | undefined; error: unknown; loading: boolean; reload: (how?: { background: boolean }) => void; busy: () => boolean } {
  const [state, setState] = useState<{ data: T | undefined; error: unknown; loading: boolean }>({ data: undefined, error: undefined, loading: true });
  const [n, setN] = useState(0);
  const [prev, setPrev] = useState(deps);
  const background = useRef(false);
  const underWay = useRef(false);
  if (!same(prev, deps)) {
    setPrev(deps);
    setState((s) => ({ ...s, loading: true }));
  }
  useEffect(() => {
    let live = true;
    const how = { background: background.current };
    background.current = false;
    underWay.current = true;
    const settle = (next: (s: { data: T | undefined }) => { data: T | undefined; error: unknown }) => {
      if (!live) return;
      underWay.current = false;
      setState((s) => ({ ...next(s), loading: false }));
    };
    load(how).then(
      (data) => settle(() => ({ data, error: undefined })),
      (error: unknown) => settle((s) => ({ data: s.data, error })),
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- callers pass the dependencies explicitly
  }, [...deps, n]);
  const reload = useCallback((how?: { background: boolean }) => {
    background.current = how?.background === true;
    setN((x) => x + 1);
  }, []);
  const busy = useCallback(() => underWay.current, []);
  return { ...state, reload, busy };
}

/** useAction wraps an async action with busy and error state. */
export function useAction<A extends unknown[]>(fn: (...a: A) => Promise<void>): { run: (...a: A) => Promise<void>; busy: boolean; error: unknown; reset: () => void } {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const run = async (...a: A) => {
    setBusy(true);
    setError(undefined);
    try {
      await fn(...a);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return { run, busy, error, reset: () => setError(undefined) };
}

/** usePoll calls fn every ms while the page is visible. */
export function usePoll(fn: () => void, ms: number): void {
  const ref = useRef(fn);
  useEffect(() => {
    ref.current = fn;
  }, [fn]);
  useEffect(() => {
    const id = setInterval(() => {
      if (document.visibilityState === "visible") ref.current();
    }, ms);
    return () => clearInterval(id);
  }, [ms]);
}

/** useNow returns the current time in ms, updated every ms milliseconds. */
export function useNow(ms = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(id);
  }, [ms]);
  return now;
}
