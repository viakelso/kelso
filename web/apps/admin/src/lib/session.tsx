// The web session (22 Authentication to the API, 05 Human authentication). Sign-in, with a passkey or at the
// workspace's identity provider, creates a non-extractable DPoP key first, so the gateway binds the session cookie to
// it. The key is kept as a non-extractable CryptoKey in IndexedDB
// (22 Browser storage), so a reload or a second tab continues the session; everything the API returns lives in
// memory only. A load that finds the session over deletes the key, and so do sign-out and expiry. The session ends at
// the gateway's idle timeout (no answer to a user action for that long) or its absolute expiry, whichever is first;
// both come from GET /v1/me.

import { Api, ApiError, Client, dpop, keystore, type Schemas, webauthn } from "@kelso/sdk-ts";
import { createContext, type ReactNode, useContext, useEffect, useMemo, useRef, useState } from "react";

import { usePoll } from "./use-async";

/** The idle timeout when the gateway names none (its default, 05 Lifetimes). */
export const defaultIdleMs = 2 * 60 * 60 * 1000;

type Me = Schemas["Me"];

/** The channel tabs of this origin use to tell each other the session ended (sign-out, expiry). */
const channelName = "kelso-session";

/** Core holds what React doesn't render: the DPoP key, its store and the API client. */
export class Core {
  private key: dpop.DPoPKey | undefined;
  /** The session's workspace (GET /v1/me), which step-ups bind. */
  private workspace: string | undefined;
  readonly api: Api;
  constructor(
    origin: string,
    readonly ceremonies: webauthn.Ceremonies,
    onAnswer: (at: number) => void,
    private readonly store: keystore.KeyStore,
    fetcher?: typeof fetch,
  ) {
    this.api = new Api(
      new Client({ origin, ...(fetcher ? { fetch: fetcher } : {}), dpopKey: () => this.key, workspace: () => this.workspace, onAnswer: (status, { background }) => !background && status < 500 && status !== 401 && onAnswer(Date.now()) }),
    );
  }
  private async newKey() {
    this.key = await dpop.createDPoPKey();
  }
  /** A failed metadata read must not undo a successful sign-in or spend an enrol code again. */
  private async keep(signedIn: Me): Promise<Me> {
    if (this.key) await this.store.save(this.key);
    const me = await this.api.getMe().catch(() => signedIn);
    this.workspace = me.workspace;
    return me;
  }
  /**
   * restore continues a session from the stored key: the gateway answers /v1/me only for the live session bound to
   * it. A 401 means the session is over (or the key belongs to another one), so the key is deleted. Any other failure
   * (the gateway unreachable) keeps the key and reports signed out for now.
   */
  async restore(): Promise<Me | null> {
    const k = await this.store.load();
    if (!k) return null;
    this.key = k;
    try {
      const me = await this.api.getMe();
      this.workspace = me.workspace;
      return me;
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) await this.forget();
      else this.key = undefined;
      return null;
    }
  }
  /** forget drops this tab's key, and the stored one only if it is still this tab's (not a newer sign-in's). */
  async forget() {
    const mine = this.key;
    this.key = undefined;
    this.workspace = undefined;
    if (mine) await this.store.clear(mine);
  }
  /** keyId names this tab's session key (its public x coordinate) in "ended" messages to other tabs. */
  keyId(): string | undefined {
    return this.key?.jwk.x;
  }
  async signIn(): Promise<Me> {
    await this.newKey();
    const opts = await this.api.signInOptions();
    const cred = await this.ceremonies.get(webauthn.requestOptions(opts.public_key));
    return this.keep(await this.api.signIn({ challenge_id: opts.challenge_id, credential: webauthn.assertionJSON(cred) }));
  }
  async enrol(code: string, displayName: string, passkeyName: string): Promise<Me> {
    await this.newKey();
    const opts = await this.api.enrolOptions({ enrol_code: code, ...(displayName ? { display_name: displayName } : {}) });
    const cred = await this.ceremonies.create(webauthn.creationOptions(opts.public_key));
    return this.keep(await this.api.enrolComplete({ challenge_id: opts.challenge_id, ...(passkeyName ? { name: passkeyName } : {}), credential: webauthn.registrationJSON(cred) }));
  }
  /**
   * upstream begins a sign-in at the workspace's identity provider (ADR-0026), or with an enrol code the link of the
   * code's member to their identity there, and answers where to send the browser. The session the provider's answer
   * starts is bound to this request's DPoP key, so the key is stored first: the page the provider sends back to
   * continues with it. A round trip that never comes back leaves a key no session is bound to, which the next load
   * deletes.
   */
  async upstream(enrolCode?: string, returnTo = "/"): Promise<string> {
    await this.newKey();
    await this.store.save(this.key!);
    try {
      const r = await this.api.beginUpstream(enrolCode ? { purpose: "link", enrol_code: enrolCode, return_to: "/approvals" } : { purpose: "sign_in", return_to: returnTo });
      const to = leaveTo(r.url);
      if (!to) throw new Error("the gateway named no web address for the identity provider");
      return to;
    } catch (e) {
      await this.forget();
      throw e;
    }
  }
  /**
   * signOut asks the gateway to end the session. It answers whether the gateway confirmed that the session is over, and
   * where the browser signs out at the provider too, if it should. The key stays until forget, which the caller calls
   * once nothing polls with it any more.
   */
  async signOut(everywhere: boolean): Promise<{ confirmed: boolean; endSession?: string | undefined }> {
    try {
      const r = await this.api.signOut(everywhere);
      return { confirmed: true, endSession: r?.end_session_url };
    } catch (e) {
      // Only this 401 says there is no session: one about the proof (invalid_dpop) leaves it as it was.
      return { confirmed: e instanceof ApiError && e.status === 401 && e.code === "unauthenticated" };
    }
  }
}

/**
 * signInReturn is where a sign-in at the provider comes back to: the page asked for, or home when the gateway wouldn't
 * take its path (UpstreamBeginRequest.return_to) and from the enrolment page, which a signed-in user has left.
 */
export function signInReturn({ pathname, search }: Pick<Location, "pathname" | "search">): string {
  const to = pathname + search;
  return pathname === "/enrol" || to.length > 512 || to.startsWith("//") || to.includes("\\") ? "/" : to;
}

/** loopback are the hosts plain http may reach: a provider on this machine (development, the tests' provider). */
const loopback = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * leaveTo is an address at the identity provider the gateway named (a sign-in, a confirmation, a sign-out) when the
 * page may send the browser there: https, as the gateway requires of a provider's issuer, or http only on loopback.
 */
export function leaveTo(url: string | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const u = new URL(url);
    return u.protocol === "https:" || (u.protocol === "http:" && loopback.has(u.hostname)) ? u.href : undefined;
  } catch {
    return undefined;
  }
}

/**
 * deadlineOf is when the session ends: idle after the last answer this tab saw or the gateway's idle expiry as last
 * reported (another tab's activity moves it), whichever is later, capped by the absolute expiry.
 */
export function deadlineOf(me: Me | null, lastAnswer: number): number | null {
  if (!me) return null;
  const idle = (me.session_idle_timeout ?? 0) > 0 ? me.session_idle_timeout! * 1000 : defaultIdleMs;
  const reported = me.session_idle_expires_at ? Date.parse(me.session_idle_expires_at) : 0;
  const abs = me.session_expires_at ? Date.parse(me.session_expires_at) : Infinity;
  return Math.min(Math.max(lastAnswer + idle, Number.isNaN(reported) ? 0 : reported), abs);
}

export interface Session {
  api: Api;
  me: Me | null;
  /** True while a stored session is being checked at load: the page shows neither sign-in nor content yet. */
  restoring: boolean;
  /** Epoch ms of the next expiry (idle or absolute), null when signed out. */
  deadline: number | null;
  signIn(): Promise<void>;
  enrol(code: string, displayName: string, passkeyName: string): Promise<void>;
  /** signInUpstream sends the browser to the identity provider (with an enrol code: to link the code's member). */
  signInUpstream(enrolCode?: string): Promise<void>;
  /** signOut signs this browser out, also when the gateway doesn't answer (signOutUnconfirmed). */
  signOut(everywhere?: boolean): Promise<void>;
  /** True after a sign-out the gateway didn't confirm: its side of the session may last until it expires. */
  signOutUnconfirmed: boolean;
  /** expire forgets the local session without calling the gateway (it already ended). */
  expire(): void;
  refresh(): Promise<void>;
  /** look asks the gateway for me again without counting as activity. A failure leaves me as it was. */
  look(): Promise<void>;
  ceremonies: webauthn.Ceremonies;
}

const Ctx = createContext<Session | null>(null);

export function useSession(): Session {
  const s = useContext(Ctx);
  if (!s) throw new Error("useSession outside SessionProvider");
  return s;
}

/** useInstall is how the gateway is installed; undefined while nobody is signed in, and outside a session. */
export const useInstall = (): Schemas["GatewayInstall"] | undefined => useContext(Ctx)?.me?.install;

function channel(): BroadcastChannel | undefined {
  try {
    return typeof BroadcastChannel === "undefined" ? undefined : new BroadcastChannel(channelName);
  } catch {
    return undefined;
  }
}

export function SessionProvider({
  children,
  ceremonies = webauthn.browserCeremonies,
  origin = window.location.origin,
  store,
}: {
  children: ReactNode;
  ceremonies?: webauthn.Ceremonies;
  origin?: string;
  store?: keystore.KeyStore;
}) {
  const [lastAnswer, setLastAnswer] = useState(() => Date.now());
  const [core] = useState(() => new Core(origin, ceremonies, setLastAnswer, store ?? keystore.indexedDBStore()));
  const [me, setMe] = useState<Me | null>(null);
  const [restoring, setRestoring] = useState(true);
  const [signOutUnconfirmed, setSignOutUnconfirmed] = useState(false);
  const bc = useRef<BroadcastChannel | undefined>(undefined);

  usePoll(() => {
    if (me && !me.install) void core.api.background.getMe().then(
      (full) => setMe((now) => now === me ? full : now),
      () => undefined,
    );
  }, 5000);

  // At load: continue the session the stored key is bound to, if the gateway still has it.
  useEffect(() => {
    let live = true;
    void core.restore().then((m) => {
      if (!live) return;
      setMe(m);
      setRestoring(false);
    });
    return () => {
      live = false;
    };
  }, [core]);

  // Another tab signed out (or found the session over): this tab's session is the same one, so it ends here too.
  useEffect(() => {
    const c = channel();
    if (!c) return;
    bc.current = c;
    // Only a tab on the same session (the same key) ends with it: a tab that signed in since holds a newer key.
    const on = (e: MessageEvent) => {
      const d = e.data as { ended?: unknown } | null;
      if (typeof d === "object" && d !== null && typeof d.ended === "string" && d.ended === core.keyId()) {
        setMe(null);
        void core.forget();
      }
    };
    c.addEventListener("message", on);
    return () => {
      c.removeEventListener("message", on);
      c.close();
      bc.current = undefined;
    };
  }, [core]);

  const value = useMemo<Session>(() => {
    const ended = (id: string | undefined) => {
      if (!id) return;
      try {
        bc.current?.postMessage({ ended: id });
      } catch {
        // the channel is gone with the page
      }
    };
    // The local deadline passed. Another tab may have kept the session alive, so ask the gateway first (a background
    // call, which doesn't count as activity): only an answer that the session is over ends it, here and in every tab.
    const expire = () => {
      void core.api.background.getMe().then(
        (m) => setMe(m),
        (e: unknown) => {
          setMe(null);
          // Unreachable gateway: signed out here, but the key stays, so a reload continues if the session is alive.
          if (!(e instanceof ApiError && e.status === 401)) return;
          const id = core.keyId();
          void core.forget();
          ended(id);
        },
      );
    };
    const begin = (m: Me) => {
      setSignOutUnconfirmed(false);
      setMe(m);
    };
    return {
      api: core.api,
      me,
      restoring,
      deadline: deadlineOf(me, lastAnswer),
      ceremonies: core.ceremonies,
      signIn: async () => begin(await core.signIn()),
      enrol: async (code, name, device) => begin(await core.enrol(code, name, device)),
      signInUpstream: async (code) => window.location.assign(await core.upstream(code, signInReturn(window.location))),
      signOut: async (everywhere = false) => {
        const id = core.keyId();
        const { confirmed, endSession } = await core.signOut(everywhere);
        // The screens, and their polls, go before the key they prove possession of.
        setSignOutUnconfirmed(!confirmed);
        setMe(null);
        ended(id);
        await core.forget();
        const to = leaveTo(endSession);
        // Signed out of a session the provider admitted: sign out there too, so the next sign-in needs the person.
        if (to) window.location.assign(to);
      },
      signOutUnconfirmed,
      expire,
      refresh: async () => setMe(await core.api.getMe()),
      look: () =>
        core.api.background.getMe().then(
          (m) => setMe((now) => now && m), // signed out meanwhile: it stays so
          () => undefined,
        ),
    };
  }, [core, me, restoring, lastAnswer, signOutUnconfirmed]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
