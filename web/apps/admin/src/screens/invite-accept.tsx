// The invite page (29 Invitations). The link carries the token in its fragment (/invite#kelso_inv_…), so
// it reaches no request log and no Referer; the page reads it once, takes it out of the address bar, and sends it
// in request bodies only. It shows what the invite offers (the workspace, the role, when it ends) and says it is a
// bearer link, then joins in one of the three ways the gateway offers:
//
//   - an existing account: a passkey the account already has answers a sign-in ceremony, and the membership is added
//     to that account (no account is created, none merged);
//   - a new account with its first passkey;
//   - a new account linked to the workspace's identity provider: the browser goes there and the gateway's callback
//     joins and signs in. A workspace whose confirmations go through its provider offers only this way.
//
// Each way ends signed in. The session is bound to a fresh non-extractable DPoP key, made here and stored as the
// sign-in stores it, so the admin loads with it (lib/session restores the session from the stored key).

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Field, Input, PlainText } from "@kelso/ui";
import { Api, ApiError, Client, dpop, keystore, type Schemas, webauthn } from "@kelso/sdk-ts";
import { type ReactNode, useEffect, useState } from "react";

import { describe } from "../lib/errors";
import { useSession } from "../lib/session";
import { onlyThisComputer } from "../lib/install";
import { Loading, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { roleWords } from "./users";

type Offer = Schemas["InviteOffer"];
export type Way = "account" | "register" | "provider";

/** The invite token's shape (gateway team.ParseInvite): kelso_inv_, the invite's id, and a 43-character secret. */
const tokenShape = /^kelso_inv_inv_[a-z2-7]{26}_[A-Za-z0-9]{43}$/;

/** tokenFromFragment reads the invite token from a URL fragment ("#kelso_inv_…"); anything else is no token. */
export function tokenFromFragment(hash: string): string | undefined {
  const t = hash.startsWith("#") ? hash.slice(1) : hash;
  return tokenShape.test(t) ? t : undefined;
}

/** waysFor lists the ways to join an offer: only the provider when the workspace confirms there. */
export function waysFor(o: Offer): Way[] {
  return o.idp_required ? ["provider"] : ["account", "register", "provider"];
}

const wayWords: Record<Way, { label: string; hint: string; button: string }> = {
  account: { label: "I have a kelso account", hint: "Join with a passkey you already use on this gateway. Your account gets this workspace too; nothing is merged.", button: "Join with my passkey" },
  register: { label: "I'm new here", hint: "Create an account with its first passkey on this device or security key.", button: "Join with a new passkey" },
  provider: { label: "Use my identity provider", hint: "Create an account linked to your account at this workspace's identity provider.", button: "Continue at your identity provider" },
};

/** webAddress is the provider's URL when it is a web address; anything else is refused. */
/** Loopback hosts, where a development provider may serve plain http (as WI's leaveTo allows). */
const loopback = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** webAddress is the provider's URL when it is https, or http on this machine; anything else is refused. */
export function webAddress(u: string): string | undefined {
  try {
    const x = new URL(u);
    return x.protocol === "https:" || (x.protocol === "http:" && loopback.has(x.hostname)) ? x.href : undefined;
  } catch {
    return undefined;
  }
}

/** inviteError explains why joining stopped; the gateway answers one invite_invalid for every unusable invite. */
function inviteError(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.code === "invite_invalid") return "This invite can't be used: it was used, revoked or has expired, or the link is incomplete. Ask whoever invited you for a new one.";
    if (e.code === "confirmation_method_mismatch") return "This workspace confirms people at its identity provider: join with your account there.";
    if (e.code === "not_found") return "This gateway has no identity provider set up for this workspace. Join with a passkey instead.";
    if (e.code === "unauthenticated") return "That passkey isn't one of an account on this gateway. Choose \"I'm new here\" to create one.";
  }
  return describe(e);
}

function Shell({ children }: { children: ReactNode }) {
  return <div className="mx-auto flex max-w-md flex-col gap-4 pt-4 sm:pt-10">{children}</div>;
}

export function InviteAccept() {
  const { me, ceremonies, restoring } = useSession();
  // Read once, then out of the address bar: the token stays in this page's memory only.
  const [token] = useState(() => tokenFromFragment(window.location.hash));
  useEffect(() => {
    if (window.location.hash) window.history.replaceState(null, "", "/invite");
  }, []);
  const offer = useLoad(async () => {
    if (!token) return undefined;
    return new Api(new Client({ origin: window.location.origin })).lookupInvite(token);
  }, [token]);
  const [way, setWay] = useState<Way>("register");
  const [name, setName] = useState("");
  const [passkey, setPasskey] = useState("");
  const ways = offer.data ? waysFor(offer.data) : [];
  const chosen: Way = ways.includes(way) ? way : (ways[0] ?? "register");
  const join = useAction(async () => {
    if (!token) return;
    const key = await dpop.createDPoPKey();
    const api = new Api(new Client({ origin: window.location.origin, dpopKey: () => key }));
    const store = keystore.indexedDBStore();
    if (chosen === "provider") {
      // The provider's answer starts a session bound to this key, on the page it returns to: store it first.
      await store.save(key);
      try {
        const r = await api.client.call<Schemas["UpstreamBeginResponse"]>({ method: "POST", route: "/v1/auth/upstream/begin", body: { purpose: "link", invite: token, display_name: name.trim(), return_to: "/" } });
        const to = webAddress(r.data.url);
        if (!to) throw new Error("the gateway named no web address for the identity provider");
        window.location.assign(to);
      } catch (e) {
        await store.clear(key);
        throw e;
      }
      return;
    }
    if (chosen === "account") {
      const o = await api.signInOptions();
      const cred = await ceremonies.get(webauthn.requestOptions(o.public_key));
      await api.acceptInvite({ token, challenge_id: o.challenge_id, credential: webauthn.assertionJSON(cred) });
    } else {
      const o = await api.inviteRegisterOptions({ token, display_name: name.trim() });
      const cred = await ceremonies.create(webauthn.creationOptions(o.public_key));
      await api.inviteRegister({ token, challenge_id: o.challenge_id, ...(passkey.trim() ? { name: passkey.trim() } : {}), credential: webauthn.registrationJSON(cred) });
    }
    await store.save(key);
    // Load the admin with the session this key is bound to.
    window.location.replace("/");
  });

  // Until a stored session is checked, the page can't tell a signed-in visitor (who must sign out first: joining
  // here would replace their session's stored key) from a new one.
  if (restoring) {
    return (
      <Shell>
        <Loading what="your session" />
      </Shell>
    );
  }
  if (!token) {
    return (
      <Shell>
        <Card>
          <CardHeader>
            <CardTitle>
              <span className="text-2xl">Join a workspace</span>
            </CardTitle>
            <CardDescription>This page needs the whole invite link, including the part after #. Open the link you were sent again, or ask whoever invited you for a new one.</CardDescription>
          </CardHeader>
        </Card>
      </Shell>
    );
  }
  if (offer.loading && !offer.data) {
    return (
      <Shell>
        <Loading what="the invite" />
      </Shell>
    );
  }
  if (offer.error || !offer.data) {
    return (
      <Shell>
        <Card>
          <CardHeader>
            <CardTitle>
              <span className="text-2xl">Join a workspace</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Alert variant="destructive">{inviteError(offer.error)}</Alert>
          </CardContent>
        </Card>
      </Shell>
    );
  }
  const o = offer.data;
  const needsName = chosen !== "account";
  return (
    <Shell>
      <Card>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void join.run();
          }}
        >
          <CardHeader data-testid="invite-offer">
            <span className="text-xs font-medium tracking-wide text-muted-foreground uppercase">You're invited</span>
            <CardTitle>
              <span className="text-2xl [overflow-wrap:anywhere]">
                Join <PlainText text={o.workspace} max={80} />
              </span>
            </CardTitle>
            <CardDescription className="flex flex-col gap-1.5">
              <span className="flex flex-wrap items-center gap-2">
                as <Badge variant="secondary">{o.role}</Badge>
                <span title={when(o.expires_at)}>· the invite ends {relative(o.expires_at)}</span>
              </span>
              {roleWords[o.role] ? <span>{roleWords[o.role]}</span> : null}
              {o.idp_required ? <span>This workspace confirms people at its identity provider: you join with your account there.</span> : null}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <Alert data-testid="invite-bearer">Anyone with this link can join as {o.role} until it is used or ends. If it didn't come from someone you know in this workspace, close this page.</Alert>
            {onlyThisComputer(window.location.hostname) ? (
              <Alert variant="warning" data-testid="invite-localhost">
                This kelso runs at {window.location.host}, which only this computer reaches. A passkey you make here works at this address alone. Others need kelso at an address of its own, chosen when it is installed. Today that needs a fresh installation.
              </Alert>
            ) : null}
            {me ? <Alert variant="warning">You're signed in here already. This invite is for someone who isn't a member yet: sign out first to join with another account.</Alert> : null}
            {ways.length > 1 ? (
              <fieldset className="flex flex-col gap-2">
                <legend className="mb-1 text-sm font-medium">How do you want to join?</legend>
                {ways.map((w) => (
                  <label key={w} className={`flex cursor-pointer gap-3 rounded-lg border p-3 transition-colors hover:bg-accent/50 has-[:checked]:border-primary has-[:checked]:bg-primary/5`}>
                    <input type="radio" name="way" value={w} checked={chosen === w} onChange={() => setWay(w)} className="mt-0.5 size-4 accent-primary" />
                    <span className="flex flex-col gap-0.5">
                      <span className="text-sm font-medium">{wayWords[w].label}</span>
                      <span className="text-xs text-muted-foreground">{wayWords[w].hint}</span>
                    </span>
                  </label>
                ))}
              </fieldset>
            ) : (
              <p className="text-sm text-muted-foreground">{wayWords.provider.hint}</p>
            )}
            {needsName ? (
              <Field label="Your name" htmlFor="join-name" hint="How the workspace's members see you.">
                <Input id="join-name" value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" maxLength={64} required />
              </Field>
            ) : null}
            {chosen === "register" ? (
              <Field label="Passkey name (optional)" htmlFor="join-passkey" hint="For example the device or security key.">
                <Input id="join-passkey" value={passkey} onChange={(e) => setPasskey(e.target.value)} maxLength={64} />
              </Field>
            ) : null}
            {join.error ? <Alert variant="destructive">{inviteError(join.error)}</Alert> : null}
          </CardContent>
          <CardFooter>
            <Button type="submit" size="lg" className="w-full" disabled={join.busy || !!me || (needsName && !name.trim())}>
              {join.busy ? (chosen === "provider" ? "Going to your provider…" : "Waiting for your passkey…") : wayWords[chosen].button}
            </Button>
          </CardFooter>
        </form>
      </Card>
    </Shell>
  );
}
