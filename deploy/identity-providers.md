# Sign-in through an identity provider

[Install and first run](README.md) · [Upgrades](upgrades.md)

## Sign-in and confirmations

By default people sign in to the web admin with a passkey and confirm step-ups and approvals with it. With
`--sign-in upstream` they sign in at your OpenID provider instead
([ADR-0026](../docs/adr/0026-one-generic-upstream-oidc.md)), and step-ups and approvals can be confirmed by a fresh
sign-in there ([ADR-0027](../docs/adr/0027-confirmations-without-passkeys.md)): with `--confirm upstream` for
everyone, with no passkey, or with `--confirm per_person` (the default) at the provider for anyone without a
passkey, each confirmation there carrying what it must prove (`--upstream-amr-any`, `--upstream-acr-any`), and with
a passkey for anyone who has one:

```sh
sh install.sh --mode binary --origin https://kelso.example.org \
  --sign-in upstream --upstream-issuer https://id.example.org/realms/main \
  --upstream-client-id kelso --upstream-client-secret-file /root/kelso-oidc-secret \
  --confirm upstream --floor-passkey on --upstream-amr-any mfa,hwk
```

1. **Before you run it**, create the client at the provider (confidential, authorization code with PKCE,
   `client_secret_basic`) and put its secret in a file only root reads. The secret reaches the gateway through
   `KELSO_UPSTREAM_CLIENT_SECRET_FILE` for that one command and is then stored sealed in the database; the file the
   installer copies it to is removed, and it is never on a command line or in an env file. Your own file is yours to
   delete once the provider is added (the installer reminds you). Without `--upstream-client-secret-file` the
   installer asks for it (not echoed), after you confirm the provider's hosts.
2. **The installer previews the provider** (`kelso-gateway admin upstream test --issuer`, which stores nothing) once
   the database is set up and before the gateway starts, and adds it (`kelso-gateway admin upstream set`) only once
   you confirm its hosts (4). It fetches the discovery document, and on adding it the keys, so the provider must be
   reachable from this host: one behind a private CA needs `--upstream-ca-file` (kept as
   `etc/gateway/upstream_ca.pem`, or compose's `secrets/upstream_ca.pem`, and named by `KELSO_UPSTREAM_CA_FILE`,
   which `serve` reads too), and one on a private or loopback address `--upstream-allow-private-network`.
3. **It prints what to register at the provider**: the redirect URI `<origin>/auth/upstream/callback` (sign-in,
   linking and confirmations) and the post-logout redirect URI `<origin>/`. Connections that sign in with OAuth
   keep registering `<origin>/oauth/callback` at their own services.
4. **It shows the hosts** the discovery document names (the issuer's, and every endpoint's) and asks you to confirm
   them: kelso talks to no other host for the provider, and a later discovery document that names another host is
   refused until an admin accepts it. Answer `no` and it stops before the provider is stored or the gateway starts:
   nothing changes, and on a running install the provider stays as it was. Answer `yes` and the provider is stored
   pinned to those hosts (`--accept-hosts`); a discovery document that changed in between is refused. When a stored
   provider has moved its endpoints, running the installer again with the same options shows the new hosts, and
   `yes` accepts them.
5. **Confirmations.** `--confirm upstream` or `--confirm per_person` (asked for when `--sign-in upstream` is given
   without `--confirm`; `per_person` is the answer's default) runs `kelso-gateway admin confirmations set`, which
   prints what it means: anyone who can complete a fresh sign-in at the provider as a user can approve as that user.
   Under `per_person` a passkey is always taken from anyone who has one and is their default; people without one
   confirm at the provider, and each such confirmation must itself carry the `amr` or `acr` asked for (an earlier
   sign-in never decides it). Those whose provider sign-in can't (see "A provider that brokers another") add a
   passkey with an enrol code; a sign-in alone never adds one. Without `--upstream-amr-any` or `--upstream-acr-any`,
   `per_person` is the same as passkeys. Adding a provider under `per_person` or `upstream` turns the permission
   settings' `top_direct` relaxations off (floor ops ask again); `admin upstream set` says so. `--floor-passkey on`
   keeps a passkey on floor actions as well (recommended wherever the people who approve them have passkeys); `off`
   lets the provider's sign-in alone confirm them. `--upstream-amr-any` names the `amr` values a confirmation must
   carry (such as `mfa` or `hwk`), so a password alone doesn't confirm; `--upstream-acr-any` does the same for
   `acr`. Both are asked for when not given.
6. **The owner's first sign-in.** The enrol page (`<origin>/enrol`) takes the enrol code and continues at the
   provider: the owner's identity there is linked and signed in, with no passkey. With `--confirm passkey`, under
   `per_person` when the provider can't take confirmations (no `amr_any`/`acr_any`), or with the floor passkey on,
   the owner adds a passkey afterwards (the web admin asks; Account, Passkeys): with a step-up at the provider where
   that confirms, else with an enrol code (`kelso-gateway admin enrol-code`).
7. **Your team.** `--invite member` (repeatable; `approver`, `auditor`, `admin`) prints
   `kelso team invite --role member` to run once the CLI is signed in: an invite is created by a signed-in owner or
   admin with a step-up, and its link is shown once, for you to pass on (kelso sends no mail). The host has no
   command that invites. An admin manages the workspace but doesn't decide approvals: give an admin who should
   approve the `approver` role as well (`kelso team role add <user> approver`) once they have joined.

### Provider settings worth knowing

These are settings of `kelso-gateway admin upstream set` (and Settings, Identity in the web admin); the installer
leaves them at their defaults.

- **People who leave.** Without `offline_access` kelso can't ask the provider whether a person is still there, so a
  person deactivated at the provider keeps their kelso session until it ends. For a team, turn on `--offline-access`
  with a `--recheck-interval-seconds` (for example `900`): the gateway refreshes each link's token at that interval,
  and the provider's refusal (any OAuth error but a client or transient one) ends the link's sessions at once. To
  end them the moment the provider deactivates someone, let it send **deprovisioning events** (below); to offboard
  someone by hand, `kelso-gateway admin upstream offboard --sub SUBJECT` (or `--user usr_…`) ends their sessions,
  CLI and agent tokens and makes their link need a fresh sign-in.
- **Deprovisioning events**
  ([ADR-0027 §8](../docs/adr/0027-confirmations-without-passkeys.md#8-deprovisioning-events)). The provider posts a
  signed event to `<origin>/auth/upstream/events/<idp id>` (`kelso-gateway admin upstream show` prints the URL once
  events are on) and kelso ends what that person's link admitted, at once; a retry of the same event changes
  nothing. The event is JSON signed with a shared secret in a `*-Signature` header
  (`t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">`), or, with `--events-jwt`, a Security Event Token (RFC 8417)
  signed by the provider's own keys; `--events-subject` is the JSON pointer to the person's subject in it (default
  `/sub`), and `--events-type` the one to a JSON event's type, which the audit records (default `/type`). Give the
  secret as `KELSO_UPSTREAM_EVENTS_SECRET` or its `_FILE`, never as an argument (`--events-secret-clear` removes
  it); it is stored sealed. Use the key the provider generates, or at least 32 random characters
  (`openssl rand -hex 32`); kelso refuses one under 16. The endpoint takes requests from anyone and authenticates
  each before it does any work, with no fixed rate limit of its own: keep a per-client rate limit on `/auth/` at
  your reverse proxy (as for the other endpoints that take requests before sign-in). Any provider that can post such
  an event works; as an example, with Zitadel (Actions v2):
  1. In the Zitadel console (Actions) or its API, create a **target** of type REST Webhook (or REST Async) with the
     events URL as its endpoint and the payload type **JSON**. Zitadel shows the target's **signing key**: that is
     the secret.
  2. Create an **execution** for each of the events `user.deactivated`, `user.removed` and `user.locked` (condition
     "event", by name) that calls the target. Every event that reaches kelso deprovisions its subject, so send no
     others (not a whole event group).
  3. On the gateway host: `KELSO_UPSTREAM_EVENTS_SECRET_FILE=/root/zitadel-signing-key kelso-gateway admin upstream
     set --events-subject /aggregateID --events-type /event_type` (Zitadel names the user at `aggregateID`, which is
     the `sub` of its ID tokens, and the event at `event_type`), or set the same in Settings, Identity,
     Deprovisioning events.
  4. Deactivate a test user in Zitadel: their kelso sessions end, and the audit log has an `upstream.deprovisioned`
     entry with `via: event`.

  The events must reach the gateway's origin, and arrive within 5 minutes of their signature (keep the clocks in
  sync). Use Zitadel's JSON payload type: its JWT payload type is not a Security Event Token, and kelso refuses it.
  `--events-jwt` is for providers that send Security Event Tokens (the Shared Signals Framework's CAEP and RISC
  events): `typ` `secevent+jwt`, `iss` the provider's issuer, `aud` the events URL (configure the stream's audience
  so), `iat` and an `events` claim, whose types the audit records; their subject identifier is usually at
  `/sub_id/sub`. Any other token the provider signs (an ID or logout token) is refused.
- **Shared machines.** A sign-in at a provider that keeps its own session may need no password. Where people share a
  browser, set `--signin-prompt-login` so every kelso sign-in asks the provider to sign in again, and keep the
  provider's own session and check lifetimes short (for example the login policy's check lifetimes in Zitadel, or
  the SSO session settings in Keycloak).
- **Sign-in strength.** `--amr-any` and `--acr-any` hold confirmations only. How strong a sign-in is (a second
  factor, a security key) is the provider's login policy: set it there.
- **Extra scopes.** `--extra-scopes` adds scopes to `openid` on sign-in, linking and confirmations, for a provider
  that needs one to scope a sign-in, such as Zitadel's `urn:zitadel:iam:org:id:<org id>` to sign people in only
  from your organization. A change to them is held like the issuer.
- **Client authentication.** `client_secret_basic` is the plain choice; Keycloak, Auth0 and Zitadel all support it. With
  `private_key_jwt` kelso makes a key of a type the provider lists in
  `token_endpoint_auth_signing_alg_values_supported` and prints its public JWK to register; or import one the
  provider made (`KELSO_UPSTREAM_CLIENT_KEY_FILE`, a PEM, with `--client-key-id` for its key id).
- **A provider that brokers another.** Keycloak, Auth0, Zitadel and similar providers can sign people in through a
  customer's own identity provider. They don't forward `prompt=login` or `max_age` to it, nor its `amr`: a fresh
  confirmation then proves a fresh sign-in at the broker, not at the customer's provider. Under `per_person` such
  people's confirmations carry no `amr` the confirmation asks for and are refused, so they confirm with a passkey
  (added with an enrol code), while people who sign in at the provider itself with a strong method confirm there;
  `--confirm passkey` keeps everyone on passkeys.
- **Who can sign in at the provider.** Turn off self-registration for the people kelso admits, and let only people
  assigned to kelso's application sign in, where the provider offers that. In Zitadel, for example, self-registration is
  on by default in the login policy: turn off `allowRegister` for the organizations kelso's people sign in from, and
  turn on the project's check that a person is granted the project (or authorized for it).

A re-run changes the provider or the confirmation settings only when these options are given; without them it
keeps what the install has. Changes later go through the web admin (Settings, Identity) or, as the host, through
`kelso-gateway admin upstream set` and `kelso-gateway admin confirmations set`, which is also the way back to
passkeys when the provider is down.

