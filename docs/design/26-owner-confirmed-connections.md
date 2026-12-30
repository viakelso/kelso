# 26. Owner-confirmed connections: configured hosts from the admin

> **State:** built ([ADR-0038](../adr/0038-owner-confirmed-connection-specs.md)).

Fence-shaping config is otherwise set only by the broker host's operator
([06 Who can change it](06-broker-protocol-and-grants.md#who-can-change-it)). This is the smallest piece of the
[change statements](06-broker-protocol-and-grants.md#approver-pins-and-remote-changes) that broker-verified
approvals will need, built for one kind of change.

## Problem

Connectors whose fence takes config (`{config.host}` in Jira, GitLab, Mattermost) could otherwise be created only on
the broker host (`kelso-broker connection add`). People expect to add a new account of such a service from the
admin.

That restriction exists for one reason: **a compromised gateway must not be able to point a credential at a host of its
choosing.** A connection whose fence names `https://evil.example/` would send every credential put into it to that
host, including credentials typed on the broker host or sealed by the CLI, which otherwise never trust the gateway.
This design keeps that property and moves the decision from "the broker host's operator" to "the broker host's
operator, or the owner's passkey, verified by the broker itself".

## What changes

| Host in the config | Over the tunnel | What the broker checks |
|---|---|---|
| matches a **well-known pattern** the compiled-in manifest declares for that config field (Jira Cloud `*.atlassian.net`, `gitlab.com`) | yes, like a connector without config: the ceiling is clipped to the creation cap | the manifest's patterns, from its own copy of the manifest |
| any other host (self-hosted) | yes, **with an owner confirmation**: a passkey assertion over the exact connection record, by a passkey the broker pinned | the assertion against its pinned approver keys, the statement's fields against the proposal, the time window |
| either, without what the row asks | refused, `fence_requires_local` (unchanged; old gateways see what they saw before) | — |

`kelso-broker connection add` is unchanged and remains the path that trusts nothing the gateway serves.

### 1. Well-known hosts

A manifest config field may declare `well_known`: host patterns operated by the service's provider itself, so that a
credential sent there stays with the party that issued it, exactly as `api.github.com` does for a connector without
config.

```yaml
config:
  - name: host
    pattern: "…"
    well_known: ["*.atlassian.net"]     # Jira Cloud sites
```

- A pattern is a lower-case DNS name, or `*.` followed by one: `*` stands for **exactly one** label
  (`acme.atlassian.net` matches, `a.b.atlassian.net` and `atlassian.net` don't). The suffix after `*.` has at least
  two labels, so no pattern covers a public suffix.
- The manifest lint (`manifest.Lint`) refuses `well_known` on a field that the fence doesn't use, a pattern of
  another shape, and a pattern whose instances don't match the field's own `pattern`.
- A connection is **remote-creatable without a confirmation** only when every config field the fence uses declares
  `well_known` and its value matches one of the patterns. A field the fence uses without `well_known` (Mattermost's
  host: there is no provider-run host) always needs a confirmation.
- The broker decides this from the manifest compiled into its own binary; a gateway can't add patterns. The
  manifest digest covers them, so a pattern ships only in a reviewed, signed release. Patterns decide who may
  create a connection, not what an existing connection may reach, so adding or removing one is a minor version.

Jira Cloud (`*.atlassian.net`) and GitLab.com (`gitlab.com`) declare patterns. Mattermost declares none.

### 2. Owner confirmations for other hosts

**Statement.** The gateway builds the exact `connection-record` it will propose and wraps it:

```cddl
connection-statement = {
  v: 1,
  ten: tstr,                 ; the broker's workspace
  brk: tstr,                 ; the one broker that may apply it
  rec: bstr,                 ; the exact dCBOR connection-record of the CREATE proposal
  label: tstr,               ; the gateway label, shown to the person; the broker doesn't read it
  iat: uint, exp: uint,      ; unix seconds, exp - iat ≤ 600
}
connection-evidence = { cred: bstr, ad: bstr, cdj: bstr, sig: bstr }   ; WebAuthn assertion parts
```

The WebAuthn challenge is `SHA-256("kelso-connection-v1" ‖ statement)`. `rec` carries connector, major, config, the
resolved fence, slots, scope, owner and the requested ceiling: everything that decides where the credential goes and
whose it is. The statement is signed once and travels in `ChangeProposal` fields 3 (`statement`) and 4 (`evidence`),
the numbers the protocol reserved for change statements.

**Broker checks**, in order, for a CREATE whose fence takes config and whose config isn't well-known:

1. both fields present; otherwise `fence_requires_local` (as before);
2. at least one approver pinned; otherwise `approvers_unpinned`;
3. the statement decodes strictly (dCBOR, no unknown keys), `v = 1`, `ten` and `brk` are this broker's, `rec` is
   byte-equal to the proposal's object, `iat ≤ now + 30 s`, `now ≤ exp`, `exp - iat ≤ 600`;
4. the evidence names a pinned credential, and the assertion verifies against that credential's pinned key: client
   data type `webauthn.get`, the challenge above, the pinned origin, no cross-origin flag, the pinned RP ID hash, UP
   and UV set, the signature over `authenticatorData ‖ SHA-256(clientDataJSON)`;

failures of 3 and 4 are `confirmation_invalid`, with a structural reason in the broker's log and nothing from the
evidence. Then the create continues as for any connector: derived fence and slots, an id that never existed, the
ceiling clipped to the creation cap, a change-log entry. **Single use** comes from the id: a connection id is never
created twice, so a replayed statement can only meet `connection_exists`.

The confirmation doesn't lift any other limit: the ceiling is still clipped to the creation cap, a first account
whose connection exceeds the cap still needs the host, and private addresses are still refused unless the broker's
own config allows the host (`outbound_allow_private`, `kelso-broker join --allow-private-host`).

### 3. Pinned approvers

The broker pins **approvers**: the passkeys of the workspace's owners, with the WebAuthn RP ID and origin of the
gateway's web admin.

With workspaces ([29](29-workspaces-and-teams.md#passkey-provenance),
[ADR-0041](../adr/0041-workspaces-and-global-accounts.md)), passkeys belong to an owner's account and the RP ID is
the instance's. The set a workspace offers holds only the owners' passkeys whose provenance reaches that workspace:
`account` passkeys, and `idp:` passkeys of that workspace only; `user` stays the owner's membership (`usr_…`) in
that workspace.

```cddl
approver-set = { v: 1, rp_id: tstr, origin: tstr, approvers: [* approver] }
approver = { user: tstr, cred: bstr, key: bstr, ? name: tstr }   ; key: COSE_Key; name: display only
```

- **At join.** `RegisterResult` field 7 carries the gateway's approver set. `kelso-broker join` validates every key
  (ES256, Ed25519 or RS256 ≥ 2048 bits, the parsing the gateway uses for approval evidence), pins the set and prints
  each approver (user, passkey name, a short credential fingerprint). It is trusted at join exactly as the trust
  bundle is: the join already trusts the gateway that the admin chose, and the operator acts on the host. A join
  (or `join --rejoin`) always replaces the pins: when the gateway sends no set, or one that doesn't validate, the pins
  of an earlier join are removed and the join says so, since they belonged to the gateway that join trusted.
- **Later, and for brokers that joined before this release.** The pins change only by a local command on the broker
  host, from the gateway's **offer**. `Welcome` field 6 carries the offer at session start; because an owner may add
  or remove a passkey while the session runs, `approvers show` and `approvers pin` first ask the running broker's
  gateway for its current set (`ApproversRequest`, `BrokerFrame` 16, answered by `ApproverOffer`, `GatewayFrame` 15;
  10 s timeout) and use that answer, never the Welcome's. The broker never applies an offer by itself.
  - `kelso-broker approvers show` prints the pinned set and the current offer, each with fingerprints and a **set
    digest** (`ApproverSetDigest`: the first 16 bytes of SHA-256 over the set's dCBOR, passkey names included), and
    the changes pinning the offer would make: each passkey added (`+`) or removed (`-`), and first, as a `WARNING`, a
    change of the RP ID or of the admin's origin (another admin, or the same one moved).
  - `kelso-broker approvers pin --expect <digest>` pins the current offer only if its digest is the one given. Without
    `--expect`, or when the offer changed since `show`, nothing is pinned and the command lists the changes and the
    digest to pass. A gateway can't swap the set between the operator's look and the pin; it still chooses what it
    offers, so the operator pins only passkeys the owners know they added, for the admin's own address. An offer
    equal to the pins needs no digest ("Already pinned"); an empty offer is refused (`clear` is its own command).
  - `kelso-broker approvers clear` removes every pin, which turns remote creation for configured hosts off.

  Each is a change-log entry (kind `settings`, id `approvers`, the digests of the old and new sets). The join pin is
  trusted like the trust-bundle pin; a later pin is closer to `kelso-broker trust repin`: an explicit operator step
  on the host that names exactly what it trusts.
- **Removing a passkey or an owner doesn't unpin it.** When an owner removes a passkey in the admin, or loses the
  owner role or the account, the gateway stops offering that key and refuses the owner's confirmations itself, but
  every broker keeps the pin until its operator acts: `kelso-broker approvers show` lists the key under `-`, and
  `approvers pin --expect <digest>` (or `approvers clear`) removes it. A lost or stolen authenticator therefore needs
  that step on every broker host of the workspace, and, for an account that owns several workspaces, on the brokers of
  each of them (the passkey is pinned per workspace, and every workspace's set stops offering it); until then, a
  confirmation made with it is still accepted by a broker whose gateway is compromised.
- **Reporting.** `StateReport` field 4 lists the pinned credential ids, so the gateway asks only for a passkey the
  broker will accept and can say "this broker pins no owner passkey: run `kelso-broker approvers show`, then
  `approvers pin --expect <its digest>` on its host" before anyone touches a key.
- Pins are not in the state digest: they bound what may be created, not what exists.

Rotating through the tunnel with the old key ("a new key needs an existing pinned key") is the later
[change-statement](06-broker-protocol-and-grants.md#approver-pins-and-remote-changes) design and is not built here.

### 4. Gateway and admin

- `POST /v1/admin/connections/confirmation` (session, owner only) takes the same body as a create, with `config`.
  It checks what a create checks (label, connector, config against the manifest), chooses the connection id and a
  connected broker of the group whose pins include one of the caller's passkeys, builds the statement (lifetime
  5 minutes), and answers the statement, the WebAuthn request options (challenge as above, `allowCredentials` = the
  caller's passkeys the broker pinned), the connection id, the broker and the fence as URLs. Nothing is stored.
- `POST /v1/admin/connections` takes `config` (refused for a connector that declares none; a connector whose fence
  takes no config may declare settings, [09 Connection settings](09-connectors.md#connection-settings), which a
  create carries without a confirmation) and, for a host that isn't well-known,
  `confirmation: {statement, credential}` (the AuthenticationResponseJSON). The gateway verifies the assertion
  itself (the caller's own passkey, an owner, within `exp`), rebuilds the record from the body with the statement's
  connection id and requires it to be byte-equal to `rec`, and sends `statement` and the evidence with the CREATE. **The
  confirmation is the request's step-up**: it is a fresh assertion bound to the exact request, and its connection id
  makes it single-use. Without `confirmation`, the route needs its usual step-up.
- The web admin's form asks the connector's config fields with the manifest's description and pattern, shows
  **where the credential will be sent** (the fence templates filled with the typed values), and says which path
  applies: "a site run by the provider" or "your own server: you confirm this exact host with your passkey, and the
  broker checks it against the owner passkeys it pinned". For a self-hosted host it calls the confirmation route,
  **decodes the statement bytes itself, renders the host and fence from them and recomputes the challenge**,
  refusing options whose challenge differs (as the approval page does), then asks for the passkey and creates. The
  confirmation card lists everything the passkey signs from those bytes: label, connector and major, scope, the
  config, the fence URLs and the whole ceiling (access, operations, raw HTTP, MCP, rate, root principals and files
  when set), the broker, and the statement's expiry.
- The connection's page shows the config and the fence, and the credential step is unchanged: paste the secret
  (sealed to the broker) or run the broker host command. Setup guides say the host is entered in the form.
- `kelso connections create --config host=…` creates a provider's site with the step-up. For any other host the
  CLI decodes and prints the statement and the owner confirms through a browser hand-off
  ([28](28-cli-owner-confirmations.md)).
- In the `upstream` confirmation mode ([ADR-0027](../adr/0027-confirmations-without-passkeys.md)) owners may have no
  passkeys: the broker pins none and configured hosts stay a host operation.

### Editing config

Over the tunnel, config can change only when the resolved fence narrows
([06 Object formats](06-broker-protocol-and-grants.md#object-formats)); a host lives in the URL's authority, so a
new host never narrows. This stays, **with or without a confirmation**: moving a connection to another host would
send the credential already stored for the old host to the new one, and the account index is per instance. A
connection that should use another host is a new connection; the old one is removed. The admin shows the config
read-only with that sentence. On the broker host, `kelso-broker connection set --config` keeps working as before.

### Refreshing a connection

A refresh ([09 Connector updates](09-connectors.md#connector-updates)) gives an existing connection its connector's
current default fence and slots for the config it has; on a broker in confirmed mode it carries an owner confirmation
in the same connection-statement format, over the exact refreshed record under the connection's label. The broker
checks it as for a create (approvers, window, label, `rec` byte-equal to the proposed object) and additionally that
the record is the stored one with only the derived fence and slots changed. The format has no create/refresh tag:
a create confirmation can't serve as a refresh (its record id is new, and a REFRESH needs a stored record), and a
refresh confirmation can't serve as a create (its id exists, so the broker answers `connection_exists`). A refresh
confirmation replayed within its window re-proposes the same record, which changes nothing.

## Security analysis

| Attacker | Before | After |
|---|---|---|
| Compromised gateway, no owner action | can't create a configured-host connection | can create one only for a well-known host; a self-hosted host needs an assertion from a pinned passkey, which it can't forge. A well-known pattern names the provider's domain, not the tenant's site: `*.atlassian.net` matches every Jira Cloud site, including one the attacker registers and administers. The credential is not exposed (it stays sealed and the fence allows only that site), but a Jira Cloud token works on every site its account can reach, so agent traffic under the owner's identity can be pointed at the attacker's site (reading what agents write there, feeding them crafted content). The owner sees the host on the connection's page and when pasting the credential, which is where this is caught |
| Compromised gateway serving the admin page while the owner adds a self-hosted connection | — (the form didn't exist; the owner would have used the host) | **can** show one host and get a signature over another: a passkey signs an opaque hash and the page is gateway-served ([06 Approvers the gateway doesn't serve](06-broker-protocol-and-grants.md#approvers-the-gateway-doesnt-serve)). It needs the owner's live touch, once per connection, within 5 minutes; it is logged at the broker with the real host (`kelso-broker connection list`, `state log`), and the broker host's credential prompt prints where the credential will be sent |
| Stolen web session without the passkey | — | nothing: the confirmation needs UP and UV on a pinned key |
| Gateway compromised at join time | pins its trust bundle | also pins its approver keys; same trust, same remedy (re-pin locally) |

The second row is the accepted cost, the same class as a token pasted into the web admin (which a compromised page
can capture directly) and an OAuth app secret entered there
([06 OAuth apps](06-broker-protocol-and-grants.md#oauth-apps-and-callback-routing)). For a credential pasted in the
web admin it adds nothing: such a page could take the token itself. It matters for credentials entered on the broker
host or sealed by the CLI, which is why the host prompt shows the fence it will be sent to. Whoever wants the strict
property keeps using `kelso-broker connection add` or runs `kelso-broker approvers clear`.

**Broker TCB.** The broker gains a WebAuthn assertion verifier (`pkg/passkey`: client data, authenticator data, COSE
keys, three signature algorithms; about 300 lines, shared with `pkg/evidence`, which now calls it). It parses only
assertions, no attestation, and only for this one change kind. `pkg/evidence` (statements and batches) stays out of
the broker.

## Compatibility

- Protocol: additions only. Fields 3 and 4 of `ChangeProposal` were reserved for this; `RegisterResult.approvers`,
  `Welcome.approvers` and `StateReport.approver_creds` are new. An old broker ignores the new fields and refuses the
  create with `fence_requires_local`, which the admin explains with the host command; an old gateway sends none.
- Manifests: `well_known` is a new optional field; adding it changes the manifest digest (a minor release of the
  connector, since it only allows creating connections whose fence an operator could create anyway).
- A broker that joined before this release has no pins until `kelso-broker approvers show` and
  `approvers pin --expect <digest>`. A gateway before this release doesn't answer `ApproversRequest` (it ignores
  unknown frames), so the pin fails with a timeout that says so; the gateway is upgraded first, as for every
  protocol addition.

## Tests

Unit tests for the pattern grammar and lint, the statement and approver-set codecs, the assertion verifier (moved
vectors), and every broker refusal in the order above; a shared vector (`api/testvectors/connection.json`) that the
web admin's statement decoder and `pkg/brokerlocal` both check; gateway tests with the real database for both create
paths, the confirmation route and their refusals, the hub's approver offer and reported pins; the web admin's
end-to-end tests against its mock (a provider's site, a confirmed self-hosted host, a statement for another host
refused before the passkey is asked); and an end-to-end test with real binaries and the fakes: a Jira Cloud site
created without a confirmation and its credential checked at the site, a Jira Data Center host and a Mattermost server
created with a confirmation (the Mattermost token then checked at that server), a replayed confirmation and one over
another statement refused, and `kelso-broker connection add` unchanged.

## Related

- How far the broker host lets the gateway manage it (`remote`, `confirmed`, `local`, and locks):
  [27 Broker management modes and locks](27-platforms-and-tenancy.md#broker-management-modes-and-locks).
  `kelso-broker approvers clear` turns owner-confirmed creation off.
- A [managed workspace](37-managed-workspaces.md) (proposed) has no owner, so its broker store has no pinned approvers.
  It connects only services on fixed or well-known hosts; any other host is refused. The product
  that runs the workspace can't confirm in an owner's place.
- An owner confirmation stays single-use and bound to one connection, whatever lifetime a step-up gets
  ([27](27-platforms-and-tenancy.md#admin-step-up-lifetime)).

## Known limits

- The CLI confirms a host only through a browser hand-off ([28](28-cli-owner-confirmations.md)): it has no WebAuthn
  client of its own.
- Approver pins change only on the broker host (`kelso-broker approvers pin --expect <digest>`): rotating them over
  the tunnel with an existing pinned key is the later change-statement design. Until then, removing a passkey or an
  owner in the admin needs that step on every broker host to take effect at the brokers (3 Pinned approvers).
- A well-known pattern covers every tenant of the provider, an attacker's site included (Security analysis).
