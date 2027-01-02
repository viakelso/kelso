# 04. Threat model

Method: assets, then actors, then STRIDE for each trust boundary of [02](02-architecture.md#trust-boundaries), then
abuse cases end to end. Every mitigation points to the document that specifies it. This model is a living
document: a design change that touches a boundary updates this file in the same pull request
([17](17-engineering-standards.md#security-review)).

## Assets

| Id | Asset | Why it matters | Where it lives |
|---|---|---|---|
| A1 | Service credentials (API tokens, OAuth refresh tokens, app secrets) | full access to the user's accounts, usually beyond what kelso exposes | broker store only |
| A2 | Content of services (mail, DMs, private repos, tickets) | privacy, confidentiality, exfiltration target | in transit through broker and gateway; never stored by the gateway |
| A3 | The ability to act (send, merge, delete, pay, change access) | unauthorised action, fraud, damage | broker on a valid grant |
| A4 | kelso tokens and DPoP keys | impersonation of agents and users | clients; hashes and families in the gateway |
| A5 | Policy, approvals and their integrity | the decision layer itself | gateway DB |
| A6 | Audit log integrity and completeness | accountability, incident response, trust in the operator | gateway DB, broker receipt log, witnesses |
| A7 | Pseudonym vault and withheld items | re-identification key for masked data | gateway DB, encrypted under workspace keys |
| A8 | Signing keys: token, grant, audit log, broker CA, release keys | forging any of the above | KeyWrapper backends; Sigstore for releases |
| A9 | Approver passkeys | forging approvals | users' authenticators; public keys at the gateway and in the audit log; pinned at brokers later (broker-verified approvals) |
| A10 | Workspace isolation | one workspace reading another's data on a shared gateway | Postgres RLS, per-workspace keys |

## Actors

| Actor | Capability assumed |
|---|---|
| External content author | can put text into any service a user's agent reads (mail, issue comments, shared channels, calendar invites, web pages an MCP server fetches) |
| Compromised or misaligned agent | holds a valid kelso token; can call anything that token and policy allow; may be fully steered by injected text |
| Malicious third-party app | a registered OAuth client acting within the consent a user gave |
| Malicious connector or MCP server author | ships code or a server image that users install |
| Team insider | a legitimate member or admin of a workspace |
| Network attacker | on-path between any components; cannot break TLS 1.3 |
| Compromised gateway | full control of the gateway process and its database role |
| Compromised broker host | full control of one broker host |
| Hosting operator | runs the gateway, or gateway and broker, for someone else ([03](03-deployment-and-topology.md#placements)) |
| Supply-chain attacker | targets dependencies, build pipeline, release artefacts |
| Other workspace | a member of another workspace on the same gateway, probing isolation |

## STRIDE by boundary

### TB1 → TB2: clients to gateway

| Threat | Example | Mitigation |
|---|---|---|
| **S**poofing | stolen agent token replayed from elsewhere | DPoP-bound tokens (RFC 9449) for kelso's own clients and SDKs; short TTLs; refresh-token rotation with reuse detection; `top` tokens are minted only with a fresh passkey assertion ([05](05-identity-and-tokens.md)) |
| **T**ampering | agent edits an approved request after approval | approvals bind the descriptor hash and the exact stored sealed input; execution uses the stored input only ([08](08-approvals.md)) |
| **R**epudiation | "my agent never did that" | act chain in every audit entry; DPoP `jkt` recorded; witnessed log ([12](12-audit-log.md)) |
| **I**nformation disclosure | enumerating connections or ops the caller may not see | invisible connections answer `404` exactly like missing ones; catalog filtered per principal; errors name the rule, never data ([13](13-public-api-and-integrations.md#errors)) |
| **D**oS | floods of unauthenticated requests; huge or slow bodies; a flood of device sign-ins that locks others out | a small body cap before auth, a deadline for every body, and a bound on bodies arriving from unauthenticated callers, at which the busiest network's oldest make room ([16](16-operations.md#request-limits)); a full set of device requests displaces the busiest network's own; per-address limits on auth failures; per-principal, per-connection and per-workspace budgets ([16](16-operations.md#rate-limits-and-budgets)); a share per person of the numbers that pasted credentials are sealed with ([06](06-broker-protocol-and-grants.md#a-sealed-entry-is-for-one-change)) |
| **E**levation | child token wider than parent; agent approving its own request | delegation is intersection-only and checked at mint and use; no self-approval along the act chain ([05](05-identity-and-tokens.md#act-chains), [08](08-approvals.md)) |
| S | the web admin's session used from another machine (a copied browser profile, an infostealer reading the cookie) | the `HttpOnly` cookie is bound to the page's DPoP key, a **non-extractable** WebCrypto key kept in IndexedDB so a reload doesn't sign out ([22](22-user-interfaces.md#security-requirements), Q25). Non-extractable is a WebCrypto API rule only: the browser writes the key material into the origin's IndexedDB files in the profile. **Residual risk:** whoever copies the profile files and the cookie (which infostealers routinely decrypt as the user) holds a working session. Its own calls move the idle expiry, so it lasts until the absolute expiry: 12 h by default, at most 72 h (`--web-session-lifetime`); a session already idle past its timeout (2 h by default, at most 8 h) is dead. What bounds the damage: every privileged action (approving, widening policy or a ceiling, entering a secret, joining or moving brokers, adding passkeys, minting agent logins) takes a fresh passkey assertion bound to the exact request, which a copied session can't produce; so the copy can read what the admin can read and narrow or stop things, not approve or widen. The Devices page shows when this browser's session ends; sign-out, "sign out everywhere" and a load after the session ended delete the key. Future: Device Bound Session Credentials (the cookie bound to a non-exportable device key) would close the copy |
| E | whoever holds a person's session adds a connection to an access bundle, and every login that follows it reaches it at once | adding to a followed bundle takes a passkey, over lines that the gateway derives and compares again under the lock: what is added, and each agent and device that gets it; the change is an audit entry with those logins. A bundle never changes what they may do. Copied lists stay the default ([05](05-identity-and-tokens.md#access-bundles)) |

### TB2: gateway to its database

| Threat | Example | Mitigation |
|---|---|---|
| T, I | whoever is on the path to Postgres reads or changes what the gateway stores | a database on another host must present a verified certificate (`sslmode=verify-full`); the gateway refuses to connect otherwise, unless the operator declares the network private ([16](16-operations.md#configuration)) |
| I, E | the broker's container on the same host reaches Postgres | under Compose it is on a network without Postgres, and holds no database password ([deploy README](../../deploy/README.md#modes)) |

### The gateway's keyring file

| Threat | Example | Mitigation |
|---|---|---|
| I, S | whoever has a copy of the gateway's state directory, from a lost disk, a snapshot or a backup, has its root and identity keys: with a copy of the database they open every secret in it, and they can pose as the gateway | by default only the file's mode and the operator's care for copies. An operator on AWS can [seal the file with a KMS key](../setup/aws-kms.md): a copy then opens only for whoever may use that key. It doesn't help on a machine that is broken into while the gateway runs, nor against plain copies made before |
| T | a sealed file of another program, or a changed one, is put in place | the program is bound into the seal, and a changed file doesn't open; the gateway refuses both. An **older** file of the same gateway, sealed or plain, opens, and so does one of another gateway under the same KMS key. Somebody who can write the state directory can still put a plain keyring of their own there, as without sealing: the gateway then has another identity, which brokers and CLIs refuse, and opens nothing in the database |
| D | KMS is away, or the AWS account's administrator disables the key | a running gateway goes on; none starts. The keyring export restores the gateway without KMS |

### TB2 → TB3: gateway to broker

| Threat | Example | Mitigation |
|---|---|---|
| S | a rogue process poses as the gateway to a broker | broker pins the gateway's grant keys and tunnel identity at join ([06](06-broker-protocol-and-grants.md#registration)) and takes a later grant key only when a key it already has signed it, however long it was away |
| S | a rogue broker joins a workspace and receives requests | single-use, short-lived join tokens; broker identity key; admin sees and approves new brokers by typing the short authentication string the broker host printed, which the gateway checks (the installer hands over the string of the one broker it started, on the gateway's host); optional attestation. Against a compromised gateway, which can enrol brokers itself: credentials enter through broker-local paths ([06](06-broker-protocol-and-grants.md#broker-enrolment)) |
| S | a broker of one workspace enters another, with its certificate or join token | a certificate is verified against one registered CA alone, and the workspace is that CA's, never one a name, a header or a message gives; a join token is checked inside the workspace its locator names; sessions are kept by workspace and broker ([29](29-workspaces-and-teams.md)) |
| T | grant or request altered in transit or by a relay | COSE-signed grant binds the request hash; broker recomputes it |
| R | broker denies executing a request, or gateway denies ordering it | broker signs receipts; both sides log; reconciliation ([12](12-audit-log.md#reconciliation)) |
| I | gateway extracts credentials through the broker | no protocol message returns secrets; leak scan replaces any echoed secret; the fence is broker-local state, so the gateway can't point it at a host it chooses ([06](06-broker-protocol-and-grants.md#what-is-broker-local)) |
| D | a stranger opens tunnel handshakes with made-up certificates, or joins with made-up tokens, each of which needs a read of the database all workspaces share | few such reads run at once, networks take turns, and brokers of a known CA have places of their own ([16](16-operations.md#broker-handshakes)). Accepted: a flood from many networks, or from the network the gateway sees a broker in, can delay brokers that join, and the gateway limits no connections itself |
| D | the brokers or clients of one workspace use up the database connections, the broker sessions, the memory for files or the response memory of a gateway that several share | once one of these is used up, each workspace has a fair part: the next database connection goes to the one that holds the fewest, the workspace with the most sessions gives one up, one that has its part of the response memory gets no new call through, one that has its part of the memory for files no further file, and one over its part of the kept results of approved calls loses its oldest. A response of which a piece of 16 KiB does not complete in 60 s is ended ([16](16-operations.md#fair-parts-of-several-workspaces)). A response counts until its client has it, and a busy workspace's lookups hold up nobody's sign-in. Accepted: processor time isn't shared out, and many refreshes or web sessions of one workspace, or a stranger's made-up ones, can delay the lookup of another's |
| I | whoever has a refresh token's id without its secret learns from the DPoP nonce of the refusal whether two such tokens share a workspace | accepted: the ids are random and shown to nobody but the token's holder |
| I | whoever has a CA's key id, or a copy of a broker's certificate without its key, learns whether that CA is still in use, from the time or the kind of the refusal | accepted: a key id can't be guessed and names no workspace; who saw one is a broker, its host or an admin. The refusal itself is the same alert |
| D | gateway floods a laptop broker | broker concurrency and rate caps in its ceiling; the operator's own ceilings on request and response sizes ([16](16-operations.md)) |
| D | a broker stops reading to hold the gateway's writes, or cancels uploads to use up its session's window | a message it doesn't take within `KELSO_TUNNEL_SEND_TIMEOUT` ends the session; a cancelled upload gives its share of the window back ([06](06-broker-protocol-and-grants.md#transport)) |
| E | a broker revoked or moved while it connects keeps its session | admission is read again once the session is registered, and a session ends with the broker's certificate unless it was renewed |
| S, I | whoever has a copy of a broker's folder, from a lost disk or an old backup, connects as that broker | accepted: the copy has the broker's key, and its expired certificate [still renews itself](06-broker-protocol-and-grants.md#registration), so waiting doesn't end it. With the keyring in it, the copy also opens the stored credentials without any gateway. **Revoke the broker** when a disk or a backup is lost, and end its credentials at the services. A renewal after expiry is in the audit log as `broker.renewed_after_expiry`: one for a broker that was never off is such a copy |
| E | grant replay, or a grant for another broker | `aud` = broker id, `exp - iat ≤ 60 s`, single-use `gid`, grants issued before broker boot refused |
| E | approval replayed for a new call | v1: the approval is gateway state, consumed when its grants are signed; a grant is single-use and bound to one request. Later broker-verified evidence names one broker, carries a nonce and is consumed at the broker ([06](06-broker-protocol-and-grants.md#approval-statement-and-checks)) |
| T | gateway swaps a connection onto an attacker's account | the account pin refuses a credential or OAuth result for another service account; only the local operator can move it ([06](06-broker-protocol-and-grants.md#who-can-change-it)) |
| E | gateway creates a sibling connection with a wide ceiling and binds the same account through silent OAuth re-consent | account index: one connection per `(connector, account id)` per broker unless the local operator allows sharing; over-the-tunnel creation clipped to the creation cap ([06](06-broker-protocol-and-grants.md#account-pin-and-the-account-index)) |

### TB3 → TB4: broker to services

| Threat | Example | Mitigation |
|---|---|---|
| S | DNS spoofing sends the credential elsewhere | TLS verification; fence checked on the parsed URL before injection; resolve-then-connect to the checked address ([06](06-broker-protocol-and-grants.md#outbound)) |
| T | redirect to a host outside the fence | no cross-host redirects; each redirect re-checked against the fence |
| I | SSRF into the broker's network (metadata endpoints, internal admin panels) | deny link-local and metadata always; private, loopback, CGNAT and ULA ranges only for hosts the fence names |
| D | service rate limits exhausted by one agent | per-connection budgets with interactive/background priority |
| D | a hostile mail server fills the broker's memory with an endless answer or reply, body structures nested thousands deep, or a UID range of a few bytes that names billions | settings bound an answer's size and nesting and a reply's size as they are read, and a range is measured before it is expanded ([32](32-mail.md#response-size)) |
| D | a service stops reading its WebSocket stream | a write it doesn't take within the read timeout closes the stream, which reconnects |
| E | a read op or a read-only connection used to write | ceiling and manifest routes: the broker refuses non-read methods/paths on `read` connections whatever the grant says |
| E | a typed history is requested without the app permission it needs | the broker decides the manifest's tied use from the credential's app and consumer; hosted own use needs the operator's entry, and outside products stay closed through a customer's app. The gateway makes the same decision before approval ([40](40-oauth-app-use.md#permitted-use)) |
| T | a Slack history page changes or cannot be read faithfully | timestamp positions rather than service offsets; bounded pages, safe errors for unreadable lists, fixed approved end, and `complete` beside the applicable `not_covered` warnings ([39](39-long-reads.md)) |

### Content (TB4 → TB1): what services return

| Threat | Example | Mitigation |
|---|---|---|
| T | injected instructions in an issue comment steer the agent | taint by provenance → approval for outward writes; screening adds friction; random-keyed delimiters ([10](10-content-pipeline.md)) |
| I | one-time codes, secrets, personal data reach the agent's context and its model provider | filters: OTP item classification, secret detectors, PII paths and detectors, pseudonyms ([10](10-content-pipeline.md#filters)). They find what they recognise and can miss some; a person may let codes and secrets through, marked (`sensitive: mark`, [below](#malicious-connector-or-mcp-server)) |
| T | forged markers (`[PERSON_3]`, `[kelso:…]`) planted in source text | marker look-alikes escaped before markers are inserted; detokeniser accepts only labels issued to this work session |
| I | text made to look like a MIME message or HTTP response, so that what follows the headers is not read | detectors read such text both decoded and as it is; a part they can't read counts as unscreened, or is withheld under a `never_pass` lock ([10](10-content-pipeline.md#normalisation)) |
| T | hidden text (zero-width, tag characters, BiDi, HTML comments) | normalisation flags hidden text as a deterministic rule hit |

### TB5: plugins and signed config

| Threat | Example | Mitigation |
|---|---|---|
| T | the author of a signed config bundle (planned) pushes a permissive policy | off by default; a widening item waits for an admin of the workspace, whatever signed it; each applied bundle is an audit entry ([15](15-open-vs-cloud.md#signed-config)) |
| I | a model plugin sees content | plugin data flows are explicit settings shown in the UI and logged |
| E | a judge plugin approves a floor action | the judge can resolve only `ask_judge`; floor outcomes need a human ([07](07-policy-model.md#floor)) |
| T | a compromised screening service or model plugin returns crafted offsets or verdicts | offsets are bounds-checked against the field and can only remove or mark text; verdicts can raise taint, never lower it; a failing or absurd answer counts as unscreened (`taint: high`) ([10](10-content-pipeline.md#budgets-and-fail-modes)) |
| E | such a bundle sends content to a new model service | a changed data flow is a widening, as above |

## Abuse cases

### Compromised agent

*The agent runs attacker-controlled instructions with a valid token.*

- **Can:** call what its token and policy allow without approval; read everything those allow; create approval
  requests (spam).
- **Cannot:** exceed its token's constraints (intersection of the act chain), such as only reading on one connection, whatever the
  policy allows; approve its own requests; see
  credentials; write outward after reading untrusted content without approval (taint); read OTPs or secrets that
  filters recognise, unless a person lets them through (`sensitive: mark`); widen anything by editing policy (needs an admin with passkey step-up).
- **Detection:** per-session anomaly signals (approval-request rate, denied-call rate) can be derived from the audit
  log.
- **Residual:** data the agent may read and send to its own model provider; abuse of allowed-without-approval
  writes. Keep `allow` rules narrow; start agents on `approve-writes` presets.

A [handover](05-identity-and-tokens.md#handing-an-agent-over) changes ownership with the person's confirmation and an owner or admin's
acceptance. Its login limits remain, but the confirmed connection choice replaces the old selection, and policy rules about the former
person can stop holding. The accepting administrator sees affected restrictive rules and how to retain them, derived again in the
confirmation. The former identity is not kept as a hidden policy bound. Old credentials end, and copies already on the agent's machine
go with it; kelso's old personal records do not become the workspace agent's records.

### Compromised gateway

*The attacker controls one gateway process and its database role, with honest brokers.* This is the case the broker
split exists for. Here is what the design does and doesn't deliver against it.

**It can still:**

1. **Execute actions through the broker within fences and ceilings.** In v1, approvals live only in the gateway and
   the broker checks no human approval. The gateway signs grants, so it can run any request the connection's ceiling
   and fence allow, writes included, without anyone approving it. It can also show anything on its own pages and get
   approvals for something other than what it runs. **Broker-verified approvals close this later**
   ([06](06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement)). Until then, the ceiling
   is the limit: keep `access`, `ops`, `raw` and `mcp` as narrow as the agents need. On a single-URL GraphQL API
   (Linear), where reads and writes share one route, the broker holds a read-only ceiling through the manifest's
   document pins: a read grant can carry only its op's fixed queries, never a mutation
   ([09](09-connectors.md#manifest)). A read-only credential (Linear's `read` scope) makes the service refuse writes
   as well; an API key has its user's full rights, so for a read-only connection prefer the narrow credential.
2. **Read everything the ceilings let connections read.** Reads would not be evidence-gated even with the later
   feature.
3. **Read and alter content in transit.** That includes rewriting responses to steer agents, then presenting the
   writes that follow for approval.
4. **Forge decisions and sign grants.** Brokers run them within their ceilings.
5. **Act on personal connections as their owner.** The chain root in a grant is the gateway's word. Later,
   broker-verified approvals require evidence from the owner on personal connections.
6. **Connect a new account up to the creation cap.** Through a consent flow, which is silent for an account that is
   signed in to the browser and already authorised the app (for example a personal GitHub account next to a work
   one), the gateway can get a connection for an account no connection holds yet. That connection gets at most the
   cap's ceiling: read-only by the broker command's default. A fresh local passkey installation permits changes in
   the creation cap but selects confirmed mode: each new connection requires the owner's exact record, checked by
   the broker before it exists. Existing installs are not changed. Where the host allowed changes for new connections
   without confirmed mode (the interactive installer's host choice,
   `kelso-broker join --allow-changes`), it can write and upload there, send any request inside the fence and
   call the service's own tools, whatever the permission settings say. In a broker pool the host allows that for each
   managing app (`kelso-broker pool managing-app allow APP --allow-changes`), and no message can choose another app's cap
   ([37](37-managed-workspaces.md#the-creation-cap-of-an-app)).
7. **Divert credentials entered through gateway-served paths.** It can enrol a broker it controls and seal pasted
   tokens or web-started OAuth to it, or capture a pasted token before sealing
   ([06](06-broker-protocol-and-grants.md#broker-enrolment)). An OAuth app secret entered in the web admin is among
   them; one set on the broker host is not
   ([06](06-broker-protocol-and-grants.md#oauth-apps-and-callback-routing)). With the secret, it can exchange codes
   it relays for accounts that already authorised the app, unless the provider enforces PKCE.
8. **Read the pseudonym vault and approval inputs.** It holds the workspace keys through KeyWrapper.
9. **Suppress or rewrite future audit entries.** It can't rewrite cosigned history.
10. **Deceive an owner who is adding a self-hosted connection.** A connection on a host its provider doesn't run is
   created over the tunnel only with an owner's passkey assertion over the exact connection, which the broker
   verifies against the owner passkeys it pinned. The gateway can't forge one, but while it serves the admin page it
   can show one host and ask the passkey to confirm another: the passkey signs a hash. The credential pasted next is
   in the same page's hands anyway (item 7); `kelso-broker connection add` trusts nothing the gateway serves
   ([26](26-owner-confirmed-connections.md#security-analysis)).
11. **Deny service.** It can narrow ceilings and disable connections. All of that is narrowing, so
   brokers accept it, log it and the admin can reverse it locally.
12. **Get round a provider's rule about AI agents.** Whether an agent is behind a call is the gateway's word in the grant; the
   broker refuses an agent's call by its own manifest, but can't tell a false word
   ([09](09-connectors.md#a-providers-rule)). It widens nothing else.

Two planned parts of [27](27-platforms-and-tenancy.md) would change this list: remote widening lets the gateway raise a
ceiling that only the tunnel ever set, up to the creation cap, and an admin window lets a stolen web session make
ordinary widening admin changes while it is open.

**It cannot**, in v1:

- **read or exfiltrate service credentials.** Existing ones are only in broker stores, and no message returns them;
- **send a credential outside its fence**, or **change fences, fence-shaping config, manifests or ceilings
  upward**. These are broker-local state, and widening needs the local operator
  ([06](06-broker-protocol-and-grants.md#who-can-change-it));
- **create a connection on a host of its choosing.** A new connection's host is a manifest's own host, a host the
  manifest names as run by the provider (`*.atlassian.net`, `gitlab.com`), or one an owner confirmed with a passkey
  the broker pinned at join or by the local operator
  ([26](26-owner-confirmed-connections.md));
- **swap a connection onto another account.** The account pin refuses a credential or OAuth result for a different
  service account, and only the local operator can move it;
- **open a second, wider connection to an account that is already connected.** The broker's account index refuses to
  pin an account that another connection holds, even after a silent OAuth re-consent, and connections created over the
  tunnel are clipped to the locally set creation cap (default read-only)
  ([06](06-broker-protocol-and-grants.md#account-pin-and-the-account-index)). This holds because the OAuth app is a
  confidential client whose secret only the broker knows: no tunnel action reads the `app` slot, and an app set on the
  broker host can't be replaced over the tunnel, so the gateway can't exchange a silently re-issued code itself or at
  a broker it enrolled (an app secret entered in the web admin is exposed as item 7 says)
  ([06](06-broker-protocol-and-grants.md#oauth-apps-and-callback-routing));
- **replay a grant** or **make a broker exceed its ceiling**;
- **rewrite audit history already cosigned by witnesses**, or hide that the broker's receipt log and the gateway log
  disagree, when the receipts are kept somewhere the gateway doesn't control.

**Response:**

1. Follow [Runbook: gateway host compromised](../security/host-compromise.md): rotate the root and identity keys,
   rotate the signing keys with `kelso-gateway keys rotate-signing --purpose all --revoke-previous`, and re-pin the
   grant keys locally on **every** broker. The [signing keys threat model](../security/signing-keys.md) says what
   each key lets its holder forge.
2. Compare broker receipts with the log: `kelso-broker receipts export` on every broker host, then
   `kelso audit reconcile --broker brk_… --receipts FILE` for each ([12](12-audit-log.md#reconciliation)). A receipt
   without an entry is an action the gateway hid, a poll receipt without a batch or summary (`poll_unlogged`) a poll
   it hid, `op_mismatch` or `con_mismatch` an execution it described as another op or connection (receipts from `v: 2`;
   those from brokers before R2 carry neither), and `consumer_mismatch` one it described as another app's than it told
   the broker (`v: 4`). `content_missing` is an execution whose account, answer and hosts it doesn't show: the broker's
   log alone no longer names them, only that something else was signed. `redacted_not_personal` is an entry it redacts
   for you on a connection you may read; check the connections in `withheld_receipts` yourself too. A result that stays
   `incomplete` across the gateway's checkpoints means the gateway is not logging what the broker does: treat that as
   this compromise too. An upload in `files_unfinished` has an entry that doesn't describe its file: the gateway says it
   stopped while the upload ran. Compare the entry's `started` with when it really stopped.
3. Check the connections' service account ids and the broker-local change log (`kelso-broker state log`, or
   `--export` for a signed copy) for changes made during the incident. Review the broker receipts for writes that no
   human approved.
4. Revoke and re-enter credentials that were entered through gateway-served paths during the incident.
5. Publish an advisory.

**Design consequence.** In v1, the broker protects credentials, not actions. The strongest v1 settings are:

- narrow ceilings: read-only connections where agents only read, short `ops` lists, `raw: deny`, `mcp: deny`;
- credentials entered only through local paths or the CLI;
- receipts kept somewhere the gateway doesn't control.

A gateway and a broker run by different parties (P3) need broker-verified approvals to protect actions as well.

Planned ([40](40-oauth-app-use.md#what-the-broker-cant-know)): in an ordinary workspace on a hosted install a
compromised gateway could also name another product as the caller, if the host allows that product there and the
person has consented to it, or show the person a wrong name before a sign-in. In a managed workspace the broker knows
the product and refuses.

Part of this is there already: the gateway signs for whom a sign-in begins, and the broker records it. In an ordinary
workspace a compromised gateway can have a consent recorded for the wrong consumer: for the workspace, or for a
product of the host's list. Such an entry permits nothing that is refused without it, but it refuses a sign-in for
another consumer on this connection, and on a hosted install also their calls, until the credential is deleted or
replaced by a pasted token. A compromised gateway can also end an entry: it begins a sign-in without saying for whom,
as an older gateway does, and has a person finish it. **What it had recorded stays** after the gateway is clean again.
So the operator can see and withdraw it on the broker's host, where the gateway can't hide it
([40](40-oauth-app-use.md#what-an-entry-cant-do)). In a managed workspace the broker ignores what the gateway signs.
Every other grant can name somebody too: only what the gateway said, and a compromised one can name anybody. The
broker refuses by it: whoever withdrew, and on a hosted install whoever the credential wasn't made for. **That holds
against apps and products, not against a compromised gateway,** which can name one that is permitted. The list itself
can only be changed on the host. So can whether the broker [serves other people's
workspaces](40-oauth-app-use.md#standalone-or-hosted): a gateway only learns it, and can't loosen the broker's rules.

**A pasted credential passes the gateway sealed, and the broker takes each sealed entry for one change only**
([06](06-broker-protocol-and-grants.md#a-sealed-entry-is-for-one-change)). So a compromised gateway can't use an entry
the broker has seen to put an old credential back over a newer one, or to end the workspace's withdrawal. Nor one it
held back: each entry is sealed with a number that the broker gave out shortly before, and that ends after ten
minutes, with a withdrawal, with a newer credential in the slot and when the broker restarts or is restored from a
backup. **Not guaranteed:** that an entry arrives at once. While nothing else happens on the connection, the gateway
can hold one back for those ten minutes, and it counts as entered when it comes. It can also drop an entry, or make
people enter it again. And all of this is about what was sealed honestly: a page that the gateway serves sees what is
typed in it. Whoever suspects the gateway enters credentials on the broker's host and ends the old ones at the
service.

Also planned: while an authorization can't be ended at the service, the broker keeps its credential sealed for [up to
7 days](40-oauth-app-use.md#revoking-at-the-service). No grant can use it. Whoever takes over the broker or its keys
in that time has it, as every other credential there.

**Servers named by a customer need the pool host's admission**
([37](37-managed-workspaces.md#admission-of-servers-for-typed-sign-in)). The local host list closes mail,
Mattermost and self-run GitLab by default. It can admit public servers and/or exact trusted origins, including
private servers. Only a listed protocol/host/port gets a private-address exception; public mode cannot inherit
one from another connection. Every DNS answer and the address at connect time still pass the network guard,
including its always-forbidden and operator-added ranges. The setting does not widen a connector's fence or
turn off TLS. A guarded dialer re-reads admission after resolution and after connecting; a changed admission/private decision
refuses the result and closes an opened connection before returning it. Each staged adapter must also
check preparation, activation and use, including reused connections, before its sign-in method is offered.
Staged Mattermost/GitLab tokens use a fresh HTTP/1 connection and recheck its original admission/private decision
after TLS before any credential is sent; Mattermost socket reads/writes keep that check, and use of streamed
content rechecks admission. GitLab token rights that cannot be read remain unknown as in ordinary pasted entry,
not an invented scope; known scopes restrict operations and the same product consent. The probes only read
identity/token metadata. Another hostname is another account namespace, not proof of an instance move; explicit
reconnect refuses it. Copied tokens are forgotten locally, with manual revocation instructions, not revoked at
the service where other integrations may share them. Gateway-served JavaScript retains the limits above.

**A token or mail password that a product's customer enters on the connect page** is encrypted there for the pool's broker
([37](37-managed-workspaces.md#the-form-for-a-token)). The gateway's database, logs and events hold at most the ciphertext, which
opens for one try of one session and one server. The customer trusts the operator's gateway to serve the honest script, as with
every page of kelso. The product never sees it. The page tells only its own browser whose account it was.

**The server that this person types** is a question to the pool's broker, and the answers are fixed codes. A name that leads to a
private or forbidden address gets the same answer as one that doesn't exist, so the page doesn't say which names the network of the pool's host
knows. Where only some servers are admitted, another name is refused before it is looked up. Three things remain. How long an
answer takes can still tell a little. With a list, whoever types a name learns whether it is on it. And a session can ask 40 times,
but nothing limits how many sessions a person starts. For mail
these questions name a port too. Public admission covers only the usual ports of mail, so that strangers can't use the pool's host to
find the open ports of others.

**Mail passwords can be guessed,** unlike tokens. Whoever can connect an account in a product can type any address, and the five
tries count for one session. With many sessions they can try leaked or common passwords on the mailboxes of others, from the address of the pool's host.
Only the provider's own limits stand against that today, and it would block the pool's host. A limit across sessions is open
([37](37-managed-workspaces.md#the-form-for-a-token)).

To find a mailbox's servers the gateway looks only at the domain of its address, in a table of its own, and asks nobody.

### A gateway that serves several workspaces

The gateway process sets the workspace for RLS itself ([11](11-data-model-and-keys.md#workspace-isolation)), so RLS is
a guard against bugs, not against a compromised process. The process can also use the keys of every workspace it
serves. **One compromised gateway therefore reaches all of its workspaces**: content in transit, pseudonym vaults,
approval inputs, and grant signing within each workspace's ceilings.

What limits it is the number of workspaces per gateway and per root key, and brokers run by someone else, which keep
their credentials (P3). A proxy that hands out per-workspace key access per request would help only if its authority
came from something the gateway doesn't hold; every request token is signed by keys the gateway uses, so it isn't part
of the design.

### An app that runs managed workspaces

A managed user's identity and account reads use the token's authenticated workspace and verified acting user. The
view contains only that person's accepted personal accounts, narrowed by token selection and the live connector
ceiling. Pending proposals, other users and shared connections are absent. Ordinary registered apps still require
ordinary app consent. The product's management key alone can disconnect an account; reading it grants no credential
mutation or destruction authority.

Watches of the managing app in its own workspace rely on the live managed authority rather than ordinary-app
consent rows. Users and derived helpers keep their narrower rights. The gateway checks source proposals and
renewals and each batch and delivery; a disconnected broker may continue service reads until its standing lease
ends (at most 24 hours), but that work is not handed out under ended authority. Source removal and stop epochs
prevent an app restart from silently reviving an ended watch ([23](23-events-and-watches.md#source-records)).
Event delivery and ordinary reads choose the same taint session: agents raise their writing session, and a
managing app's own tokens use its live automation setting, including tokens issued before it changed. The session and
read references are marked for only the events selected at the final hand-out, after its last live check; unread
stream buffers and refused deliveries create neither mark.

Partly built ([37](37-managed-workspaces.md), [ADR-0061](../adr/0061-managed-workspaces.md)). An outside product runs
workspaces for customers who have no kelso account. Management, the user assertion grant and client-signed approvals
work, and people connect accounts on the gateway's [own page](37-managed-workspaces.md#the-page-and-its-routes). Assertions use only registered act keys, the exact issuer, strict profile claims,
app-wide durable replay records and DPoP. Ownership precedes state, user and ceiling checks; an hourly user place is taken
before issuing a token. New assertions keep separate reader and agent work and never clear accumulated taint or marks.
A copied database backup still forgets later replay records and state. Before serving outside products again, the
operator runs the offline [`admin restored` command](37-managed-workspaces.md#after-a-restore): managed authority ends,
apps stop and both histories change together. The command first ends open connect sessions with the runtime logins
and commits their broker cleanup, without broker contact; interruption and retry cannot revive ended sessions.
Starting an app requires operator review; its product repeats its own
removals before customer work. Earlier managed signatures remain refused after the app starts. Home and ordinary
workspace authority is unchanged. Matching old backups cannot reveal their own lost intentions; the command and the
product's durable ledger supply that boundary. Independent audit-pin admission evidence remains a later addition.

Enrolment and healthy background-round completions wake activation locally, with a one-second wake delay. A wake is
only a request to recheck readiness: activation still verifies the committed pool store and every background job.
Periodic discovery recovers a lost wake after a gateway stops.

Managed client approvals use the same statement and decision checks as ordinary client approvals
([35](35-client-approvals.md#in-a-managed-workspace)). The operator's approval scope and live act keys replace a
workspace registration's setting and keys. Global replay is spent before the workspace commit, which also keeps its
own replay check: failure can require a fresh signature, but cannot approve a call twice. No transaction or role spans
the identity and workspace sides. A stop or narrowing continues to invalidate held calls before execution.

| Attacker | Can | Can't |
|---|---|---|
| The product itself, or whoever holds its **act** key | act and approve as any of its users, within the ceiling the operator set and for at most as many different users an hour as it allows | exceed the ceiling; reach other workspaces; read a credential; connect or destroy an account with this key |
| Whoever holds its **manage** key | create workspaces; change their policy within the ceiling; suspend its workspaces; delete them and destroy credentials, up to the operator's hourly limit; run connect sessions; retire the product's keys | call operations or approve; read a credential; raise the ceiling |
| Someone who sends their own connect link to a victim | get the victim to sign in at the service | use the account, if the product completes the session only for the user signed in to it: until then the broker keeps the credential unusable, then deletes it |
| A product that skips that check | put one person's account into another person's workspace | do it in another product's workspaces |
| Whoever restores an old backup, or profits from one | bring back what was destroyed since, if database, stores and store keys are all restored to the same old state | do it with a store alone: a pool opens none before it has [learned what was destroyed](37-managed-workspaces.md#after-a-restore); resume a stopped app |
| A compromised gateway | what [it can today](#compromised-gateway), in every managed workspace; enrol workspaces for a known app; destroy credentials, or a workspace's whole store; connect an account that is limited in one workspace again in another, up to the app's cap | widen an account by destroying and reconnecting it in its workspace; exceed a limit set on the pool host; move a workspace to another app; choose or set the OAuth app that people sign in with; read a credential |

The pool store separates staged ciphertext from live credentials. Calls, checks, refresh and ordinary reports read only
the live bucket. Stage and activation check ownership and account limits in their committing transactions; cancellation,
expiry and numbered destruction retire an attempt, and key cleanup covers staged ciphertext too. Durable retry outcomes
hold no account metadata. A committed activation remains the decision after replacement or destruction, with current
access reported separately. The staged OAuth/tunnel handler is built for managed pool stores.

The gateway's durable session engine binds a one-use link to one
browser cookie, checks the broker's exact OAuth state, and accepts a completion code only with the named person.
Links, cookies and completion codes are stored as hashes; private callback inputs and account metadata are encrypted
under workspace data keys. Disposable callback and unaccepted account data have a separate envelope, erased at every
final decision, including bulk endings and when a pool is unreachable. Completed sessions keep their accepted account.
Product reads expose account data only after activation and the final session commit. A lost broker answer repeats
the original staging binding, without another exchange or a new deadline. A lost browser return can be replaced only
by a deliberate same-cookie, same-origin POST before acceptance; it invalidates the former code, keeps the deadline,
and grants no authority to another browser or to the product. Unchanged polls do not write or re-encrypt. Rounds
enforce all local endings before up to eight concurrent broker calls, dispatch oldest waiting work first and stop
within their deadline, so one slow pool does not postpone other sessions' local endings. User removal and
disconnect record cancellation and cleanup with the end of access. Restore can cancel every open session without
broker contact; a late activation is retired through its generation rather than reviving a cancelled session.
An unknown-number drop settles the original bound attempt without new sign-in authority, including after app stop,
user removal or loss of the connection record. A never-begun cancellation is kept only through the maximum grant and
clock window; begin checks its signed expiry again under the store lock before allocation.
Host-only settings register exact HTTPS return addresses and permitted connectors, and re-encode bounded logo images.
They grant no permission to use an OAuth app: the pool host still controls that choice. The real port signs live actions
only for the stored user and manager, keeps proposed accounts private until accepted completion, and records a fixed
retirement for a late activation. Policy initialization checks the locked connection row in its own transaction;
ended rows add no entry. Keeper reconciliation removes an abandoned unpublished proposal's entry and default locks
from the latest locked policy, independently of session retention, without changing published accounts or owners'
separate permission entries.

The page is reached by people who were sent a link, so it trusts nothing but its own form and cookie. Opening a link
changes nothing, which makes previews and scanners harmless. Only a form from the page's own origin starts a session, and
it ties the session to this browser: a passed-on link that was used shows a stranger nothing of the session, and a
callback without the cookie changes nothing, whatever `state` it brings. The return goes only to the registered address
kept with the session, never to one from the request. It brings no reason and no account data, and the code is made once by
the callback's own navigation. What the service or the product chose as text is escaped; the page loads nothing from elsewhere
and can't be framed. It has a script only where a token is pasted: kelso's own, allowed by its hash. Two limits remain.
The content policy lets forms lead to any https address, because browsers apply it to redirects too; the page's forms have fixed targets. And a victim who presses "Start" on an
attacker's unused link and signs in has done so in their own browser: only the product's check of who returns stops
that, as the table says.

The operator limits all of this with the app's ceiling, its cap on the pool host, and `admin managing-apps stop`. With
`admin managed-workspaces` they suspend or delete a single workspace, and the app can't take that back. Both need the
gateway's host.

**Whoever has the gateway's host can have a changed audit log count as the true one** (`admin audit-pin --adopt`), or
let a deletion go on without a signed log. They have the keys that seal the pin, so the command gives them no new
power. It verifies the log by itself and records the decision first, but the name in it is what they typed. Somebody
who can only write to the database can do neither. What still proves a change is a checkpoint that a client or an
export kept.

**A deleted workspace keeps its credentials for the grace period,** 7 days, and until the steps after it are done; a missing
confirmation or a failed step can keep it waiting. This holds for every workspace, not only for a managed one. During these days it is as with a
suspended workspace: kelso refuses every call, but the refusal is the gateway's. Whoever controls the gateway can still use
the connections within their ceilings, and whoever controls the broker can read the credentials. That is the price of a
restore that gives the connections back. Who doesn't want to pay it disconnects the connections before the deletion, or has
their credentials removed at the broker. For a managed workspace the product can also disconnect them during these days, or
skip the grace period where the operator allows that.

After the grace period the gateway now finishes the deletion, including orders held by an earlier build. An expired order
cannot be restored. Before starting the upgraded gateway the operator can inspect these with `admin managed-workspaces list
--state deleting`; startup logs name them. Confirmed pool credentials and browser profiles, workspace keys and rows go for
good, and the audit log later. The seal rechecks present and former pool stores under row and epoch locks; a known return
before it requires removal again and invalidates an earlier settlement. After the seal the record is history.
An operator's settlement leaves destruction unconfirmed. Backups and copies people kept can
remain, and access at the services is not revoked. No deletion route for an ordinary workspace owner is added.

Two parts of this exist at the broker. An account keeps its limit when its connection is destroyed, so reconnecting it
in the same workspace widens nothing. One thing isn't proved: a sign-in in a slot without an identity probe, such as a
service's own MCP server, can be for another account than the connection's, and then works within the limits of the
connection's account. And a pool's store takes the order to
[destroy a credential](37-managed-workspaces.md#destroying-a-credential), which a compromised gateway could give for
every credential there, and nothing brings them back. A grant is no protection against it, because the gateway signs the
grants; it only keeps an order from another workspace or broker out. A broker that people run themselves refuses the
order, and so does the store of an ordinary workspace in a pool. Such a broker's keys are out of reach of a pool's store,
and no command opens a pool's store yet.

Built so far of the app's own access: a token for the management routes, of a type that no other route takes. A stolen one
is of no use without the key of its DPoP proofs, ends after 5 minutes, and ends at once when the app is stopped or the
**manage** key it came from is retired. All it opens yet is the list of the app's keys and retiring them, and making the
app's workspaces, reading them, setting their policy, never looser than the ceiling, suspending, deleting and restoring
them, adding and removing their users, and listing and disconnecting those users' accounts. A thief of the key can therefore
loosen a workspace as far as the ceiling allows, make workspaces without a limit, and
stop the product's customers from working. Deletions are limited by the hour and can be taken back for 7 days, unless the
operator lets the app skip that time. Removing a user or disconnecting an account destroys credentials and can't be taken
back: the people have to sign in again. The same hourly limit holds for it, but it counts workspaces, not accounts. All of it is logged with the app and
the key: what concerns a workspace as a whole in the operator's log, users and accounts in the workspace's own.

### Compromised broker

*The attacker controls one broker host.*

- **Can:** read every credential of that broker group and use it directly at the services, outside kelso.
- **Cannot:** affect other groups or workspaces; mint kelso tokens; approve requests; alter the gateway's audit log.
- **A broker pool** ([37](37-managed-workspaces.md#broker-pool)) serves many workspaces from one process.
  Whoever controls it reads the credentials of all of them, whatever their separate stores and keys. Revoking it ends the pool
  and its stores' tunnels, but not an ordinary broker that was paired in another workspace with the same key: that one is
  revoked there. A copy of the pool's folder is as good as the pool, as a broker's is: its expired certificate still renews itself.
  The gateway lets in only the one that connected last and logs each such renewal, and revoking the pool ends both.
  With `pool repin --grant-keys` the pool's host has every store trust the grant keys that the gateway has at that moment. Whoever
  has the gateway's identity key then too can give all of them keys of their own, so that key is replaced first. The gateway can't
  start this itself.
- **Limits by design:** keep groups small (one per network or person); scope service tokens narrowly at the
  service; prefer short-lived OAuth over long-lived PATs; broker store KEK in OS keychain, TPM or KMS rather than
  a file where possible ([11](11-data-model-and-keys.md#key-hierarchy)).
- **Response:** revoke the broker, rotate the group's credentials at each service (`kelso` lists exactly which,
  with the services' revocation endpoints).

### Malicious connector or MCP server

- **First-party connectors** are reviewed code in the repo. Their manifests (fence, routes, effects) are checked
  by the broker independently of the connector code.
- **Third-party connectors** run in the gateway process only if installed by an admin from a signed bundle. The
  bundle declares its fence. The broker still enforces fence and ceiling, so a malicious connector can misuse what
  the connection allows but cannot exfiltrate the credential ([09](09-connectors.md#third-party-connectors)).
- **Third-party MCP servers** run sandboxed next to the broker with a dummy credential. Egress goes only through
  the broker's proxy (fence, method gate per tool class, leak scan). Tools are pinned by definition hash, start
  unclassified and denied, and are re-reviewed on change. Tool descriptions are screened as untrusted text
  ([09](09-connectors.md#tier-2-sandboxed-mcp-servers)).
- **A remembered protocol is not authority.** A cached MCP version is bound to the connection, server id and exact
  endpoint. It skips discovery only: each action still checks the fence, credential, tool definition and grant. A removed
  connection cannot acquire an orphan cache entry from an in-flight negotiation.
- **A service's confirmation** is untrusted content shown only to an eligible person, as plain text with visible
  controls and original choice positions. The ordinary confirmation binds the exact display and selection. Unknown
  or lasting choices additionally need connection-settings permission, checked again at decision. Service text never
  creates an agent tool, rule or standing permission. Opaque continuation state remains sealed at the broker; question,
  journal and result are sealed with the workspace key and removed with it. A response is bound to the exact call,
  endpoint, definition and sign-in lineage, with current rights and consent checked before one atomic dispatch.
  Late and duplicate answers do not repeat it. Recovery retrieves known retained results; uncertain execution remains
  unknown. Retained content uses its actual sign-in origin and the requesting agent's current delivery checks. A
  compromised service can still ask a misleading question or retain a permission differently from its documentation;
  kelso's own policy continues to apply. See [08](08-approvals.md#the-services-own-question).
- **A question the client cannot preserve.** Confirmation parsing bounds size, question and choice counts, rejects
  ambiguous JSON and unsupported schemas, and preserves every supported label and description. Opaque continuation
  state is separate from the human-readable value and cannot escape through its JSON encoding or formatting. The
  broker advertises confirmation support only after negotiating the complete person-facing protocol with the gateway; on
  a live session also only for a call the gateway can hold. Unsupported forms are refused clearly, on a live session with
  a bounded number of protocol errors in the running call
  ([ADR-0068](../adr/0068-service-confirmations.md)).
- **A service that keeps its call open.** A live question holds a stream to the service for as long as a person thinks. So
  their number is bounded per connection and per broker store, one service can't take every place, and a waiting stream
  buffers little. A question the gateway gives up frees its place at once. With 16 questions waiting or 64 records kept for
  a connection, the broker doesn't tell the service that it can ask. A service that then runs the tool unasked, rather than
  refuse it, runs the next call without its own question, and an agent can bring that about by leaving questions open. So a
  service's question is no replacement for a rule of kelso's: kelso's own policy still decides each call. The answer
  goes once, to the request that asked, on its own session. A service that cancels, ends or floods its stream, or a broker restart, ends the question without an answer, and the call is unknown, never repeated.
  The notice of such an end carries an id and a fixed reason; the authenticated tunnel supplies broker and run, so a
  broker can end only its own questions, and a lost notice doesn't let a late answer through
  ([08](08-approvals.md#a-question-on-a-live-session)).
- **Tools without a review.** With `pinned`, a tool nobody pinned asks at least, also at a server no pattern describes. An owner may let a service's own tools run on any definition (`tool_definitions: any`,
  [30](30-agent-permissions.md#how-far-allow-reaches)). Then a server that changes what a tool does, or what its
  description tells the agent, is not stopped. What holds: the class comes from the pattern for the tool's name, never
  from the server; the broker's ceiling, its check of the class and its fence; the screening of descriptions and answers;
  and the log, which has the hash of the definition that ran. That is a record, not a check.
- **Codes and keys let through.** Under `sensitive: mark` ([10](10-content-pipeline.md#sensitive-text)), which *Full access*
  sets, sign-in codes, sign-in links and keys that a service returns reach the agent and its model provider. Whoever steers
  such an agent can use them, for example to sign in to another account of the person. What holds: the connection's own
  credential and kelso's own tokens never pass where kelso recognises them (it can't look into archives, unknown encodings
  or parts beyond the limit); every other find is marked in the answer and in the log, which keeps the mark and not
  the text; turning it on needs a passkey that names it, is never done in setup mode, and doesn't happen by itself to a connection
  that exists.
- **Changes nobody described.** Under `unknown: allow` a raw request or tool call that kelso can't classify runs without a
  person where every write category is allowed, and its login may change things (`ops:write`). Where a single action or a rule on actions is stricter it asks, since it may be
  that action; a rule that allows `op.known: false` lifts that. An unknown read may be one that is refused by name. The broker's ceiling, the fence, the protection against steering where it
  is on, and the log hold.
- **Declared reads** (R2, [09](09-connectors.md#declared-reads)): connector code reads before the decision or for a
  preview only through read ops its manifest declares. The gateway prepares each request against the read op's
  routes and signs a read grant for that op; the broker checks the same, so a compromised connector can't reach a
  route outside its declared lookup set, nor send a write while a call is held. Each is decided by policy as the
  requester's own call of the read op (rules, modes, taint gate, masking guard), so a declared read reaches nothing
  the requester couldn't read itself. They are rate limited per connection and principal, capped per entry point
  and audited. The answers go to op code; a preview's are screened as the read op's output before the approver sees
  them; what Run returns of them is screened as the calling op's output. An approved call whose lookup-resolved
  targets changed since the approval is refused.
- **Residual (declared-read lookups):** lookups run at Describe, before the call's own decision, and also for dry
  runs, policy explain and watch re-evaluation. Their outcome (resolved, `target_unresolved`) and latency tell the
  caller whether an object exists. Since each lookup is decided as the requester's read of the read op, this
  reveals nothing a direct read wouldn't, but the call's own deny comes after it.
- **Residual:** a classified "read" tool returning poisoned content; covered by the content pipeline.

### Prompt injection

The model of [10](10-content-pipeline.md): the agent, not kelso, interprets text. kelso can (a) shape and label
what it returns, (b) remember what a session read, and (c) gate what it may do next. Only (c) holds against an
adaptive attacker.

| Attacker goal | Channel | Control |
|---|---|---|
| exfiltrate private data | outward writes (mail, chat, public comments, gists, calendar invites to outsiders) | taint → `ask`; confidentiality label vs audience shown in the approval preview |
| exfiltrate via URLs | links and images in write bodies | URL policy in tainted sessions (allowlisted hosts, long query strings flagged) |
| unauthorised action | merge, delete, transition | policy + floor: critical ops ask a human by default |
| persistence or worming | injected text copied into new artifacts | approval previews highlight text copied from other sources' fields |
| hide from the human | instructions addressed to the reader | not detectable in general; the audit log and previews are the backstop |

### Approver deception

An agent, or text it copied, tries to make a harmful write look harmless in the approval preview:

- confusable characters in targets (`acme/apі` with a Cyrillic `і`);
- recipients that differ only by look-alike characters;
- BiDi or zero-width tricks in bodies;
- a payload placed after the part a summary shows.

Controls:

- The normaliser runs on outbound write content and on every `bind` value shown in previews.
- Confusables and mixed scripts in targets are flagged against targets the session has used before.
- Hidden characters are shown as visible escapes.
- A field covered by `rh` or `bh` is never truncated without a visible "truncated, show all" marker
  ([10](10-content-pipeline.md#outbound-checks)).
- Approval notifications ([ADR-0054](../adr/0054-approval-notifications.md)) carry no text an outsider or an agent
  wrote: by default a count and a link to the approvals page; at the opt-in `names` level also registered app and
  agent names (only letters, digits, spaces, `_` and `-`, so never a link or a domain) and action-category codes.
  A lock screen can't be used to show "tap to approve the security fix", and the link carries no approval id or
  decision token: approving stays on the approval page, with a passkey. The message that accesses end soon has a count, a
  time and a link to the home page, and the same kind of names at the `names` level.

### Sandbox escape on a broker host

A tier-2 MCP server that escapes its sandbox gets the `kelso-sandboxd` user on the broker host. It doesn't get the
broker's process, store or keys when OS users are separated. A kernel exploit would get them, though. So hosts that
hold high-value credentials should run tier-2 servers on a separate broker group
([06](06-broker-protocol-and-grants.md#tier-2-mcp-servers-next-to-the-broker)).

### First-account permission choice

The first-account form selects Full access as its visible initial draft only for an unset workspace. Saving it still
requires the permission API's own passkey review. Existing settings remain unless the owner chooses a change; an
unchanged choice causes no write or confirmation. The connection record's signature cannot authorize that policy
change or a credential payload. Changing the choice discards a prepared connection review, and a failed create
leaves a saved policy visible. The credential keeps its separate confirmation, including the receiving broker and
slot. The page never makes an agent key or handles its login: pairing does that on the agent's machine.

### A signed-in browser

([38](38-browser-sessions.md), [ADR-0062](../adr/0062-browser-sessions.md)). An agent that may open a browser
profile can do everything the accounts signed in there can do, and the rules for single operations don't apply. kelso
decides who opens it, for how long, and ends it. A page can steer the agent, and kelso doesn't see the page.
With "Full access" nobody is asked before an agent opens one ([38](38-browser-sessions.md#settings)).

- **A compromised gateway can** open every profile that the broker's ceiling allows, and use the addresses of running
  sessions, which pass through it. It can't get the provider's key.
- **The provider can** see and use everything in the profiles it keeps, and what people type there.
- **A stolen session address** is the agent until the session ends at the provider. It is a bearer secret, since browser
  tools have no DPoP.
- **Ending access** stops kelso from handing out anything more and asks the provider to end the session. An agent that is
  connected directly keeps the browser until the provider has done so. If kelso or the provider is down, only the
  provider's own time limit ends it, where there is one.
- **With kelso's own worker** ([38, annex](38-browser-host.md)), the gateway carries the agent's CDP messages, the
  pictures of the screen and what a person types, as streams in the worker's outbound connection. It doesn't parse,
  store or log them, but a compromised gateway can read and change them, typed passwords included. The worker's own
  limits (private addresses, sessions at once, memory and processes) still hold against it; the sites a profile allows
  don't, because the gateway names them.
- **Websites in one browser** share its keyboard. Letters that a US keyboard doesn't have get keys for a while. No page
  can read those, and they are emptied before another site gets keys, except where a page changes or takes the focus by
  itself within a second of the last letter: it could learn a little of what was typed just before
  ([38](38-browser-sessions.md)). A page always gets what is typed into it.
- **Image inputs** use pinned bases and source commits and dated, signed Debian package indexes. The build exports
  package/source inventories and complete copyright records, and the JPEG runtime keeps only its required plugins.
  This is traceability, not a byte-identical rebuild promise or an automatic Chromium update; published image refreshes
  are separate work. Gateway and broker reproducibility is unchanged.
- **A compromised worker** has every profile on it, what people type into it, and the machine's Docker, which on Linux with
  rootful Docker is root. It can invent events and claim that a browser has ended. Its certificate opens nothing at a broker,
  another worker or as a person, and a stream names a session, never an address.
- **A worker enrols as a broker does,** with the workspace's broker CA. The records keep the two apart: a worker's key opens
  only the link of workers, and a broker's or a pool's key never opens it. A join token for the same machine carries the
  fingerprint of the key it is for, so a leaked one is worth nothing; one for another machine needs the code typed by a
  person who read it there. A compromised gateway can let in a worker of its own.
- **A lease that ran out** ends access to a worker's browser, and frees its profile only when the worker confirms that the
  browser is gone, or somebody says that the worker doesn't come back.
- **A start or an end without a clear answer** frees its profile by itself only by a confirmed end or a limit the provider
  itself enforces. If a person releases the profile after the warning, or a provider breaks its own limit, a browser of it
  can run after the profile was given to somebody else. Then two browsers run in one profile until the late one is found and ended, and newer
  sign-ins can be replaced ([38](38-browser-sessions.md#when-an-unclear-start-frees-the-profile)).

The person's live viewer uses a response-header sandbox with an opaque origin on the gateway's origin; an error has the
same sandbox. It displays bounded JPEG images through `createImageBitmap` and a canvas, never site HTML. Its first
WebSocket message consumes a short-lived, profile-bound one-time secret; `Origin: null` alone permits nothing. The viewer
has no API access, cookies, forms, popups or top navigation, and the gateway checks whether its input may pass.
Using the gateway origin removes the extra origin boundary if a browser bug breaks the viewer's opaque sandbox. The response-header sandbox and restrictive CSP otherwise isolate its bounded image viewer from gateway storage and APIs.
Separate viewer origins can be added later. Pictures and keys are not stored or logged; the audit records only the
person's sign-in to the profile. Each viewer also retains its own issuing login and its limits: signing that login out
ends the viewer, while the originating login's browser can stay available. Full authority is rechecked at most one second
apart; the worker checks its control and wanted-state number for each input, and ending or replacing a session closes
the stream. Pointer movement is coalesced rather than taking database locks per event. Paste is plain text, bounded and
never sent as a remote clipboard shortcut. A viewer lost in a reload or a bad connection can be replaced without ending
that session.

[38](38-browser-sessions.md#threats) has the full table. The CLI wrapper gives one live local process ownership of an identical browser request with an operating-system
lock. Automatic cleanup preserves person control under the gateway's profile lock, and neither an unread output pipe
nor descendants of a command without a controlling terminal can keep cancellation from reaching session cleanup.
The terminal's foreground group keeps shell job control intact, including with piped input. Normal completion leaves
intentional background work alone; on Windows descendants are not stopped, but their browser access ends with the
session. Diagnostic masking treats only the address's scheme and host as public; private path/query prefixes stay masked.
For a gateway whose certificate tools don't know, the wrapper [relays](38-browser-sessions.md#relay-in-the-cli) on loopback: other users of the
computer and web pages lack its secret and reach nothing, and the command never gets the gateway's token. Programs of the same
user can read the secret, as they can read the CLI's login.

Profile management admits only people: the owner of a personal profile or an owner/admin for a shared one. Active
membership and current roles are held before the profile lock for mutations, including activation after policy creation.
Setup carries only public gateway identity and worker selection through the existing verified CLI sign-in and an ordinary
profile-page address. Its update wait reads only a count of sign-ins, not names or sites. A final look before graceful
shutdown reduces interruptions; a page opened during the update may need reopening.

Worker selection never borrows another person's personal worker. Removal never publishes personal settings to other
admins: exceptional run review is a separate, minimal projection outside the ordinary list. Manual release holds current
membership and roles before the profile and preserves only the existing orphaned/removed-run exception. Metadata lists ask nobody for approval. Create, delete,
resume, wider sites and explicit uncertain-provider release require a touch; existing connection permissions still govern
agents. Site settings are snapshots for each session, not a way to alter a browser already running. A numbered deletion
state stops that browser first, deletes only its profile and retains a tombstone. The gateway records destruction only
on an explicit successful answer at the current number, not on a stopped browser or a delayed older answer. A manager can dismiss the removed record without turning that into a destruction confirmation. Providers,
backups and an unavailable worker can retain data; the page and CLI name what is unconfirmed.

### Upstream confirmations

In the `upstream` confirmation mode ([05](05-identity-and-tokens.md#confirmations),
[ADR-0027](../adr/0027-confirmations-without-passkeys.md)) a fresh sign-in at the workspace's OIDC provider replaces the
passkey for step-ups and approvals. The provider joins the trust base for confirmations.

| Threat | Control | What remains |
|---|---|---|
| a provider administrator, or someone who took over the provider, confirms as any user | the trade-off the admin accepts, stated before the switch; every confirmation is an audit entry with the ID token and the provider key, and every refused one is a `confirm.failed` entry; `floor_passkey: on` adds the user's passkey for floor actions, every widening policy activation, turning the two-person rule off, and the confirmation settings | **accepted** in this mode for everything below the floor (and for the floor while `floor_passkey` is off); `passkey` mode keeps the provider out of confirmations |
| phished or reused provider password | by default `amr_any` or `acr_any` must be set and an `amr` of only `pwd` is refused; they can require the provider's phishing-resistant or multi-factor methods | with `allow_password_only` (an explicit, displayed acknowledgement), a password alone confirms |
| an ID token for one statement used for another, or twice | the nonce is derived from purpose, challenge id and bound value; the challenge is single-use; each accepted ID token is consumed once | none known |
| a stale provider session confirms without the person | `prompt=login`, `max_age=0`, and `auth_time` must be after the challenge was created (skew 30 s, at most 120 s) and after the link's last accepted `auth_time`, so one authentication confirms one challenge; a token without `auth_time` is refused | a provider that signs users in silently (integrated single sign-on) gives a fresh `auth_time` without the person; `amr_any` limited to interactive methods excludes it. A provider that lies about `auth_time` is a compromised provider (first row) |
| a callback URL replayed or forwarded to another browser | `state` is single-use; the callback needs the browser's binder cookie whose hash the challenge holds; query responses only; PKCE | none known |
| a flood of forged callbacks keeps people from signing in | the budget all addresses share is spent only by callbacks whose `state` the gateway did not hand out; each address keeps its own limit | someone who shares the attacker's address waits with them |
| the person is tricked into "signing in again" for an action they didn't start | a challenge starts only from a same-origin `POST` on the page that shows the statement; 5 min lifetime; the provider page is a plain re-login | the provider's page doesn't show what is confirmed (kelso's page does, as in `passkey` mode) |
| downgrade: an attacker picks the weaker method | the method is exclusive per workspace; the other method is refused; no fallback when the provider is down; changing the method or weakening its checks is a widening confirmed in the current method and approved by a second owner or admin, logged and announced; turning `floor_passkey` off also needs the passkey, from both people; issuer and client changes are host-only in `upstream` mode | the host operator can switch the method, as they can print an enrol code. With `floor_passkey` off, the provider can impersonate the second person too, so the second person is no defence against the provider |
| provider mix-up, or a provider endpoint redirected elsewhere | one issuer per workspace, `iss` checked exactly, the discovery document's `issuer` equal to the configured one, the RFC 9207 `iss` parameter when advertised; egress only to the hosts pinned from discovery, a new host is a widening | none known |
| forged evidence in the audit log | offline verification checks the ID token against the provider key the gateway logged (`upstream.key_seen`) before the decision; `--check-jwks` compares it with the provider's published keys | a compromised gateway can log a key of its own and forge upstream evidence; offline verification is only as good as the provider key and the gateway's record of it. Passkey evidence needs a registered credential instead |
| the ID token kept in the audit log | `scope=openid` only, so few claims; shown only in exports and to `verify-approval` run by a person with `audit:read` (for a personal connection, its owner), never in web lists; audit retention of [11](11-data-model-and-keys.md) | it is personal data in a log that can't be erased before its retention ends; until its `exp` (minutes) it is a bearer token some providers accept elsewhere |
| quorum by several users | quorum counts distinct linked users | the provider can impersonate them together (first row) |

Upstream decisions are gateway decisions and never count as broker evidence
([ADR-0022](../adr/0022-broker-verified-approvals-later.md)).

### Events from services

Watches make the broker poll on standing authority, and events carry service content to apps
([23](23-events-and-watches.md#threats), [ADR-0030](../adr/0030-event-ingestion.md)).

| Threat | Control | What remains |
|---|---|---|
| injected text in an event steers the app's agents | events pass the same pipeline as read results; delivery raises the reader's session, and an agent's child session takes the app's taint and that of the events the app hands it, and an app can start no other session, so later writes meet the taint gate | with the protection against steering off (the default, [30](30-agent-permissions.md#protection-against-steering)) the gate raises nothing; an app that hands an agent content without naming it under-taints the agent; a per-app floor narrows it; an app wrongly registered as `interactive` runs a model whose own-token writes aren't gated by taint (the admin's audited attestation) |
| a program says that no AI agent is behind it, though one is | only an admin (for an app) or the person (for a device of their own) can state it, with a step-up, never the program; never for an agent's login, an agent in the chain or `/mcp`; shown with who and when, and logged. kelso can't check it: a false statement stays unnoticed ([05](05-identity-and-tokens.md#the-use-of-a-caller)) |
| an app, or an agent with an access of its own, waits for its work session to end, to write untainted after what it read | the session goes on with the old one's taint and confidentiality mark; a taint raised later by a call of the old one reaches the new one; a lent agent gets no next session at all; a token of an ended session can't be exchanged ([ADR-0063](../adr/0063-an-app-outlives-its-work-session.md)) | a person who connects the app again, or gives the agent a new login, gives it a clean session |
| a connected app is taken for its user, whose principal it acts with | of the user's agents it sees and removes only those it registered itself, and the audit log names it; the user's passkeys, devices, other apps, what ends soon and the start of a link are for the person only; it holds no admin scope and doesn't count as the person's own session | a check that looks only at the principal takes an app for the person, so each new one has to look at the app as well |
| a forgotten app keeps its access | the grant ends when nobody has [used](05-identity-and-tokens.md#whose-use-it-is) it for 30 days or the time that whoever runs kelso set, for which a renewal doesn't count, on revocation, when an admin stops the app, or when its session is closed; `session.created` with `continues` shows every new session | an app that goes on working has no absolute end unless whoever runs kelso sets one (`KELSO_ACCESS_AGE_MAX`) or [the workspace](05-identity-and-tokens.md#a-workspaces-own-limits) does. A longer limit, or `never`, keeps a forgotten one for longer |
| whoever has a stolen refresh token, or an access token that still lives, with its key and, for an app, the app's credentials keeps the access alive: one exchange gives them a token that renews itself, and what they do with it counts as use | each request and renewal reads the whole lineage, so revoking the app's grant or signing out the device ends it at once, and so do disabling the app and closing its session; a call that already runs is judged again before each further order to a broker, so it sends nothing more ([05](05-identity-and-tokens.md#the-live-check)); a disabled user pauses it; two holders of one refresh token meet reuse detection, but not a thief who exchanged once for a token of their own; an exchange never adds rights and is limited in depth; a ceiling (`not_after`) holds | with no ceiling, waiting doesn't end it: a person or an admin has to revoke the login or the app's grant; revoking one exchanged token leaves the others. The device stays in the list of signed-in devices, and the app among the connected ones |
| an agent with an access of its own works on when nobody looks after it any more (proposed, [ADR-0066](../adr/0066-every-access-has-a-life-of-its-own.md)) | a person confirms each such access, so a stolen sign-in can't make one; it ends without use after 30 days, unless the person confirmed that they keep it until they end it (a later login of the same agent or app is then kept without another question, and still takes the person's confirmation or consent to be made), with the person's removal, or when somebody ends it; it keeps its taint for as long as it lives, and a clean session takes a confirmation where the protection against steering is on; the page shows its last use, and before the end the person is told on the page, by the CLI and through their own channel, and afterwards what ended and why, so each of their devices learns the names of what ends soon and what ended, and an app or an agent learns only when its own access ends | a watch on a timer is use, so an agent that still runs doesn't end by itself; whoever stole its key can use it until the person resets it or ends the access |
| an admin's session that was taken over lifts the workspace's limits on accesses, or shortens them to stop everybody's agents | a longer time, or none, takes the admin's passkey, waits for a second person where the two-person rule is on, and brings nothing back that has ended; a shorter one ends no access sooner than in 7 days, unless it had less left, and each person is told; both are in the audit log with who did it | a shorter time takes no passkey, so agents can be stopped after a week if nobody looks; without the two-person rule the admin's passkey alone lifts a limit |
| a program or an agent on the person's machine runs `kelso agent token` and hopes that they confirm a login of its own without reading | the request is made with the person's sign-in, but nothing is given before their confirmation; that names the agent, the machine whose sign-in asks, what it may do, each connection and the end, also where the request leaves them out, and holds for this one request; a denial or no answer leaves nothing | who confirms without reading gives the access; it is on the Devices page and in the audit log, and can be ended there |
| a person was removed at the sign-in provider, and their agents and apps work on (proposed, [ADR-0066](../adr/0066-every-access-has-a-life-of-its-own.md)) | what the provider says stops them all: a refused token, asked for at most once an hour, or a deprovisioning event; so does disabling or removing the person in kelso; whoever runs kelso can demand a fresh sign-in every 7 days for agents and apps too | where kelso has no refresh token from the provider (`--offline-access` is off by default) and gets no events, it hears nothing: by default the agents and apps go on until the person is disabled in kelso as well |
| an agent, or a stolen sign-in, gives an agent that works already more than its person chose | only the person changes it, on the web or after `kelso login --admin`, never the agent; the gateway compares before and after, and anything more needs a confirmation that shows both and holds for that state alone; it can't be more than the person's own login has, and what the agent lent to others gets back no more than it was lent ([05](05-identity-and-tokens.md#limits-on-one-connection)) |
| an agent that may change things on a connection and not read there learns what is in it through its changes | kelso reads only what the connector declares for that change, and only if the login may make it; what was read goes to the approver, and the agent gets the outcome without the service's content; its own reads, raw requests and a service's reading tools are refused there, and so is deciding an approval ([05](05-identity-and-tokens.md#limits-on-one-connection)) | the outcome says whether what the agent names exists, its state, and whether a value it gives is already there |
| whoever has an agent's key goes on after a reset | every token family of the agent is cut off at the confirmation, before the new key exists; helpers, waiting approvals, held calls and file links end, and watches and deliveries are paused; what began under the old key belongs to a revoked access and is refused, also once the new key is bound; only the person can reset, with a code for one use in 10 minutes | orders already signed start for up to 90 seconds more; what was read before stays read; a person talked into giving away the code gives away the agent |
| an operation of many requests goes on after its access was taken away (today; the check before each signed order is proposed) | rights are read when a request comes in; grants live 60 seconds | until it is built, the call's further requests are signed from the first decision |
| a stream delivers content nobody watched | the broker filters stream messages by the watched targets and the ceiling before batching | — |
| one app, a PAT or an agent reads another chain's queue | subscriptions belong to their creating chain; cursors are bound to their subscription | — |
| a compromised gateway makes the broker poll more, or other data | source records are bounded by the connection's ceiling, the manifest's declarative poll specs and an `exp`; each poll runs the broker's verification order and leaves a receipt that reconcile matches with `watch.batch` entries | the gateway sees what the broker returns, as for calls |
| an app floods a service or exhausts its quota | per-principal watch limits (workspace settings, [23](23-events-and-watches.md#limit-settings)), cadence floors per kind, polls capped at a share of each rate group with calls first | quota spent within those caps |
| queued events as a store of service content | encrypted under the workspace key, deleted at ack or after 3–7 days, size caps, crypto-shredded with the workspace | content stays in the gateway up to the TTL |
| a subscriber sees an item its policy denies | the pipeline runs for the subscriber, and policy is checked again at delivery | — |
| forged or replayed webhooks (later) | a webhook only pokes a source; the broker verifies its signature over the raw body; content always comes from the broker's poll | a poke flood costs polls within the same budgets |

### Insider in a team

| Insider move | Control |
|---|---|
| member uses a shared connection beyond their role | policy rules on `principal.roles`; per-connection member lists ([14](14-team-mode.md)) |
| admin uses another user's **personal** connection | personal connections are usable only by act chains rooted at their owner; the rule is in code, not policy, and the grant carries the root principal, which the broker checks. This holds against admins who use the API. It does **not** hold against an admin who controls the gateway host, who can sign any chain and read content in transit. Owners who need that keep the connection on their own broker with a narrow ceiling; owner evidence at the broker comes with the later broker-verified approvals ([14](14-team-mode.md#shared-and-personal-connections)) |
| somebody uses an agent of the workspace to get past what they may do themselves | such an agent has no role and holds no scope to decide or to administer. It reaches only shared connections that it was given, never a personal one, and a member list has to name it. A rule about roles that refuses or asks holds for it, and one that allows doesn't. Only an owner or admin makes one or gives it more, with a confirmation that names its connections; who loses that right, or whose login ends, before the change is stored doesn't get it through. Taking away and ending need no confirmation: a stolen session of an owner or admin could stop such an agent's work, and couldn't give it anything; whoever makes it can still approve its requests where a rule lets them, unless it asks for two people. A watch of its own polls only what it may read, and after a new key waits until an owner or admin lets it go on. Every owner and admin sees all of them and can end them ([05](05-identity-and-tokens.md#agents-of-the-workspace), [07](07-policy-model.md#no-role)) |
| a person's agent is taken over, or comes with more than it seems | only its person can offer it, with a confirmation that names what it keeps; no role and no setting does it for them, also not at their removal. Only an owner or admin accepts, with a confirmation of the same connections and rights, read again in the transaction. It gets no connection that the offer doesn't name, never a personal one, and no right to decide or to administer. Its old key and everything begun with it end at once, so a copy that its person kept opens nothing; its watches wait for an owner or admin. The marks of what it has read go with it. **Not covered:** the program on its machine and what that has kept are as its person left them, also text from their personal connections; and until the code is entered, whoever has the code chooses the machine ([05](05-identity-and-tokens.md#handing-an-agent-over)) |
| admin widens policy to let their agent act unapproved | widening changes need step-up and are audit entries; the two-person rule for policy publication (a choice, offered once there are two admins; [14](14-team-mode.md#approvals-in-a-team)) |
| admin reaches a member's personal connection through approvals, releases or policy | approvals and releases of a personal connection go to its owner only; only the owner widens it, with their own touch; when somebody else loosens the workspace it keeps its permission settings, trusting more authors on it is refused, and every tightening holds for it; what the workspace gave everybody besides (other rules, content rules) the workspace can take back, and the owner is told ([14](14-team-mode.md#personal-connection-privacy)) |
| a connection is renamed, or gets the name another one had | the policy holds ids, so a name carries no right; a name typed into a policy is resolved once, when it is saved, and the diff the person confirms shows the connection it leads to; a change of a connection or a broker group, sent, stepped up for or held in a change set, takes the id only ([07](07-policy-model.md#connections-by-id)) |
| admin tampers with history | witnessed checkpoints; members can run their own witness |
| approver rubber-stamps | approval fatigue metrics, preview-open tracking, no self-approval |
| agent probes policy with `dry_run` to find what passes unapproved | `dry_run` answers only for ops the token may call, counts against the same rate limits, and is logged; the outcome a dry run reveals is what a real call would show anyway |

**A removed connection that still has drafts to delete.** Removing a connection, or a member's leaving, refuses its calls
at the gateway at once, but the broker is told to disable it only when kelso has deleted its drafts at the service
([09](09-connectors.md#items-kelso-keeps-alive)): usually within seconds, else about ten minutes after the broker can be
reached. Until then the gateway can still get the credential used, which only a compromised gateway could turn to
something else. The one op that runs then deletes, names only drafts from the gateway's own record, and can't be called by
an agent; the policy isn't asked, since a denial would let the draft post. The same holds while the connection stands: the
gateway goes on moving a draft to a later time when a stricter rule is saved or its maker loses the connection. To find it,
it reads the account's own scheduled messages in that conversation, shows them to nobody and audits both as its own upkeep.
The answer, the connection's page and the CLI
say while the broker hasn't disabled it (`disabled_at_broker`). Whoever suspects the gateway or the credential
disables the connection instead, before removing it or after: a disabling is never held back, so the broker is told at
once, and the drafts are named instead of deleted. A broker that is away when a connection is disabled or removed is told
when it is back, and again until it has confirmed. A broker that has no such connection says so
(`connection_unknown`, [06](06-broker-protocol-and-grants.md#change-proposals)), and is told again only if it reports the
connection later. A broker that lies about that gains nothing: it could as well claim to have disabled the connection. If
a broker's store comes back from a backup older than a disabling, the broker is told that one again.

### Hosting operator

Whoever runs a gateway for others can, in principle, change what it runs. The design narrows what they can do
unnoticed:

- **Same images:** a hosted kelso runs the public signed images, and publishes the digests it deploys in an
  append-only release log ([17](17-engineering-standards.md#release)).
- **No credential access path:** only a broker can decrypt credentials, and no message returns them. Someone who runs
  their own broker (P3) keeps the credentials entirely.
- **Witnessed logs** (planned): anyone can run `kelso-witness` and detect a rewritten or forked history.
- **Residual:** an operator who also runs the broker (P2) could deploy a modified one and read credentials from memory.
  Release transparency makes that a public lie, not an undetectable act.

### Other workspace on the same gateway

`workspace_id` on every row, forced RLS with `SET LOCAL` in one data-access function, workspace id inside AEAD
associated data, per-workspace keys, per-workspace audit logs, no caches across workspaces (cache keys include the
workspace and the effective policy hash), per-workspace rate limits
([11](11-data-model-and-keys.md#workspace-isolation)).

### Other workspace and its identity provider

One account can be a member of several workspaces ([29](29-workspaces-and-teams.md),
[ADR-0041](../adr/0041-workspaces-and-global-accounts.md)). The cross-workspace attackers and what stops them are in
[29 Security analysis](29-workspaces-and-teams.md#security-analysis); in short:

| Move | Control |
|---|---|
| A's admin, or whoever controls A's identity provider, reaches a member's other workspace B | an upstream sign-in admits only to the workspace it was started for and resolves `(iss, sub)` only among that workspace's links; linking a new sign-in method to an account needs that account's confirmation; a passkey registered through A's provider has `idp:` provenance and reaches only A |
| a token, session grant or confirmation from A is used in B | tokens carry one workspace and are checked against their signing key's workspace; session grants are per workspace; step-up and approval statements bind the workspace |
| a caller of A acts on B through a handler that takes the workspace from the gateway instead of the caller | an operation is closed to other workspaces until it is marked open, a route without a mark stops the start, and a test sends every operation a caller of another workspace; what a credential's locator says only selects where its secret is checked; answers and events are screened under their own workspace's settings, or the strictest |
| a bug or compromised write on the identity side admits someone | admission needs both the identity-side membership index and the workspace-side `users.account_id`; `kelso_app` has no grant on the identity schema and the install's `<schema>_identity` none on workspace tables |
| an admin of A learns a member's other workspaces | account events in A's log never name other workspaces; discovery doesn't disclose accounts. Accepted: a passkey's credential id in several workspaces' logs lets their auditors tell one person is in both |

**The trade:** a stolen `account` passkey (with user verification bypassed) opens every workspace of the account
that accepts passkeys. A workspace that wants its own provider to be the only way in sets `require_sso`; the owner
break-glass refuses passkeys added or recovered in the last 7 days.

### Supply chain

Reproducible builds, SLSA Build L3 provenance, Sigstore signatures, SBOMs, pinned and reviewed dependencies, a
minimal broker dependency set, `govulncheck` in CI, a security review in every pull request
([17](17-engineering-standards.md)).

## Out of scope

- What agents do outside kelso: their own web access, shell, file system, `git push` with local credentials.
  Recommendation: run agents with harness permissions that deny direct network access to services kelso fronts,
  and keep service credentials off agent machines.
- Compromise of the user's own endpoint where their passkeys and kelso tokens live (the OS prompt can be abused by
  malware; mitigated in part by step-up dialogs that show the action). A native program there can also claim any
  WebAuthn origin, so origin pinning at brokers protects only against honest browsers.
- Physical attacks on hardware; side channels in shared cloud hardware.
- Correctness of services' own permission models.

## Residual risk register (top items)

| Risk | Rating | Owner doc |
|---|---|---|
| Data the agent may legitimately read reaches its model provider | accepted; filters reduce it | [10](10-content-pipeline.md) |
| Gateway compromise can run ceiling-allowed requests, writes included, and read all ceiling-allowed data | **high** for P3 until broker-verified approvals ship; medium for self-hosted v1, where the gateway and broker share an operator. Narrow ceilings | [06](06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement) |
| Approver deceived on a gateway-served page | accepted in v1: all approvals are gateway decisions. Later, broker-verified approvals are signed only in an approver the gateway doesn't serve | [06](06-broker-protocol-and-grants.md#approvers-the-gateway-doesnt-serve) |
| Credentials pasted or OAuth-started through the gateway-served UI can be diverted by a compromised gateway | medium; local credential paths for high-value credentials | [06](06-broker-protocol-and-grants.md#putting-a-credential-in) |
| A compromised gateway reaches every workspace it serves | accepted; fewer workspaces per gateway, brokers run elsewhere | [this document](#a-gateway-that-serves-several-workspaces) |
| A product that runs managed workspaces misuses its customers' accounts, or its keys are stolen (planned) | proposed to accept; the operator's ceiling and stop limit it | [37](37-managed-workspaces.md#keys) |
| Sandbox escape on a broker host | medium; separate process and user, separate broker group for tier 2 | [06](06-broker-protocol-and-grants.md#tier-2-mcp-servers-next-to-the-broker) |
| Facts about an item as the service holds it stay visible beside a screened text: sizes (a file's, a draft's, a transfer's in the audit log), and in raw HTTP, GraphQL and MCP answers the service's own hashes and `ETag`s | accepted; typed operations seal such hashes; raw access can be switched off | [10](10-content-pipeline.md), [09](09-connectors.md#switching-raw-requests-off) |
| Classifier false negatives and positives | accepted; never a boundary | [10](10-content-pipeline.md) |
| Approval fatigue | medium; measure and tune | [08](08-approvals.md) |
| Approval notifications tell Telegram, an ntfy server or a webhook receiver (and the phone's lock screen) that and how often approvals wait, that agents, apps or devices of the user end soon and when the first does, and at the `names` level their names and action categories | accepted, chosen per user; the default is a count and a link; the destination is sealed and changing it takes a step-up | [ADR-0054](../adr/0054-approval-notifications.md) |
| Broker host compromise exposes a group's credentials | medium; small groups, short-lived tokens | [06](06-broker-protocol-and-grants.md) |
| A hosting operator could swap broker images | low-medium; release transparency, later attestation; run your own broker | [this document](#hosting-operator) |
| Self-hosted gateway operator (admin with host access) can read personal-connection content in transit and act on it within the ceiling | accepted; stated in [14](14-team-mode.md); owner evidence for writes comes later | [14](14-team-mode.md) |
| In the `upstream` confirmation mode, whoever controls the OIDC provider or a user's provider credentials confirms as that user | accepted by an explicit admin setting; `passkey` mode is the default; `amr`/`acr` requirements narrow it | [ADR-0027](../adr/0027-confirmations-without-passkeys.md) |
| An agent in a signed-in browser goes around the rules for single operations, and the provider sees everything in it (planned) | **high**; who may open a profile, approval where it is on, time limits, accounts with few rights | [38](38-browser-sessions.md#what-kelso-guarantees-and-what-it-doesnt) |
| A compromised gateway reads what passes to kelso's own browser worker, typed passwords included (planned) | **high**; nothing is parsed, stored or logged at the gateway; the worker's own limits | [38, annex](38-browser-host.md#threats) |

### Pool sign-in offers

A pool's existing consent report can describe OAuth sign-in availability even without a credential. App choice follows
the immutable enrolment and the host's list/permissions, never a gateway-supplied product or client. The snapshot
contains only connector/authorization identifiers and product/shared availability, without client ids, product names
or secrets; building it never opens a secret or contacts a provider. Unknown state is explicit. Host app changes notify
open stores, and health reports detect changes independently. The report does not authorize an exchange or a call:
those still check the current host state themselves.

### Staged pool sign-in orders

A Slack read-only staged sign-in can retain accumulated wider service scopes only with a read-only connection
ceiling; broker execution still refuses writes, while account metadata names actual granted rights. Missing scope
metadata remains unknown, and what the person chose still bounds the use, also after the ceiling is raised; raw
requests and operations that declare no scopes are then refused. Bot ownership is checked by team and bot user,
without disclosing the other owner.
Ending one pool store never revokes a shared Slack installation; service-side access may remain.

A pool advertises staging_v1 only with the staged handler and immutable managing-app enrolment. A signed staging hash
binds the session, original connection/owner/authorization/scopes, generation and callback inputs; unknown orders and
fields are refused. The host chooses the OAuth app and may withdraw it before activation. Ordinary OAuth completion
cannot consume a staged authorization. An exchange-start marker is committed before the one-use code leaves the
broker: losing its in-memory state requires a new attempt, never an uncertain second exchange. Private identity
metadata is sealed with its credential, not retained in retry outcomes, and responses are checked against the values
the exchange injected. Read-only retries after record removal cannot activate access; a drop still retires its bound
generation. Neither handler accepts a product/app/account selector from a request.

Sealed staged inputs use a separate advertised capability and entry-number namespace; ordinary put/rotate remains
closed on a managed pool store. The signed digest binds the try, configuration, number and ciphertext. Before an
identity probe, a durable claim reserves one of five service-reaching tries in the original thirty-minute session.
An uncertain send is not replayed; a proven pre-send failure costs no try. Restart destroys unspent numbers but lets
the same durable session prepare another. TLS/transport/refusal codes contain no service text; account metadata
remains with the encrypted credential. Staged product consent without an OAuth app is restricted to that generation
and identity. Telegram's probe proves a bot identity, not human ownership, and sends no message or webhook. Browser
sealing excludes plaintext from the normal gateway handler, not malicious gateway-served JavaScript; a stronger
guarantee requires a separately trusted client/origin and broker identity. The Connect page offers no
sealed inputs yet, only sign-ins at the service.

Mail's staged form is bound per try, including its resolved destination, and its private candidate cannot change a
live connection before activation. A reconnect keeps the canonical server/login/TLS pin and other local settings.
The host admits public destinations once and may add exact trusted private origins; no missing rule is permission.
Preparation, probing, activation and use recheck that admission, including DNS and cached IMAP sessions. Live
connections retain the permission they opened under, rechecked before authentication, reuse and IDLE renewal/checks. TLS and
always-forbidden ranges remain authoritative. Mail probes authenticate for reading and optional sending only;
no test message is sent. Provider defaults/help are shipped public data, matched locally without disclosing an
address to a lookup service; they authorize no destination. Refused-password hints do not assert which account
settings a person has. The normal gateway handler still receives ciphertext only, with the served-page limitation
above unchanged.

### Agent pairing codes

A pairing code does not establish who ran the command. The person must compare requester-chosen name and machine,
the reserved agent id and the key fingerprint with their own terminal before confirming. The page labels names as
somebody else's text and offers denial without a passkey. Its default reaches only that person's own accounts;
shared or other people's accounts require a separate choice. One confirmation binds the exact choice and gateway
review. The code is short-lived, collected once and bound to the initiating key. Pairing never creates a personal
CLI login or transfers a person's key to the agent. Other processes under the same OS user can read the agent's
login directory: use another OS user or a sandbox when that separation is required.

### Shared app limits in a broker pool

Stores whose app can be learned and which use one app in one service workspace contend for the provider's method-group budget. The pool counts
calls, polling and background reads together and gives waiting stores a turn within each class, keeping one pending
turn per store and class rather than a request queue. While both wait, three calls alternate with one poll (urgent before ordinary);
background reads can starve behind sustained calls or polls. A service's 429 wait applies to that shared budget,
capped at ten minutes before a retry; another refusal starts another wait. A store's
narrower ceiling remains its own. Separate pool processes count independently; restarting resets the in-memory
count. These limits protect availability within one pool; they don't create a distributed service-wide counter.
Socket Mode content delivery is disabled in pools until its routing can keep customers apart. Polling remains
available with its stated coverage. Ending one store's access destroys its credential without uninstalling the
shared app. Signed lifecycle events and erasure of kept answers after a service-side uninstall remain later work
([40](40-oauth-app-use.md#the-steps)).

## Service revocation after workspace deletion

Only the release manifest supplies manual revocation guidance: neither a workspace's config nor a broker report can
substitute it. See [37 Access not ended at services](37-managed-workspaces.md) for the retained inventory.
Only a GitHub token obtained by this broker's exchange for this connection, without a refresh pair, is attempted.
Its request uses the release recipe, the original connection fence, the ordinary outbound guard and the OAuth app
secret's stored destination pins. Missing or unknown removal purposes send no request. A marked store is unavailable
for every ordinary use, and its own fixed deadline bounds retention and retries; a restore from before that mark
can retain the unused credential for another window. An error or lost answer never establishes success. Other
services name their manual page, without revealing other uses of the app. Standalone brokers receive no such order.
See [40 Revoking at the service](40-oauth-app-use.md#revoking-at-the-service) for this step's scope and the separate
rules that apply to whole-authorization ending later.
