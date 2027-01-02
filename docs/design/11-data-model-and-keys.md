# 11. Data model, storage, encryption and key management

The gateway stores its state in **Postgres**, with `workspace_id` on every row and forced row-level security.
Secrets the gateway itself must hold are envelope-encrypted per workspace behind a `KeyWrapper` interface. Service
credentials are not here: they live at brokers ([06](06-broker-protocol-and-grants.md#credential-store))
([ADR-0011](../adr/0011-postgres-rls.md), [ADR-0012](../adr/0012-envelope-encryption-keywrapper.md)).

## Tables

All tables have `workspace_id` as the first column of the primary key and of every unique index. Foreign keys include
`workspace_id`, so a row can never point into another workspace. Ids are opaque random strings, never labels.

| Area | Table | Key columns (beyond `workspace_id`, `id`, timestamps) | Encrypted fields |
|---|---|---|---|
| Tenancy | `workspaces` | name, slug, settings, limits, when accesses end (`access_idle_default_s`, `access_idle_max_s`, `access_age_max_s`; the workspace's own: `access_own_idle_max_s`, `access_own_age_max_s`) and the limits last asked for (`access_limits_asked`), when kelso last ran (`alive_at`), what an unclear browser start does to its profile | — |
| Identity | `users` | handle, display name, email (optional), status (`active`, `disabled`, `deleted`): one row per person **per workspace**, which is the membership | — |
| | `roles` | name, built-in flag, permissions (fixed set in the open build) | — |
| | `role_bindings` | user_id, role_id, scope (`workspace` for the whole workspace, or `connection:<id>`) | — |
| | `oidc_links` | user_id, issuer, subject, last_checked_at | `idp_refresh_token` (for the hourly re-check) |
| | `devices`, `agents`, `apps`, `services` | principal records; parent ids; agents: the owner, none for an [agent of the workspace](05-identity-and-tokens.md#agents-of-the-workspace), which has `responsible` and `every_shared` instead; devices: when `without_agent` was stated; apps: redirect URIs, client auth method, JWKS or CIMD URL | app secrets for confidential clients are not stored (private_key_jwt only) |
| | `agent_connections` | agent_id, connection_id: the shared connections an agent of the workspace was given, unless it has `every_shared` | — |
| | `agent_offers` | agent_id, id (`aof_…`), offered_by, every_shared, connections (jsonb: each id with its limit), expires_at: a person's open offer of an agent to the workspace, at most one per agent | — |
| Tokens | `token_families` | principal_id, parent_family_id, level, constraints (jsonb), reach ([05](05-identity-and-tokens.md#what-a-login-reaches)), constraints_version, wsid, dpop_jkt, not_after, not_before, renewed_at, revoked_at, counts_for, last_used_at, use_lag_s, idle_lifted, held_since, told_end, told_idle_s, with_access; when it ends is worked out ([05](05-identity-and-tokens.md#the-clock)) | — |
| | `access_bundles`, `access_bundle_entries`, `agent_bundles`, `token_family_bundles` | a person's saved selections of connections, the bundles an agent was made from (a note), and those a login follows, which each request reads ([05](05-identity-and-tokens.md#access-bundles)) | — |
| | `refresh_tokens` | family_id, secret_hash, rotated_from, used_at | — |
| | `pats` | principal_id, secret_hash, constraints, expires_at | — |
| | `agent_actor_jtis` | agent_id, jti_hash, expires_at: the actor tokens already used for an exchange, until they have expired | — |
| | `work_sessions` | root principal, creator_family_id (the family that created it; joining checks lineage against it), taint, conf_max, expires_at, continued_by (the session it went on in); in a managed workspace deleted 7 days after its end | — |
| | `managed_work` | a user's [work](37-managed-workspaces.md#which-work-session-a-token-has) at a managing app: SHA-256 of the work key with the workspace, app and user, or nothing for the work without one; its own and its agents' session, and their taint and mark once the sessions' rows are gone; last use. Keys are forgotten after 90 days or over the limit | — |
| | `managed_work_users` | user, managing app, until when a key that kelso doesn't know begins at the taint `high` | — |
| Brokers | `broker_groups` | name, labels, auto_approve, required assurance | — |
| | `brokers` | group_id, identity_pub, sealing_pub, status (pending/active/revoked), assurance, version, last_seen, runs (the number of its newest run) | — |
| | `broker_runs` | broker_id, run_id (what the run named itself), run (its number), seen_at; the newest 100 per broker, and older ones while they are connected | — |
| | `broker_consents` | broker_id, run, number: the last report that `credential_consents` comes from, so that an earlier one that arrives late changes nothing | — |
| | `broker_join_tokens` | group_id, secret_hash, expires_at, used_at | — |
| | `broker_sessions` | broker_id, gateway_instance, connected_at, heartbeat_at | — |
| | `store_standings` | broker_id, ordinary, highest (the newest number of a sign-in that is known), permit and the epoch it was made for: only for a store in a [broker pool](37-managed-workspaces.md#pool-and-gateway) | — |
| | `credential_orders` | connection_id, slot, up_to: every sign-in of the slot up to this number is destroyed; an order stays, also when it was carried out. confirmed_at with the pool's epoch at which the store confirmed it | — |
| | `sign_in_places` | connection_id, slot, after: a slot in which a sign-in began, so that there is always room for its order, and how many orders there were when its last sign-in was numbered | — |
| | `sign_ins_under_way` | connection_id, slot, ordered, begun_at: a sign-in whose broker hasn't answered yet, and how many orders for its slot there were when it began. The row goes when the sign-in is settled, when a newer order covers it, or four minutes after it began | — |
| | `scheduled_left` | connection_id, acts_at: a scheduled item that kelso couldn't delete at its service before the credential of a [managed workspace's](37-managed-workspaces.md#destroying-a-credential) connection went. It goes with the workspace, and says nothing of the item | — |
| | `destroyed_connections` | connection_id, destroyed_at: when the store of a [broker pool](37-managed-workspaces.md#destroying-a-credential) first confirmed that everything of an ended connection is destroyed. It stays when a later connection of the pool, a repeat or the next store makes the confirmation in `credential_orders` count no more, and goes with the workspace | — |
| Connections | `connections` | label (unique per workspace), connector, connector_version, scope (shared/personal), owner_user_id, broker_group_id, browser_host_id or browser_provider_id (exactly one), config (jsonb, non-secret), fence (jsonb), env, status, for a browser provider how many browsers there kelso can't tell to be its own ([38](38-browser-sessions.md#finding-forgotten-browsers)) | — |
| | `connection_members` | connection_id, principal or role, access | — |
| | `credential_consents` | connection_id, slot, consents (jsonb): for whom people agreed to the credential and who withdrew, as its broker [last reported](40-oauth-app-use.md#where-it-is-decided) | — |
| | `credentials_sealed` | connection_id, slot, ciphertext, wrapped_dek, key_ref, aad_version, version (only in `gateway-sealed` broker mode; opaque to the gateway) | the whole row is broker-encrypted |
| | `connection_activity` | connection_id, last_ok_at (moved at most once a minute), the last failed call (at, error code, refusal, op, call id, the problem's safe detail as the caller got it, at most 200 characters; a failure of the same code within 5 seconds isn't rewritten), rate_limited_until, how the credential was set (`pasted`/`oauth`), by which user (`credential_set_by`, empty when nobody knows) and its expiry when the broker reports one; written in the call's audit transaction, read by the health view ([22](22-user-interfaces.md)) | — |
| | `mcp_usage` | the calls to a service's MCP server with a [daily limit](09-connectors.md#a-daily-limit): connection_id, server, day, consumer, used; an estimate, kept for 35 days | — |
| | `inbound_hooks` | connection_id, hook_id, scheme, status | `signing_secret` |
| Browsers | `browser_hosts` | name, status (active/paused/removed), events_stored (the last of the host's events that is in the audit log), connection (the number of its newest one) | — |
| | `browser_profiles` | connection_id, allowed hosts, max_file_bytes; at a provider also its project or account and the profile's id there, whether every public site is allowed, what an unclear start does to it, and when it was given up (no provider has an adapter yet); the wanted state with its number, the session whose turn it is, and until when its lease can run ([38, annex](38-browser-host.md#wanted-state)) | — |
| | `browser_runs` | one browser that runs at a provider, or may: provider connection, profile, session, the provider's id for it, state, whether it holds the profile, when its start was sent, its time limit, from when on it is certainly over, since when nobody can tell what it does, who freed its profile, the next look. Committed before the start is sent. Nothing calls the code that writes it yet ([38](38-browser-sessions.md)) | — |
| | `browser_sessions` | connection_id, family_id, work_session_id, approval_id, purpose, start_url (never logged), length, state, end_reason, when it was queued, had its turn and was first used, how long people had control | — |
| Catalog | `op_candidates`, `data_ops` | connection_id, definition (jsonb), definition_hash, classification, status | — |
| | `mcp_servers`, `mcp_tools` | connection_id, image digest, tool, definition_hash, class, status | — |
| Policy | `policy_versions` | version, hash, document (jsonb), author, signed_bundle_id, created_at | — |
| | `policy_active` | version pointer | — |
| Approvals | `approvals` | call_id, requester chain, connection_id, op, dh, rh, bind, summary, preview (jsonb, masked), status, expires_at | `input_sealed` |
| | `approval_decisions` | approval_id, by, level, verdict, evidence (bytes), at | — |
| Content | `pseudonyms` | domain, session_id, type, n, value_mac, first_seen, expires_at | `value_enc` |
| | `withheld_items` | connection_id, origin (for whom and by which credential it came), what it was withheld from (session_id and call_id, or subscription_id and event_id), path, reason, expires_at, shredded_at | `value_enc` (workspace data key, a DEK per value; AAD binds workspace, id, connection, owner and path) |
| | `content_releases` | approval_id, withheld_id, receiving session | — |
| Events | `watches` | owner chain, connection, kind, canonical args, status | — |
| | `sources` | connection, kind, args hash, chain root, cadence, latency cap, `exp`, status (the gateway's mirror of the broker's source records) | — |
| | `watch_batches` | source, broker epoch, seq, batch hash, accepted at (dedupe of re-sent batches) | — |
| | `write_marks` | connection, subject key (SHA-256 over connection, item type and the subject's canonical fields), call, chain root and client, via kind, app, executed_at, expires_at (24 h; swept with batches) — kelso's own writes on watched items, for `actor.via` | — |
| | `subscriptions` | owning chain (root user and client), reader session, system types, content mode, last delivered position, the token family that read last | `data_key_wrapped` (workspace key; destroyed with the subscription) |
| | `event_queue` | subscription, position, event id, taint, expires_at, deliveries | `body_enc` (subscription key; deleted at ack or expiry, 3–7 days) |
| | `read_taints` | chain, reference (event id, item reference or file handle), taint, expires_at (7 days after delivery or read; for `kelso_taint_from` only) | — |
| | `webhook_endpoints` (R2b) | url, event types, status | `signing_secret` |
| Apps | `oauth_clients` | name, redirect URIs, JWKS or JWKS URL, grants, scope and level ceilings, automation, `mint_taint_floor`, status, who stated `without_agent` and when | — |
| | `app_consents` | user, app, scopes, connections, rules (connector ids whose connections the user adds later join `connections`) | — |
| Audit | `audit_entries` | seq, leaf_hash, prev_hash, entry (jsonb, redacted), salt, created_at; **not partitioned** (see below) | — |
| | `audit_checkpoints` | tree_size, root_hash, signed_note, created_at | — |
| | `audit_cosignatures` | checkpoint_id, witness key id, cosignature | — |
| Config | `config_bundles` | planned ([15](15-open-vs-cloud.md#signed-config)): source, version, hash, signature, applied_at | — |
| Keys | `workspace_keys` | purpose (`data`, `token-sign`, `grant-sign`, `log-sign`, `mac`), key_ref, version, status | wrapped private keys when the backend can't hold them |
| Ops | `idempotency_keys`, `rate_counters` (coarse, for quotas) | principal, key, response hash, expires_at | — |

**Users, memberships and roles**:

- A **membership** is a `users` row: a person's presence *in one workspace*, linked by `users.account_id` to a
  global **account** in the separate identity schema (passkeys, verified e-mail, web sessions, the membership
  index), reached only by the install's `<schema>_identity` role through `Store.WithIdentity`; `kelso_app` has no
  grant on it. A request is admitted only when the identity-side index **and** the workspace-side `users` row agree.
  The gateway never joins workspace data across workspaces
  ([29 Storage and RLS](29-workspaces-and-teams.md#storage-and-rls)).
- Passkeys belong to the account (`identity.account_passkeys`, credential ids unique per instance, with provenance).
- **Roles** are rows in `roles`, seeded with the built-in roles ([14](14-team-mode.md#roles)). `role_bindings` gives a
  user a role for the whole workspace or for one connection. v1 seeds one workspace, one owner and one `owner` binding,
  and exposes no team UI.
- `connection_members` stays for principals that are not users (agents, apps) and for per-connection access levels.

**Audit partitioning.** `audit_entries` is a plain table. An install has one workspace, and retention pruning clears
an entry's content and salt in place while its commitment stays, so there is no bulk delete that partitions would
make cheap. Monthly partitioning would come with large installs. Postgres can't partition an existing table in
place, and a partitioned table needs `created_at` in its primary key and in `UNIQUE (workspace_id, seq)`, so that
change is a new table with new keys and a copy, in its own migration. No code may depend on partitions.

The gateway stores **no service content**. The exceptions are short-lived and encrypted: approval inputs (deleted
at the terminal state), withheld items and pseudonyms (deleted at TTL), and queued events (deleted at ack or after
3–7 days, [23](23-events-and-watches.md#the-queue)).

**Withheld items** are sealed by the gateway under the workspace's data key in every placement, self-hosted included:
the gateway is the party that withholds them and the only one that releases them
([08](08-approvals.md#withheld-content-release-and-detokenisation)). A value is deleted when it is released, when
its release is denied, and with its subscription; at its rule's `ttl` (default 30 days) the sweep crypto-shreds it
(the ciphertext and the wrapped DEK go) and keeps a tombstone for 7 days, so a late request says `withheld_expired`.
No copy is kept elsewhere: the approver's preview is rendered from the sealed row when a decider looks, and the
approval row stores only the risk note, so the preview goes with the value. Each subscriber of an event gets its
own withheld ids and rows, even when one screening served several. The sealed plaintext is the value's reading
context, which the release screens again: of the op output only what screening the value depends on (the path to
it, its item, the scope and author fields), with the op, field map and partitions, so its size is the value's and
not the output's, and unrelated content is not kept. The contexts of one output share a budget (8 MiB); a value
past it is not kept. The context is sealed and shredded with the value.

In the `upstream` confirmation mode ([ADR-0027](../adr/0027-confirmations-without-passkeys.md#5-evidence-and-audit))
each decision's audit entry keeps the provider's ID token as evidence. It is personal data of the user (`sub` and
whatever claims the provider adds), kept for the audit retention like the rest of the entry, shown only in audit
exports and to `kelso audit verify-approval` run by a person with `audit:read` (for a personal connection, its owner),
and never in the web admin's lists or member-scoped views. The set of
consumed ID-token hashes is swept once each token's `exp` plus the skew has passed.

## Workspace isolation

```sql
-- every workspace table
ALTER TABLE connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE connections FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON connections
  USING (workspace_id = (SELECT current_setting('kelso.workspace', true)))
  WITH CHECK (workspace_id = (SELECT current_setting('kelso.workspace', true)));
```

- **Roles:** `kelso_owner` owns the schema and runs migrations. `kelso_app` is used by the gateway: neither owner nor
  `BYPASSRLS`. `kelso_audit_ro` is read-only on audit tables, for export jobs. A cross-workspace role
  (`kelso_ops`) exists only for hosted maintenance jobs that need it (partition management, metering). It has no
  access to encrypted columns' keys and is never used by request paths.
- **One data-access function** sets the workspace for a transaction:

  ```go
  // WithWorkspace runs fn in a transaction with kelso.workspace set via set_config(..., true)
  // (equivalent to SET LOCAL), so the value cannot leak across pooled connections.
  func (s *Store) WithWorkspace(ctx context.Context, t WorkspaceID, fn func(q *Queries) error) error
  ```

  `Queries` (generated by sqlc) is reachable only through `WithWorkspace`. A lint rule forbids other uses of the pool.
- **One connection per transaction:** code that holds a transaction must not take a second connection, or holders that
  wait for each other could use up the pool. A call inside one that opens its own gets `store.Join(ctx, q)` and runs
  as a savepoint of the open transaction: it commits or rolls back with it. What must survive a rollback runs after
  the transaction, and what only this process sees of a change (a wake-up, a cached key) waits for the commit
  (`store.AfterCommit`). Questions to the identity side are asked before the transaction.
- **Order of locks:** a transaction that locks more than one of these rows takes them in this order: the broker, its group,
  the owners in `users` by id, then the connections by id, all of them in one statement (`ConnectionLockAll`) before it
  writes the first. An `UPDATE` locks its row too, one of several rows locks them in no defined order, and an insert locks
  the rows it refers to (`FOR KEY SHARE`): a transaction that has locked connections and then inserts takes those rows
  before them (`BrokerGroupHold`, `UserHoldAll`). Two transactions with different orders can wait for each other, and
  Postgres then ends one of them. A state report is stored again then, and also when another transaction took the label of
  one of its new connections, because the broker names a connection that its host added only once. After five tries that
  all failed, or another error, the gateway asks for the connection when a later report names it
  ([06](06-broker-protocol-and-grants.md#change-proposals)). The answer is the record alone: `account_label`,
  `account_kind`, `account_context`, `account_admin`, `app_client_id` and `preset_hint` stay unset, and 06 says what
  brings each back.
  Policy version writes take the workspace's policy advisory lock before owner and connection rows. Connection
  initialization rechecks the row in that transaction. Cleanup of never-published abandoned proposals holds owners,
  then connections by id, and reads their abandonment mark again before changing the latest policy. Connect outcome
  transactions take connection rows before their session and never start a policy write while holding them: policy
  initialization is a separate transaction before publication. Owner permission saves use the policy lock first too.
  A workspace's mark (Deletion and crypto-shredding) is changed in a transaction of its own that has locked no row before,
  and locks none after it but the mark's.
- **What checks it:** builds with the race detector or the `kelso_e2e` tag panic when a goroutine opens a transaction
  while it holds one, without exceptions. A plain `go test` does not check, and no build sees a connection taken by
  another goroutine or without a transaction (a ping, a listener); the bounded wait below covers those.
- **A wait for a connection ends** after 15 s. The transaction that waited has not started; the caller gets
  `transient` with `retry_after`, unless its call may already have reached the broker, and the log names the code
  that waited.
- **Two lines of defence:** every sqlc query also filters by `workspace_id = $1` explicitly. RLS catches any query
  that forgets.
- **`current_setting` inside a sub-select** so Postgres evaluates it once per query, not per row.
- **Views** use `security_invoker = on`. No materialised views over workspace data.
- **Tests run as `kelso_app`**: an isolation suite creates two workspaces and asserts that every repository method,
  called with workspace A, never returns or modifies workspace B's rows. A property test generates random calls
  ([17](17-engineering-standards.md#testing)).
- **Self-hosted** installs start with one default workspace and the same schema, so they can add workspaces
  later without a migration.
- **The identity schema** is outside this policy: its protection is grants (`kelso_app` none on it, the install's
  `<schema>_identity` none on workspace tables) and the confinement of its queries to `WithIdentity`, tested by
  grant reflection and property tests ([29](29-workspaces-and-teams.md#the-identity-schema)).

## Key hierarchy

```mermaid
flowchart TB
  RK[Root key, one per deployment<br/>file keyring · planned: KMS, OpenBao/Vault transit, PKCS#11]
  RK -->|wraps, bound to workspace, purpose, version| KW
  subgraph KW[Workspace keys, stored wrapped in the database: workspace_key_material]
    TK[Workspace key-encryption key<br/>per workspace, per purpose 'data']
    SK1[Workspace token-signing key<br/>Ed25519 / ES256]
    SK2[Workspace grant-signing key<br/>Ed25519]
    SK3[Workspace audit-log key<br/>Ed25519]
    MK[Workspace MAC key<br/>HMAC-SHA-256]
  end
  TK --> D1[DEK per record version<br/>AES-256-GCM]
  D1 --> R1[approval inputs]
  D1 --> R2[pseudonym values, withheld items]
  D1 --> R3[webhook secrets, inbound secrets]
  MK --> M1[pseudonym lookup MACs, cursor sealing, step-up challenges]
  subgraph BRK[Broker, separate KeyWrapper]
    BK[Broker store KEK<br/>keychain · TPM · PKCS#11 · KMS · passphrase file]
    BK --> BD[DEK per credential version]
    BD --> CR[service credentials]
  end
```

- **One root key per deployment wraps each workspace's keys**
  ([ADR-0046](../adr/0046-root-key-and-workspace-keys-in-the-database.md)). The root key never leaves its backend:
  by default the keyring file (0600, refuses to start if group or world-readable), next to the gateway identity key;
  a KMS key or OpenBao/Vault transit is planned. Each workspace's keys (one per purpose and version) are stored in
  the database wrapped by it, with the workspace id, purpose, key id, version and algorithm as associated data (KMS:
  encryption context), so a wrapped key moved to another workspace doesn't open. `envelope` implements `KeyWrapper`
  over `rootkey.Root` and that store; a workspace could get a key of its own behind the same interface.
- **Signing keys are Ed25519 and sign the message itself**. Under ADR-0046 they are workspace keys in the database
  like the others, unwrapped in the gateway's memory while used. They are reached through `keywrap.Signer` by key
  reference ([ADR-0047](../adr/0047-signing-keys-behind-a-signer.md)), so a workspace whose signing keys must stay
  in a KMS or HSM gets them from a non-exporting backend (`signer.Remote`) without a change in callers. Signing is
  pure EdDSA, as COSE `-19` and C2SP signed notes require, never a pre-hash. Where a backend signs, support differs:
  - **AWS KMS** has Ed25519 keys (`ECC_NIST_EDWARDS25519`) since November 2025. Pure Ed25519 means signing algorithm
    `ED25519_SHA_512` with `MessageType: RAW`. The `DIGEST` form is Ed25519ph, which standard COSE and signed-note
    verifiers reject. Raw messages are size-limited, and grants, keysets, checkpoints and approval statements are
    small.
  - **Google Cloud KMS** has pure Ed25519 signing (`EC_SIGN_ED25519`).
  - **Azure Key Vault and Managed HSM** have no Ed25519 keys. On Azure, signing keys live in a PKCS#11 HSM or an
    OpenBao/Vault transit backend, while wrapping keys can still be in Key Vault.
  - OpenBao/Vault transit and PKCS#11 tokens with EdDSA support sign pure Ed25519. Signing keys are never exported
    by any of these backends.
- **DEK per record version**: fresh 256-bit key, AES-256-GCM, random 96-bit nonce. Each DEK encrypts exactly one
  plaintext, so nonce reuse can't happen. The wrapped DEK is stored next to the ciphertext with the `key_ref`
  (backend, key id, version).
- **Gateway and broker never share a KEK.** With a KMS they are separate keys with separate principals, and
  the gateway's principal has no `Decrypt` on broker keys.

- **A broker pool has a MAC key of its own** ([37](37-managed-workspaces.md#the-account-keeps-its-limit)), in the pool's
  key backend. It turns an account into the name its limit is stored under. Older versions stay for lookups, so it is
  never destroyed with a workspace's or a store's keys. Losing it blocks every connection of the pool.

### AEAD framing

Associated data binds a ciphertext to its row. A ciphertext copied to another row, workspace or purpose fails to open.
The framing is length-prefixed so that field boundaries can't be ambiguous (workspace and purpose
included):

```
aad = "kelso.aad.v1" ‖ frame(purpose) ‖ frame(workspace_id) ‖ frame(table) ‖ frame(row_id) ‖ frame(field) ‖ frame(version)
frame(x) = uint32_be(len(x)) ‖ x
```

The broker uses the same framing with purpose `credential` and fields `broker_group, connection_id, slot, kind`.

### KeyWrapper interface

```go
// KeyWrapper is the only code that touches key material. No method returns raw
// key bytes. Implementations: localfile, pkcs11, transit (OpenBao/Vault), and
// cloud KMS adapters (AWS, GCP, Azure), all open (15-open-vs-cloud.md).
type KeyWrapper interface {
	// Wrap encrypts a DEK under the key identified by ref, binding aad.
	Wrap(ctx context.Context, ref KeyRef, dek []byte, aad []byte) (WrappedKey, error)
	// Unwrap reverses Wrap. Fails if aad differs.
	Unwrap(ctx context.Context, w WrappedKey, aad []byte) ([]byte, error)
	// Sign signs a message with an asymmetric key (token, grant, log keys). It takes
	// the message, not a digest: pure Ed25519 hashes internally, and Ed25519ph
	// signatures would not verify as COSE -19 or as C2SP signed notes.
	Sign(ctx context.Context, ref KeyRef, message []byte) ([]byte, error)
	// Public returns the public key for ref (for JWKS, keysets, log verifiers).
	Public(ctx context.Context, ref KeyRef) (crypto.PublicKey, error)
	// MAC computes an HMAC with a symmetric key held by the backend.
	MAC(ctx context.Context, ref KeyRef, purpose string, data []byte) ([]byte, error)
	// Current returns the active key for a workspace and purpose; Rotate creates a new version.
	Current(ctx context.Context, workspace WorkspaceID, purpose Purpose) (KeyRef, error)
	Rotate(ctx context.Context, workspace WorkspaceID, purpose Purpose) (KeyRef, error)
	// Disable makes a workspace's keys unusable at once (crypto-shredding).
	Disable(ctx context.Context, workspace WorkspaceID) error
	// ScheduleDestroy schedules irreversible deletion of a workspace's keys after the
	// backend's waiting period (KMS: 7–30 days); local backends delete at once.
	ScheduleDestroy(ctx context.Context, workspace WorkspaceID, after time.Duration) error
}
```

A [broker pool](37-managed-workspaces.md#destroying-a-credential) needs one thing more of its store's backend: to destroy
the older versions of one key at once (`keywrap.VersionDestroyer`). `localfile` can. A KMS that only schedules a deletion
can't, so a pool's store doesn't open with it.

- Unwrapped DEKs, and unwrapped workspace keys, are cached per workspace in memory for ≤ 5 min (fewer KMS calls);
  every call still reads the key's record, so a disabled or destroyed key stops at once. The cache is zeroed on
  eviction as far as Go allows; the [threat model](04-threat-model.md) does not rely on zeroing.
- Purpose keys are not derived from raw KEK bytes with HKDF: `MAC` and separate keys do that job, because
  a KMS never exports key bytes.

## Rotation

| Key | Schedule | Procedure | Effect |
|---|---|---|---|
| Root key | on demand, and to make shredding reach old backups | `Rotate`, then every workspace's stored keys are rewrapped (`kelso-gateway keys rotate-root`); the old version is retired (`kelso-gateway keys prune-root --backup-retention …`) once no row of any workspace names it and the backup retention has passed ([16](16-operations.md#rotating-and-pruning-the-root-key)) | no downtime; nothing the workspace keys protect changes |
| Workspace data KEKs (`data`, `event-queue`, `file-handle`) | on demand | `kelso-gateway keys rotate-workspace`; the gateway's sweep re-wraps every stored DEK under the new version (ciphertext unchanged), resumably and shared between instances, and disables the old version once no row references it and a 10-minute grace has passed; progress in `keys rewrap status` ([ADR-0053](../adr/0053-mac-and-data-key-rotation.md)) | no downtime |
| MAC and event cursor keys | on demand | `kelso-gateway keys rotate-mac`; what they made, sealed values included ([09](09-connectors.md#catalog-conventions)), names the version (a draft's keyed `sha256` is tried under each that still checks) and keeps checking for a 24-hour overlap | `--revoke-previous`: cursors and remote sign-in tickets in flight fail and a draft's `sha256` or a file's sealed `sha` is a `conflict`; clients start again |
| DEK | per write | new DEK for each new record version | — |
| Token-signing key | 90 days, 1-hour overlap | the gateway rotates on schedule; `kelso-gateway keys rotate-signing --purpose token-sign` on demand; the new key is active at once and JWKS publishes both while the old one overlaps (tokens live ≤ 15 min) | `--revoke-previous`: old tokens stop verifying within 30 s; clients refresh |
| Grant-signing key | 30 days, 7-day overlap | as above (`--purpose grant-sign`); the keyset carrying the new key is signed by the previous key while it overlaps, so brokers follow on the first unknown `kid` ([06](06-broker-protocol-and-grants.md#gateway-keys)) | brokers offline > overlap re-pin locally; after `--revoke-previous` every broker does |
| Audit-log key | yearly | the log's origin line stays; `--purpose log-sign` stages the new key, the next checkpoint is signed by both keys and activates it; witnesses update | verifiers learn the new key from the dual-signed checkpoint; the old key's pinned window closes there |
| Broker store KEK | planned; in a [broker pool](37-managed-workspaces.md#destroying-a-credential)'s store, whenever a credential is destroyed, replaced or deleted | re-wrapped locally on the broker host; the pool's store then destroys the old version | — |
| Broker store MAC key | none | made at its first use in the store's key backend; its digests stay in the store ([23](23-events-and-watches.md#poll-specs)) | with a new key, an item remembered by its digest is delivered once more |
| Broker identity key | planned | the old key signs the new one; until then, join a new broker ([03](03-deployment-and-topology.md#rotation-and-lifecycle)) | — |

## Deletion and crypto-shredding

- **Workspace deletion** removes every row of a workspace, the audit log at a time of its own. No single moment ends all writing by itself: a gateway may be off, or hang in the
  middle of a request, and go on later. So the database keeps two marks for each workspace, and its triggers check them
  before every insert and update, on both sides (`workspace_fences`, and `workspace_removals` in the identity schema):
  - **closed**: nothing new begins, neither a sign-in, a token, an approval, a watch nor a connection. What runs may finish
    and be tidied up. A restore lifts it.
  - **sealed**: nothing is written any more, and the rows may go. It is never lifted, and its row stays for good, so that a
    late write can't bring anything back. No key can be made for the workspace again either.
  - Who writes takes the workspace's advisory lock shared and then reads the mark; who sets a mark takes it alone. So a
    write is committed before the mark, or refused. It needs `READ COMMITTED`, and the triggers refuse anything else.
    On the workspace side a transaction reads an open mark once and notes it in a setting of its own (`kelso.fence_open`),
    because the lock keeps the mark as it is until the transaction ends. Only kelso's own queries run with this login, and
    none of them sets it.
  - On the workspace side the check comes before each statement, not each row. That is enough because a statement can't
    write rows of two workspaces: row-level security refuses a row of another one, and a move there. The identity side has no
    row-level security, so its triggers check each row and refuse to move one to another workspace.
  - Only functions of the schema's owner set a mark, end the keys after the seal (`keys.Manager.Shred`, then `Destroy`) and
    remove rows. They check for themselves what has to come first: the grace period, the confirmation of brokers and browser
    hosts, the end of every recorded call ([12](12-audit-log.md#before-a-call)) and of every browser at a provider
    ([38](38-browser-sessions.md#ending)), a log that is signed to its end. They take
    only a workspace's tables, a limited number of rows at a time, and the install's own workspace never. The audit log
    stays 7 days at least after the deletion began, whoever asks, because it holds the traces of who did it.
  - **A new table** needs no change of `kelso_remove_rows`. It takes every table with the trigger that checks the mark, which
    `kelso_workspace_table` sets, and finds references of a table to itself in the catalog. No later migration replaces it:
    installs can get migrations in different orders, and would end with different versions. The table still needs its place in
    the order of removal (`store/removal.go`); a test fails without it. Rows that must outlive the workspace say so in the
    table's migration: `COMMENT ON TRIGGER kelso_fence ON <table> IS 'stays: <reason>'`. The function then refuses them.
    Rows that belong to the audit log say `'waits for the log: <reason>'` and go with it. Neither kind may refer to a table
    whose rows go earlier. The function takes no partitioned or inherited table, and none that isn't the schema owner's.
    Rows that refer to each other in a circle, in one table or over several, have no order in which they can go: a migration
    that allows it has to bring its own way to resolve it. Tests of the schema fail on each of these.
  - **Beginning** writes the record in `workspace_removals` with an entry for the home workspace's log. From then on the
    [live check](37-managed-workspaces.md#the-ceiling-and-the-stop) refuses every use of the workspace, also of one that no
    app runs, except renewing drafts until the deletion is final, and from then on ending them. Then a managed workspace becomes `deleting`,
    and the workspace's own side is closed. Ordered again, a deletion keeps its times. Only a managed workspace can be
    deleted without the grace period of 7 days, and a repeated order can skip what is left of it, but not an app's order for a
    deletion that the operator ordered too. The record says who ordered it, for this deletion only, and when an operator takes
    over an app's deletion, the home workspace's log has an entry of its own. A restore that ended half way is finished before a
    new deletion begins.
  - **During the grace period** the mark alone keeps everything out: no call is let through and none is signed. Tokens,
    sign-ins and waiting approvals end, and every watch pauses, so that the brokers stop polling for the workspace. A gateway
    does that within a minute. A broker it can't reach goes on until the source runs out, 24 hours at most, and what it sends is
    thrown away. **Nothing is stopped at a broker, ended at a service or destroyed yet**, because none of it could be given
    back: only the broker's own host can enable a connection again. Scheduled drafts are moved on, as during a
    [suspension](37-managed-workspaces.md#background-work-while-suspended). So the credentials stay where they are. Who wants
    one gone at once disconnects that connection before the deletion, or, in a managed workspace, also during these days; with
    a scheduled draft on it the draft has to be deleted first, or it keeps the credential until the deletion is final.
    Whoever runs the broker can remove one there at any time.
  - **Restoring** needs the grace period to run. It first ends what the deletion ends at once, if that hadn't happened yet, so
    that no token, sign-in or approval from before comes back. Then it lifts both marks, the identity side's first. Connections and drafts go on
    as they were, and a managed workspace gets back the state it had. An app can't restore what the operator deleted, or ordered
    to be deleted as well. The database checks the grace period by its own clock when it lifts the mark. What the deletion ended stays ended: people sign in again, approvals are asked for again, and paused
    watches have to be resumed. A sign-in at a service that ran out meanwhile has to be made anew: kelso renews one only when
    it is used. Every step of a deletion carries its number, so that one that comes late ends no sign-in and
    no approval from after a restore.
  - One job takes each deletion from its beginning to the last row, from the record in `workspace_removals`, and finishes a
    restore. It writes down each step when it is done, so after a crash it repeats at most one, and every step can be repeated.
    Each deletion has a turn of one minute in a round. One that hangs is stopped then, and goes behind the others the
    next time, so it doesn't hold them up. A new one begins at the end of that queue, so new ones don't hold up the
    older either. One that fails is tried again after pauses that grow up to 5 minutes, and the others go on
    meanwhile. The job begins within a minute of an order, also of one from another process. The gateway's log names a
    deletion that hangs or fails with the step, and so it does with a deletion that waits for brokers and browser
    hosts to confirm. On startup it names pending deletions whose grace period has already expired before continuing them;
    they cannot be restored. The operator can inspect their restorability with `admin managed-workspaces list --state deleting`
    before starting the upgraded gateway. The steps after the grace period are:
    1. **Final:** from here on a restore is refused, and only then is anything ended that can't be given back. Exactly one of the
       two wins when they meet. Before it, the job signs the log to its end once more, and a log for which that fails stops the
       deletion. It does so during the grace period too, at once and then every hour. When that fails, the gateway's log says at
       once until when the workspace can be restored. A restore begins on the identity side: the other side doesn't know of
       this step.
    2. **Settle:** the calls that still run may end, for 10 minutes. A call records a draft before it makes one, so whatever can
       still appear at a service has its record. Then every connection is stopped for good, except that of a provider with a
       browser that runs or may still run. Calls that still run are counted in the audit log and the oldest is named; the
       seal waits for them.
    3. **Drafts:** what kelso keeps at services is ended there, with the credentials that made it. What can't be ended, because
       its broker is away for instance, is tried for 24 hours after the grace period. Then it is given up. The home
       workspace's log names it with its connection, its id and the time it acts, because the workspace's own log goes. The record
       of the deletion, which is kept for good, has how many of a managed workspace's scheduled items go out, and the connection and
       time of the first 100, for its app ([37](37-managed-workspaces.md#lifecycle)).
    4. **Browsers:** the deletion waits until no [browser at a provider](38-browser-sessions.md#ending) runs or may still run,
       by the rule of the seal, and then stops the connections that were left for them. Without the provider's key nothing
       could end such a browser, so this wait has no limit; an operator can say that a browser is gone.
    5. **Credentials:** the workspace's store in a [broker pool](37-managed-workspaces.md#destroying-a-credential) is removed with
       every credential in it. The job orders that in every round and goes on when the pool has said, at its present connection,
       that the store is gone. The database looks for that itself, in the step that records it. A pool that stays away holds the
       deletion up, and the gateway's log says so; the operator can revoke the pool and settle the store
       ([16](16-operations.md)). A store that a backup brings back later is ordered removed again, also when nothing else is left
       of the workspace. Ending the authorizations at their services before that is planned
       ([40](40-oauth-app-use.md#revoking-at-the-service)), for up to 7 days. With it the last credential can go about 15 days
       after the deletion began.
    6. **What people keep themselves:** a broker that people run takes no order to destroy, because a gateway that was taken over
       could use one, so nothing waits for it and whoever runs it deletes the credentials there. Browser profiles on a
       [browser host](38-browser-sessions.md) of the workspace's own are different: every such host gets the order to delete them
       and confirms it ([38, annex](38-browser-host.md#setting-up), The end of a workspace). The order goes out before the one to
       the pool, so that neither keeps the other's credentials when it is away. A host that is away holds the deletion up, and the
       gateway's log names it, until it confirms or somebody says that it doesn't come back.
       The record then says of the credentials what kelso knows: `destroyed`, with the time, when pools and browser hosts
       confirmed all of them;
       `not_confirmed`, without a time, when somebody else had some, when the operator settled a store or gave up a pool that had
       one, or when a browser host is gone with its profiles; `none` when nobody had any. The home workspace's log has an entry
       with that word and with how many connections had their authorization ended at the service: none yet.
       All this comes only when no connection of the workspace can be used any more: closing the workspace refuses no call.
    7. **Seal:** the identity-side database function locks present and former stores, then their pools' epochs, before the
       fence and deletion record. Every managed store must have a confirmation at its pool's current epoch or an operator's
       settlement. A return before this decision takes back the outside result and its credential proof: the job orders removal
       again and names the wait as before. A settlement made before a reported return no longer counts. A return after the seal
       is removed again, but the deletion record stays historical. The seal also waits until every recorded call has ended
       ([12](12-audit-log.md#before-a-call)). Then the log's last entries
       get their numbers and a last checkpoint, and both sides are sealed. The record keeps that checkpoint and the log's
       public keys, and the home workspace's log its size and root hash. So a log that stays, and an export up to that size,
       can be verified when every key of the workspace is gone.
    8. **Keys:** disabled, then destroyed. Each gateway then removes its own pin of the log ([12](12-audit-log.md)), also one
       that was off meanwhile.
    9. **Rows:** all but the log's. The workspace's own row stays with the log, without its name and settings. Accounts stay, and
       so do addresses, unverified if only the workspace's provider had vouched for them; a passkey that only it had vouched
       for goes, and the sign-ins made with it end. The job then looks into every table of the schema for a row that is left.
       A managed workspace is `deleted` from here on, and nothing is kept of its `external_id`
       ([37](37-managed-workspaces.md#lifecycle)).
    10. **Log:** when its own time has come, the rest.
  - A workspace gets no other background work once both sides are sealed, because every write there is refused. Until then
    it goes on, also after the identity side, which is sealed first: it ends the calls that the seal waits for. The job
    belongs to the home workspace, so that a deletion also ends when the workspace has already left the directory.
  - **A log that can't be signed to its end** stops the deletion of its workspace, because afterwards nobody could tell
    what it said. A pin from an older backup is no such case: it moves to the stored checkpoint if a pinned key signed
    that one and it is consistent with the pin. When the pin is lost, or the log isn't what the gateway signed, an
    operator has to decide, on the gateway's host and with their name. `kelso-gateway admin audit-pin --workspace
    <workspace>` says what is wrong with a log, and refuses both decisions for one that can be signed:
    - `--adopt` takes the log as it is ([12](12-audit-log.md#when-the-gateway-cant-sign)).
    - `--go-on-without` lets the deletion go on without a signed log. The deletion's record keeps who decided it, when and
      why, and from which entry on no checkpoint vouches for the log (`unsigned_by`, `unsigned_at`, `unsigned_why`,
      `unsigned_from`). The home workspace's log has an entry with the same (`workspace.log_given_up`). That number is the
      entry after the pinned checkpoint if the log still extends it, and 1 if the pin is lost or the log is another. The
      decision counts for this deletion only, so a restore voids it. The job still signs the log if that works again.
      Otherwise the record has an empty checkpoint, never that of another log, and the entry for the seal says
      `log_unsigned`: nobody can verify that log afterwards. Only the login of the identity side can write this
      decision, so whoever has only the one that writes to the log can't do without its signature.
  - **How long the log stays** is said when the deletion begins: 7 days from then, for every workspace, and in any case
    until the steps before have been done. A sealed log isn't pruned any more, so it must not stay longer than an operator
    keeps the content of entries, which is 35 days at least ([12](12-audit-log.md#retention-pruning-and-erasure)). Until it
    goes, single contents can be taken out of it, with a record in the home workspace's log
    ([12](12-audit-log.md#contents-of-a-sealed-log)).
  - **The account of somebody who was only in this workspace** stays, as after leaving the last workspace
    ([29](29-workspaces-and-teams.md#account)): it is the person's, and they can delete it (planned). Nothing removes
    it by itself.
  - This guards against bugs, wrong ids and late writers. A gateway that was taken over has both logins and could take the
    steps itself, but no sooner than the times allow.

  Database backups taken before still hold the wrapped keys: they become unreadable for that workspace once the root key
  version that wrapped them is retired, after the backup retention window
  ([ADR-0046](../adr/0046-root-key-and-workspace-keys-in-the-database.md#threat-model-notes)). A workspace with a
  dedicated KMS key schedules its destruction instead (7–30 days per provider). Brokers of the workspace are told to
  wipe. kelso doesn't revoke credentials at the services: shredding removes kelso's copy, and a token stays valid at its
  service until it is revoked there.
- **Personal data erasure:** audit entries keep only redacted summaries, with a salt per entry
  ([12](12-audit-log.md#erasure)). Erasing an entry's body keeps the log verifiable.

## Backups

- Postgres backups (`pg_dump` or physical, PITR) contain only ciphertext for every secret field, and the workspace
  keys wrapped by the root key. They are useless without the root key, so its backend's backup is separate and kept
  elsewhere.
- Self-hosted: a dump of the database, and an export of the keyring by
  `kelso-gateway keys export --to-recovery-key`, sealed (HPKE) to the X25519 recovery key
  ([16](16-operations.md#backup-and-restore)). The owner makes that key in the web admin after enrolment, in the
  browser, and sees it once; the gateway keeps only its public half
  ([ADR-0045](../adr/0045-recovery-key-handover-in-the-web-admin.md)). `keys restore` opens the export.
- A database restore for outside products needs the offline
  [`admin restored` step](16-operations.md#backup-and-restore) before any gateway serves. It changes both histories and
  resets managed authority; an ordinary home installation needs no additional command.
- Brokers: an export of the store sealed to a recovery public key is planned. Until then a lost broker is rebuilt by
  re-connecting its credentials.

## SQLite later

A single-binary install for laptops and single-board computers is planned ([roadmap](../roadmap.md)). The storage
layer is repository interfaces with **one conformance suite** run against every backend, so adding SQLite means a
second implementation, not changed callers. SQLite has no RLS. It is allowed only for single-workspace installs,
where the `WithWorkspace` function enforces the workspace in code. Query layer: `sqlc` + `pgx` for Postgres.
Migrations are plain SQL, versioned and forward-only, with `goose`. Each migration follows expand/contract so that N
and N-1 gateway versions can run against the same schema during rolling upgrades ([16](16-operations.md#upgrades)).
The one exception so far is `0035_access_end.sql`, which drops the stored ends that an older gateway reads: every older
gateway stops before it runs, and none can go back onto this schema.
