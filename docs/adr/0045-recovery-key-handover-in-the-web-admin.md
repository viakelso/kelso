# ADR-0045: Hand over the recovery key in the web admin, never in install output

- Status: accepted
- Date: 2026-12-08
- Deciders: maintainers
- Related: [16 Install](../design/16-operations.md#one-line-installer-self-hosted-p1),
  [16 Backup and restore](../design/16-operations.md#backup-and-restore),
  [11 Keys](../design/11-data-model-and-keys.md), [05 Step-up](../design/05-identity-and-tokens.md),
  [24 Output](../design/24-agent-interface.md#output)

## Context

The gateway's recovery key is an X25519 key pair. `kelso-gateway keys export --to-recovery-key` seals the keyring
to its public half (HPKE, `pkg/hpke`); only the private half opens that export again (`keys restore`). Without it a
lost gateway host can't be restored: the database backup alone can't decrypt the connection credentials.

Until now `kelso-gateway init` generated the pair and printed the private half once, in the middle of its other
output, and the installer relayed it. After the first real install the owner had to find the key in install log
text. That is the wrong hand-over for the one secret a person must keep for years:

- install output ends up in logs (`>install.log`, systemd-run's journal, CI captures, terminal scrollback), so the
  key is written where it shouldn't be;
- it sits among values that are fine to share (the gateway identity, the enrol URL), so nothing marks it as the
  secret to keep;
- nobody confirms they kept it, and nothing on the gateway says whether a key was ever saved.

The web admin already does browser-side X25519 with WebCrypto (`web/packages/sdk-ts/src/hpke.ts` seals credentials to
a broker's key) and already has the step-up ceremony for owner changes.

## Decision

1. **No recovery key at install.** `kelso-gateway init` no longer creates one, and the installer never prints one.
   Their output says where to make it: the web admin, Account, Recovery key.
2. **The web admin makes it, once, when the owner chooses.** Account, Recovery key is available immediately.
   After a connection works, Home and the approval inbox offer a reminder until the owner sets the key or dismisses
   it in that browser. The reminder explains the loss without it and remains if the connection later fails. It is
   scoped to that owner and workspace; choosing it before connecting an account remains possible. On Account, the page:
   - generates the pair in the browser with WebCrypto (`generateKey({name: "X25519"}, true, ["deriveBits"])`);
   - shows the private half once, as `kelso-recovery-v1-` followed by lowercase unpadded base32 (the format the
     host's commands read), with its fingerprint and **Copy** and **Download**;
   - the download (`kelso-recovery-key-<fingerprint>.txt`) says what the key is, which gateway it belongs to, how to
     keep it and how to restore with it. The key is its one line that isn't a `#` comment, so `keys restore` reads the
     file as it is (`KELSO_RECOVERY_KEY_FILE` or standard input);
   - sends nothing until the owner ticks "I saved the recovery key somewhere safe", then sends **only the public half**
     with a passkey step-up ("Set the recovery key", the fingerprint on the step-up screen);
   - afterwards shows only the fingerprint and when it was set. The key can't be shown again: the gateway never had
     it.

   The private half exists only in the page's memory for that screen. It is never written to `localStorage`,
   `sessionStorage` or IndexedDB, never logged, and never in a request. The e2e test checks the request log, the
   storage and the page after saving.
3. **Two owner-only endpoints**, both `admin:users` and refused (403) to anyone but a user with the `owner` role:
   - `GET /v1/admin/recovery-key`: `{set, fingerprint, set_at}`;
   - `PUT /v1/admin/recovery-key` with `{public_key}` (32 bytes, base64url), with step-up. It sets the key **once**:
     a second PUT is `409 conflict`, naming the host command that replaces it. It writes `recovery.pub` in the state
     directory (created exclusively) and the audit entry `recovery_key.set` with the fingerprint and `via: web`.
4. **The host equivalent**, for a browser without X25519 or an owner who prefers the host:
   `kelso-gateway recovery-key new` prints the key **alone on standard output and only to a terminal** (it refuses
   otherwise, so it can't land in a pipe or a log by accident), with the guidance on standard error.
   `--replace` replaces a set key (a lost key; older exports then need the old key). `recovery-key show [--json]`
   prints the fingerprint. Both audit `recovery_key.set` with `via: host`.
5. **The fingerprint** names a public half for people everywhere (web admin, download, API, `recovery-key show`,
   `keys restore`): lowercase base32 of the first 10 bytes of SHA-256(public key), as four groups of four
   (`abcd-efgh-ijkl-mnop`).
6. **Restore keeps the key.** `keys restore` writes `recovery.pub` from the private half that opened the export, so
   the restored gateway shows the same fingerprint.
7. **WebCrypto only, no JavaScript curve library.** X25519 in WebCrypto ships in every engine the admin supports:
   Chrome 133, Firefox 130 and Safari (sources date Safari's support from 17 to early 2025; every current release
   has it). A browser without it, or a page outside a secure context, gets a notice with the host command instead
   of a fallback implementation.

## Consequences

- The recovery key never appears in install output, logs or the journal. The owner gets it in a place made for
  keeping it (copy, a self-describing file), confirms they saved it, and the gateway knows whether one is set.
- A gateway has no recovery key until the owner sets one; `keys export --to-recovery-key` refuses until then and says
  where to set it. The installer names Account, and the reminder is offered after a connection works; the owner can
  defer it, with the backup limitation stated.
- Replacing a key is a host operation (`recovery-key new --replace`) on purpose: the web can set the first key only,
  so a stolen session plus a passkey prompt can't swap in an attacker's key without host access.
- The admin depends on WebCrypto X25519 here as it already does for sealing credentials; old browsers use the host
  command.
- The e2e install suite in a VM (`web/apps/admin/e2e-install`) now takes the key from the web admin, not from the
  installer output.

## Alternatives considered

- **Keep printing it from `init`, with a clearer frame.** Better layout doesn't fix that install output is logged.
  Rejected.
- **The gateway generates the pair and the web admin shows the private half.** The private half would exist on the
  gateway and cross the network and the API; a compromise of either would leak it. Generating in the browser keeps
  it on the owner's device. Rejected.
- **A fallback curve library (e.g. `@noble/curves`) for browsers without WebCrypto X25519.** It would be a new
  third-party dependency in the most sensitive path of the admin, which `hpke.ts` deliberately avoids. Every
  supported engine has WebCrypto X25519, and the host command covers the rest. Not adopted; reconsider if a supported
  browser lacks it.
- **Let the web admin replace a set key.** Replacing it invalidates older exports and is rare; requiring the host
  keeps it from being a single web action. Rejected.
- **A file written by `init` for the owner to fetch.** The key would sit on the host's disk. Rejected.
