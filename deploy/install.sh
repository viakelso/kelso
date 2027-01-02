#!/bin/sh
# kelso installer (docs/design/16-operations.md, Install).
#
#   curl -fsSL https://<install-url>/install.sh | sh -s -- --mode compose
#   curl -fsSL https://<install-url>/install.sh | KELSO_DATABASE_URL='postgres://kelso_app:…@db/kelso?sslmode=verify-full' sh -s -- --mode binary
#
# What it does, in order:
#   1. Detects OS and architecture, downloads the release manifest and verifies both of its signatures (ADR-0029):
#      the Sigstore bundle from the release workflow, with kelso-verify, the small verifier whose SHA-256 per
#      platform this script pins (never one the release names, nor a cosign or kelso already installed), and the
#      SSH signature by a maintainer key this script carries, with ssh-keygen, the key's validity window checked at
#      the bundle's verified timestamp. When either doesn't verify it stops; only --insecure-skip-verify skips
#      verification, and only for a release on this machine (a file:// URL). A release older than the installed
#      one (or than --min-version) is refused.
#   2. Installs the binaries (each checked against the manifest's SHA-256), or writes the compose file with the
#      images pinned by the digests the manifest lists, and puts the CLI into the install folder.
#   3. Runs `kelso-gateway init --json`: the gateway identity, the workspace
#      and its keys, the migrations, the one-time enrol code and the first broker join token. Then starts the
#      gateway.
#   4. With --sign-in upstream, adds the workspace's identity provider (`kelso-gateway admin upstream set`), shows
#      the URLs to register there and the hosts pinned from its discovery document, and asks to confirm them before
#      the gateway starts; then sets how step-ups and approvals are confirmed (`kelso-gateway admin confirmations
#      set`): with a passkey, or by a fresh sign-in at the provider. Prints the URL to enrol the owner: a passkey,
#      or the owner's sign-in at the provider linked with the enrol code.
#   5. Runs `kelso-broker join` against this gateway with the join token init minted (or a new one from
#      `kelso-gateway admin join-token` when the gateway was set up before). Once the owner has enrolled, it approves
#      exactly this broker on this host, with the short authentication string (SAS) this broker gave it
#      (`kelso-gateway admin approve-broker`). Then starts the broker.
#   6. Ends every run, an upgrade too, with the address to open and the CLI's sign-in line; a new install also with the
#      next step in the browser.
#
# A plain local install asks no configuration questions: it stays on this computer and lets the owner choose each
# connection's access in the browser, confirmed by its broker. --interactive asks the address and host-limit questions;
# an address for other computers also asks the host-limit question. Trusting the local CA is a separate, previewed
# consent: one yes at a terminal, --trust-ca in advance, or manual commands with --no-prompts or no terminal.
#
# Running it again on an installed host upgrades: it installs the new release, runs init (the migrations), keeps
# the identity, the secrets and the broker's enrolment, the origin, the listen
# address, the certificate and every line an operator added to the env files, and restarts the services.
#
# Prompts read the terminal (/dev/tty), so `curl … | sh` works. --answers-from-stdin reads them from standard input
# instead (for automation); it can't be combined with `curl … | sh`, whose standard input is the script itself.
#
# The whole script is the function main, called on the last line: a download cut short defines nothing and runs
# nothing, and no command reads the rest of a piped script as its input (each child gets /dev/null or a pipe).
set -eu

# Where releases come from; the environment overrides it (mirrors). No release is published yet: the default base
# is a placeholder, so install a local build (make local-release) with --release-url file://… --insecure-skip-verify
# (deploy/README.md), or a dry-run release (make release-dry) as scripts/release/signing.md shows.
RELEASE_BASE=${KELSO_RELEASE_BASE:-https://get.viakelso.com/releases}
RELEASE_URL=${KELSO_RELEASE_URL:-}
MANIFEST=kelso-release.txt
BUNDLE=kelso-release.txt.sigstore.json
SSH_SIG=kelso-release.txt.sig

# --- pinned trust (ADR-0029, scripts/release/signing.md) -------------------------------------------------------
# What this script trusts, and nothing the release under check supplies. Each changes only by a signed commit to
# this file; the environment doesn't override them. The release workflow's identity (its workflow file at the
# manifest's tag and commit, GitHub's OIDC issuer) and the Sigstore trusted root are built into kelso-verify.
#
# kelso-verify: the release whose builds are pinned, and each platform's SHA-256. Empty until the first published
# release; until then the installer can't verify a release, so it installs only one built on this machine, with
# --insecure-skip-verify.
KELSO_VERIFY_FROM=
KELSO_VERIFY_SHA256_linux_amd64=
KELSO_VERIFY_SHA256_linux_arm64=
KELSO_VERIFY_SHA256_darwin_amd64=
KELSO_VERIFY_SHA256_darwin_arm64=

# The maintainer keys (allowed_signers; pkg/releaseverify/trust/allowed_signers holds the same lines).
builtin_allowed_signers() {
	cat <<'EOF'
# BEGIN allowed_signers
# END allowed_signers
EOF
}

# ssh-keygen's window test: a signature by a throwaway key (deleted after it signed) whose window is 2020-01-01 to
# 2020-01-02 UTC. An ssh-keygen that honours windows accepts it at noon on the first day and refuses it on the third.
WINDOW_TEST_MESSAGE='kelso installer: ssh-keygen window test'
WINDOW_TEST_SIGNER='window-test namespaces="kelso-release",valid-after="20200101Z",valid-before="20200102Z" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEgqxeFJ8mFLG0PG+71rwqM4S/z39boHnH6z1XW9cS2M'
WINDOW_TEST_SIGNATURE='-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgSCrF4UnyYUsbQ8b7vWvCozhL/P
f1ugecfrPVdb1xLYwAAAANa2Vsc28tcmVsZWFzZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtz
c2gtZWQyNTUxOQAAAEASvYnEYT2jz+7Qgu70VNOff6mfouIo9bdaJxaFZFhqZxC25YeyEB
OszwY72lXtFi41fW8l9DwRBLkqYa7DaWAJ
-----END SSH SIGNATURE-----'
# --- end of pinned trust ---------------------------------------------------------------------------------------
# Where system units go (packaging can point it elsewhere).
SYSTEMD_UNIT_DIR=${KELSO_SYSTEMD_UNIT_DIR:-/etc/systemd/system}
# The database URLs come from the environment (or a prompt), never from the command line: ps shows argv.
DATABASE_URL=${KELSO_DATABASE_URL:-}
IDENTITY_DATABASE_URL=${KELSO_IDENTITY_DATABASE_URL:-}
MIGRATE_DATABASE_URL=${KELSO_MIGRATE_DATABASE_URL:-}
# true: the gateway may reach a Postgres on another host without a verified certificate.
DATABASE_UNVERIFIED=${KELSO_DATABASE_ALLOW_UNVERIFIED_TLS:-}

MODE=compose
# How people sign in and confirm (ADR-0026, ADR-0027): passkey, or upstream (the workspace's OpenID provider).
SIGN_IN=passkey
CONFIRM=
FLOOR=
UP_ISSUER=
UP_CLIENT_ID=
UP_SECRET_FILE=
UP_CA_FILE=
UP_PRIVATE=0
UP_AMR=
UP_AMR_SET=0
UP_ACR=
UP_ACR_SET=0
UP_GIVEN=
INVITES=
DEFAULT_ORIGIN=https://localhost:8443
ORIGIN=
DIR=
PREFIX=
TLS_CERT=
TLS_KEY=
CA_FILE=
LISTEN=
SYSTEMD=
WANT_VERSION=
ANSWERS_STDIN=0
INTERACTIVE=0
NO_PROMPTS=0
TRUST_CA=0
UNTRUST_CA=0
CA_PUBLIC_TEMP=
SKIP_VERIFY=0
VERIFY_ONLY=0
ALLOWED_SIGNERS=
SIGNER_FINGERPRINT=
TRUSTED_ROOT=
VERIFIER_URL=
ALLOW_DOWNGRADE=0
MIN_VERSION=
TMP=
GW_STOPPED=
ECHO_OFF=
TLS=
BR_CA=
# KEEP_CA_KEY=0 drops the local CA's key after it signs the gateway's certificate: set where the gateway runs as the
# installing user and could otherwise read it.
KEEP_CA_KEY=1
# NEW_CA=1 once this run made a local CA, which every browser has to be told to trust.
NEW_CA=

usage() {
	cat <<'EOF'
Usage: install.sh [options]

  --mode compose|binary       compose (default): gateway, broker and Postgres with Docker Compose;
                              binary: the binaries and systemd units, with an existing Postgres
  --origin URL                the address people open kelso at, for example https://kelso.example.org:8443. Passkeys
                              belong to it. Default: https://localhost:8443, which only this computer can open.
                              A re-run keeps the installed address; another is refused
  --interactive               ask the address and host-limit questions (a new installation only)
  --no-prompts                ask nothing; show CA commands without changing trust
  --trust-ca                  consent in advance to the previewed CA trust commands; not with --no-prompts
  --untrust-ca                remove only recorded CA trust, after preview and consent, then exit;
                              use the original --mode and --dir, before removing the installation
  --dir DIR                   where state, configuration and secrets go, and with compose the kelso CLI
                              (default: ~/kelso for compose; /var/lib/kelso as root, else ~/.local/share/kelso)
  --prefix DIR                binary: where the binaries go (default /usr/local/bin as root, else ~/.local/bin)
  --tls-cert FILE --tls-key FILE
                              the gateway's certificate chain and key (default: a self-signed one is generated;
                              browsers then need it trusted for passkeys)
  --ca-file FILE              extra PEM roots the gateway certificate chains to (private CA)
  --listen ADDR:PORT          the address the gateway listens on, e.g. 100.64.0.7:8443 (a tailnet address only);
                              default: loopback for a localhost origin, else every interface; a re-run keeps the
                              address the installed gateway listens on. compose: the address the port is published on
  --systemd system|user|none  binary: install and start systemd units (default: system as root, else user);
                              none prints the commands and waits for you to start the services
  --version vX.Y.Z            install this release instead of the latest
  --allow-downgrade           install a release older than the installed one
  --min-version vX.Y.Z        refuse a release older than this one (a fresh install has no installed version to
                              compare with, so a mirror could otherwise serve an older signed release as the latest)
  --answers-from-stdin        read the prompts' answers from standard input instead of the terminal
                              (not with `curl … | sh`: there standard input is the script). Connections added in the
                              browser are then read-only: the question about them is asked only at a terminal
  --insecure-skip-verify      install without verifying the release signatures, for a release built on this machine
                              (only with --release-url file://…)
  --release-url URL           where the release manifest and artefacts are (default: the latest release
                              under KELSO_RELEASE_BASE; none is published yet, so use file://… from make dist)
  --verify-only               verify the release (both signatures and every file for this platform), then stop
  --allowed-signers FILE      trust the maintainer keys in FILE (ssh-keygen allowed_signers) instead of the ones
                              this script carries
  --signer-fingerprint SHA256:…
                              accept only the maintainer key with this fingerprint (compare it with the ones the
                              project publishes)
  --trusted-root FILE         the Sigstore trusted root kelso-verify checks against instead of its built-in one
  --verifier-url URL          where to download the pinned kelso-verify from (a mirror); only its SHA-256, which
                              this script pins, decides whether it runs

Sign-in and confirmations (a re-run changes them only when these options are given):
  --sign-in passkey|upstream  how people sign in to the web admin: passkey (default), or upstream, a sign-in at your
                              OpenID provider (needs the three --upstream- options below)
  --upstream-issuer URL       the provider's issuer (https; its discovery document must name it exactly)
  --upstream-client-id ID     kelso's client id at the provider (client_secret_basic)
  --upstream-client-secret-file FILE
                              a file holding the client secret (asked for when not given; never an argument)
  --upstream-ca-file FILE     PEM roots the provider's certificate chains to (a private CA)
  --upstream-allow-private-network
                              allow a provider on a private or loopback address
  --confirm passkey|upstream|per_person
                              how step-ups and approvals are confirmed: with a passkey, by a fresh sign-in at the
                              provider, or per person (the default): with a passkey for anyone who has one, at the
                              provider for anyone else, each confirmation there carrying --upstream-amr-any or
                              --upstream-acr-any (upstream and per_person need --sign-in upstream; asked for when
                              --sign-in upstream is given without it)
  --floor-passkey on|off      with --confirm upstream or per_person: floor actions confirmed at the provider also need
                              a passkey (asked for when not given; on is recommended wherever the approvers of floor
                              actions have passkeys)
  --upstream-amr-any LIST     with --confirm upstream or per_person: the comma-separated amr values a confirmation at
                              the provider must carry, such as mfa,hwk (asked for when not given; empty accepts any
                              under upstream, and under per_person leaves everyone on passkeys); sign-ins aren't held
                              to it: their strength is the provider's login policy
  --upstream-acr-any LIST     with --confirm upstream or per_person: the acr values a confirmation must carry (empty
                              accepts any)
  --invite ROLE               print the command that invites someone as ROLE (member, approver, auditor, admin)
                              once you are signed in; repeat for more

Environment (binary mode; the URLs are asked for when unset). A Postgres on another host needs sslmode=verify-full in
each URL (and sslrootcert=FILE, readable by the gateway's user, for a private CA):
  KELSO_DATABASE_URL          the gateway's database URL (role kelso_app)
  KELSO_IDENTITY_DATABASE_URL the gateway's identity database URL (a login of the identity role, public_identity)
  KELSO_MIGRATE_DATABASE_URL  the schema owner's URL, to run the migrations (set and empty: none run)
  KELSO_DATABASE_ALLOW_UNVERIFIED_TLS
                              true: accept a database on another host without a verified certificate, where nobody else
                              can reach the network between them (default false; a re-run keeps it)
EOF
}

# say TEXT: a line; an empty one right after a copy block is left out (the block ends with its own blank line).
say() {
	if [ -z "$*" ]; then
		[ "$_BLANK" = 1 ] || printf '\n'
		return
	fi
	printf '%s\n' "$*"
	_BLANK=
}
warn() { printf 'install.sh: %s\n' "$*" >&2; }

# Output for people (pkg/termout's layout): a section title, and each value to copy alone on its line, indented and
# between blank lines, so a terminal selection takes exactly the value. Bold and colour only on a terminal, with
# NO_COLOR unset (https://no-color.org) and TERM set and not dumb; a log or pipe gets plain text.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
	_SB=$(printf '\033[1m') _SV=$(printf '\033[1;36m') _SD=$(printf '\033[2m') _S0=$(printf '\033[0m')
else
	_SB='' _SV='' _SD='' _S0=''
fi
# _BLANK is 1 right after a copy block, whose trailing blank line then also separates a section that follows: one
# blank line between blocks, never two.
_BLANK=
section() {
	[ "$_BLANK" = 1 ] || printf '\n'
	printf '%s%s%s\n' "$_SB" "$*" "$_S0"
	_BLANK=
}
# copy_block LABEL VALUE
copy_block() {
	printf '%s\n\n    %s%s%s\n\n' "$1" "$_SV" "$2" "$_S0"
	_BLANK=1
}
note() {
	printf '%s%s%s\n' "$_SD" "$*" "$_S0"
	_BLANK=
}
# json_str KEY FILE: a string of the one-line, flat JSON kelso-gateway prints with --json; its values hold no quotes
# or backslashes (identities, codes, URLs, a join command), which is what makes sed enough here.
json_str() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" "$2" | head -n1; }
die() {
	printf 'install.sh: %s\n' "$*" >&2
	exit 1
}

# cleanup runs on every exit: the terminal's echo back on (an interrupted secret prompt), the temporary files gone.
cleanup() {
	if [ -n "$ECHO_OFF" ]; then
		stty echo <"$ECHO_OFF" 2>/dev/null || true
	fi
	[ -z "$TMP" ] || rm -rf "$TMP"
	[ -z "${CA_PUBLIC_TEMP:-}" ] || rm -f "$CA_PUBLIC_TEMP"
	# The provider's client secret, should the installer stop while the host command has it.
	[ -z "${SECRET_FILE:-}" ] || rm -f "$SECRET_FILE"
	if [ -n "$GW_STOPPED" ]; then
		printf '%s\n' "" "The gateway is stopped, and the upgrade isn't finished. Remove the cause and run this installer again; don't start the" \
			"gateway by hand before that. If nothing was migrated yet, the installer of the release you had brings it back too." >&2
	fi
}

# --- prompts -----------------------------------------------------------------------------------------------------

# ask VAR "question" [default]: one line from the terminal (or stdin with --answers-from-stdin).
ask() {
	[ "${NO_PROMPTS:-0}" != 1 ] || die "--no-prompts: supply the required settings with options or environment variables"
	printf '%s%s: ' "$2" "${3:+ [$3]}" >&2
	_a=
	if [ "$ANSWERS_STDIN" = 1 ] || [ -t 0 ]; then
		IFS= read -r _a || _a=
	elif (: </dev/tty) 2>/dev/null; then
		IFS= read -r _a </dev/tty || _a=
	else
		printf '\n' >&2
		die "no terminal to ask on: rerun from a terminal, or with --answers-from-stdin"
	fi
	[ -n "$_a" ] || _a=${3:-}
	eval "$1=\$_a"
}

# at_terminal: somebody can be asked.
at_terminal() { [ "${NO_PROMPTS:-0}" != 1 ] && [ "$ANSWERS_STDIN" != 1 ] && { [ -t 0 ] || (: </dev/tty) 2>/dev/null; }; }

# ask_secret VAR "question": like ask, without echoing what is typed on a terminal.
ask_secret() {
	if [ "$ANSWERS_STDIN" = 1 ]; then
		ask "$1" "$2"
		return
	fi
	_tty=/dev/tty
	[ -t 0 ] && _tty=/dev/stdin
	ECHO_OFF=$_tty
	stty -echo <"$_tty" 2>/dev/null || true
	ask "$1" "$2"
	stty echo <"$_tty" 2>/dev/null || true
	ECHO_OFF=
	printf '\n' >&2
}

# --- checks --------------------------------------------------------------------------------------------------------

# matches ERE STRING: STRING is one line matching ERE.
# Root's tools (useradd, runuser, nologin) live in sbin, which a root shell started without a login shell may not
# have on PATH (systemd-run, cron, sudo with a narrow secure_path): appended, so what the caller put first still wins.
PATH=${PATH:-/usr/bin:/bin}:/usr/local/sbin:/usr/sbin:/sbin
export PATH

matches() {
	case $2 in *'
'*) return 1 ;; esac
	printf '%s\n' "$2" | grep -Eq -- "$1"
}

# one_line WHAT VALUE: VALUE is one line (a database URL: it goes to a one-line file or the environment, never into an
# env file line, so any character a password holds is fine).
one_line() {
	case $2 in *'
'*) die "$1 must be one line" ;; esac
}

valid_version() { matches '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' "$1"; }

# older A B: version A is older than version B, in SemVer 2.0 precedence: a pre-release is older than its release,
# and pre-releases compare identifier by identifier, numeric ones as numbers and below alphanumeric ones, so
# make dist's v0.0.0-dev.<commit time>.g<commit> builds order by commit time.
older() {
	awk -v a="${1#v}" -v b="${2#v}" '
	# A dev build from before the commit-time format (dev.<sha>) sorts below every dev.<time> build.
	function olddev(p, f) {
		if (p !~ /^dev\./) return p
		split(p, f, ".")
		return (f[2] ~ /^[0-9]+$/ && length(f[2]) == 14) ? p : "dev.0." substr(p, 5)
	}
	BEGIN {
		ia = index(a, "-"); ib = index(b, "-")
		ca = ia ? substr(a, 1, ia - 1) : a; pa = ia ? olddev(substr(a, ia + 1)) : ""
		cb = ib ? substr(b, 1, ib - 1) : b; pb = ib ? olddev(substr(b, ib + 1)) : ""
		split(ca, x, "."); split(cb, y, ".")
		for (i = 1; i <= 3; i++) { if (x[i] + 0 < y[i] + 0) exit 0; if (x[i] + 0 > y[i] + 0) exit 1 }
		if (pa == pb || pa == "") exit 1
		if (pb == "") exit 0
		na = split(pa, p, "."); nb = split(pb, q, ".")
		for (i = 1; i <= na && i <= nb; i++) {
			if (p[i] == q[i]) continue
			da = p[i] ~ /^[0-9]+$/; db = q[i] ~ /^[0-9]+$/
			if (da && db) {
				if (length(p[i]) != length(q[i])) exit (length(p[i]) < length(q[i])) ? 0 : 1
				exit (p[i] < q[i]) ? 0 : 1
			}
			if (da != db) exit da ? 0 : 1
			exit (p[i] < q[i]) ? 0 : 1
		}
		exit (na < nb) ? 0 : 1
	}'
}

# --- release -------------------------------------------------------------------------------------------------------

# fetch URL FILE: https only, redirects included (file:// for a release on local disk).
fetch() {
	case $1 in
	file://*) cp "${1#file://}" "$2" || die "cannot read $1" ;;
	https://*) curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$2" "$1" </dev/null || die "cannot download $1" ;;
	*) die "release URLs are https:// (or file://): $1" ;;
	esac
}

# fetch_optional URL FILE: fetch, but return 1 instead of stopping when the file isn't there: a missing local file,
# or an answer 404 (not found). Any other failure (a file that can't be read, a refused connection, a server error,
# an answer other than 200 or 404) stops the install, as fetch does: it is not a file the release lacks.
fetch_optional() {
	case $1 in
	file://*)
		[ -e "${1#file://}" ] || return 1
		cp "${1#file://}" "$2" || die "cannot read $1"
		;;
	https://*)
		_code=$(curl -sSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$2" -w '%{http_code}' "$1" </dev/null) ||
			die "cannot download $1"
		case $_code in
		200) ;;
		404) rm -f "$2"; return 1 ;;
		*) die "cannot download $1 (HTTP $_code)" ;;
		esac
		;;
	*) die "release URLs are https:// (or file://): $1" ;;
	esac
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	else
		shasum -a 256 "$1" | cut -d' ' -f1
	fi
}

# check_ssh_keygen: ssh-keygen is there and honours validity windows at -O verify-time (OpenSSH 8.7 or later, with
# UTC times), checked with the window test above rather than by its version: it must accept the test signature
# inside its window and refuse it outside.
check_ssh_keygen() {
	command -v ssh-keygen >/dev/null 2>&1 ||
		die "ssh-keygen (OpenSSH) is needed to verify the release signature and was not found; install the OpenSSH client"
	mkdir -p "$TMP/window-test"
	printf '%s\n' "$WINDOW_TEST_MESSAGE" >"$TMP/window-test/m"
	printf '%s\n' "$WINDOW_TEST_SIGNER" >"$TMP/window-test/allowed"
	printf '%s\n' "$WINDOW_TEST_SIGNATURE" >"$TMP/window-test/m.sig"
	_wt() {
		ssh-keygen -Y verify -f "$TMP/window-test/allowed" -I window-test -n kelso-release -s "$TMP/window-test/m.sig" \
			-O "verify-time=$1" <"$TMP/window-test/m" >/dev/null 2>&1
	}
	_wt 20200101120000Z ||
		die "this ssh-keygen can't check a signature at a given UTC time (-O verify-time=…Z); OpenSSH 8.7 or later is needed"
	if _wt 20200103000000Z; then
		die "this ssh-keygen ignores the validity windows of allowed signers; refusing to rely on it (OpenSSH 8.7 or later is needed)"
	fi
}

# check_tmp_exec: programs can run from $TMP. A temporary directory on a noexec mount (a hardened /tmp) can't run the
# pinned kelso-verify; say so rather than report it as a signature that doesn't verify. Only what must run from $TMP
# calls it: the release's broker, which answers origin_resolves before it is installed, has a fallback there (getent)
# and must not turn a hardened host's install into a refusal.
check_tmp_exec() {
	printf '#!/bin/sh\nexit 0\n' >"$TMP/exec-test"
	chmod 0700 "$TMP/exec-test"
	"$TMP/exec-test" </dev/null >/dev/null 2>&1 ||
		die "cannot run programs from the temporary directory $TMP (is it on a noexec mount?); set TMPDIR to a directory that allows it, e.g. TMPDIR=/var/tmp"
}

# fetch_verifier: the kelso-verify build this script pins for this platform, from KELSO_VERIFY_FROM's release (or
# --verifier-url), run only when its SHA-256 is the pinned one.
fetch_verifier() {
	case ${OS}_$ARCH in
	linux_amd64) _pin=$KELSO_VERIFY_SHA256_linux_amd64 ;;
	linux_arm64) _pin=$KELSO_VERIFY_SHA256_linux_arm64 ;;
	darwin_amd64) _pin=$KELSO_VERIFY_SHA256_darwin_amd64 ;;
	darwin_arm64) _pin=$KELSO_VERIFY_SHA256_darwin_arm64 ;;
	*) _pin= ;;
	esac
	[ -n "$_pin" ] ||
		die "this installer pins no kelso-verify for $OS/$ARCH yet (no release is published), so it can't verify a release; a release built on this machine (make dist) installs with --release-url file://… --insecure-skip-verify"
	if [ -z "$VERIFIER_URL" ]; then
		[ -n "$KELSO_VERIFY_FROM" ] || die "this installer names no release to fetch kelso-verify from; give --verifier-url"
		VERIFIER_URL=$RELEASE_BASE/$KELSO_VERIFY_FROM/${OS}_$ARCH/kelso-verify
	fi
	fetch "$VERIFIER_URL" "$TMP/kelso-verify"
	[ "$(sha256 "$TMP/kelso-verify")" = "$_pin" ] ||
		die "the kelso-verify at $VERIFIER_URL is not the build this installer pins (SHA-256 $_pin); refusing to run it"
	chmod 0700 "$TMP/kelso-verify"
	check_tmp_exec
}

# signers FILE: the maintainer keys to trust, each line's principals replaced by "maintainer" (ssh-keygen -Y verify
# then needs no principal from the signature), only the --signer-fingerprint key when one is given.
signers() {
	[ -z "$ALLOWED_SIGNERS" ] || [ -r "$ALLOWED_SIGNERS" ] || die "cannot read --allowed-signers $ALLOWED_SIGNERS"
	if [ -n "$ALLOWED_SIGNERS" ]; then
		cat "$ALLOWED_SIGNERS"
	else
		builtin_allowed_signers
	fi | sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' -e 's/^[^[:space:]]*/maintainer/' >"$TMP/signers.all"
	[ -s "$TMP/signers.all" ] ||
		die "no maintainer key to check the release's SSH signature against (this installer carries none before the first published release); give --allowed-signers"
	if [ -z "$SIGNER_FINGERPRINT" ]; then
		cp "$TMP/signers.all" "$1"
		return 0
	fi
	: >"$1"
	while IFS= read -r _line; do
		_key=$(printf '%s\n' "$_line" | awk '{ for (i = 2; i < NF; i++) if ($i == "ssh-ed25519" || $i == "sk-ssh-ed25519@openssh.com") { print $i, $(i + 1); exit } }')
		[ -n "$_key" ] || continue
		_fp=$(printf '%s\n' "$_key" | ssh-keygen -l -f - 2>/dev/null | awk '{ print $2 }')
		if [ "$_fp" = "$SIGNER_FINGERPRINT" ]; then printf '%s\n' "$_line" >>"$1"; fi
	done <"$TMP/signers.all"
	[ -s "$1" ] || die "no maintainer key with fingerprint $SIGNER_FINGERPRINT among the allowed signers"
}

# release_there stops with what to do instead where there is no release to install: nothing is published until this
# script pins a verifier (KELSO_VERIFY_FROM), and a local release may not be built yet.
release_there() {
	case $RELEASE_URL in
	file://*) [ ! -e "${RELEASE_URL#file://}/$MANIFEST" ] || return 0 ;;
	"$RELEASE_BASE"/*) [ -z "${KELSO_RELEASE_BASE:-}$KELSO_VERIFY_FROM" ] || return 0 ;;
	*) return 0 ;;
	esac
	case $RELEASE_URL in
	file://*) warn "there is no release in ${RELEASE_URL#file://}." ;;
	*) warn "no kelso release is published yet, so there is nothing to download." ;;
	esac
	warn "Build one from the source, in the repository's folder, then install that:"
	warn "  make local-release"
	# shellcheck disable=SC2016 # printed for the person's own shell
	warn '  sh deploy/install.sh --mode '"$MODE"' --release-url "file://$PWD/dist/release" --insecure-skip-verify'
	die "nothing was installed"
}

# verify_release: download the manifest, verify both signatures and read its version into VERSION.
verify_release() {
	release_there
	say "Downloading the release manifest from $RELEASE_URL"
	fetch "$RELEASE_URL/$MANIFEST" "$TMP/$MANIFEST"
	if [ "$SKIP_VERIFY" = 1 ]; then
		warn "WARNING: --insecure-skip-verify: the release signatures are NOT verified; anyone who can change its files can run code on this machine"
	else
		check_ssh_keygen
		fetch "$RELEASE_URL/$BUNDLE" "$TMP/$BUNDLE"
		fetch "$RELEASE_URL/$SSH_SIG" "$TMP/$SSH_SIG"
		signers "$TMP/signers"
		fetch_verifier
		# 1. The Sigstore bundle, by the pinned verifier: the release workflow's identity, the transparency log and
		#    an RFC 3161 timestamp; it prints the verified time.
		set -- bundle
		[ -z "$TRUSTED_ROOT" ] || set -- "$@" --trusted-root "$TRUSTED_ROOT"
		_at=$("$TMP/kelso-verify" "$@" "$TMP/$MANIFEST" "$TMP/$BUNDLE" </dev/null 2>"$TMP/verify.err") || {
			cat "$TMP/verify.err" >&2
			die "the release manifest's Sigstore signature does not verify; refusing to continue"
		}
		matches '^[0-9]{14}Z$' "$_at" || die "kelso-verify printed no verified time"
		# 2. The SSH signature by a maintainer key whose window covers that time (not this machine's clock).
		ssh-keygen -Y verify -f "$TMP/signers" -I maintainer -n kelso-release -s "$TMP/$SSH_SIG" -O "verify-time=$_at" \
			<"$TMP/$MANIFEST" >"$TMP/ssh.out" 2>&1 || {
			cat "$TMP/ssh.out" >&2
			die "the release manifest's SSH signature does not verify against a maintainer key valid at $_at; refusing to continue"
		}
		say "Release manifest signatures verified: the release workflow's Sigstore bundle (signed $_at) and a maintainer key ($(sed -n 's/.* with \([A-Z0-9-]* key SHA256:[^ ]*\).*/\1/p' "$TMP/ssh.out"))."
	fi
	[ "$(head -n1 "$TMP/$MANIFEST")" = "kelso-release 1" ] || die "not a kelso release manifest (format 1)"
	VERSION=$(awk '$1 == "version" { print $2; exit }' "$TMP/$MANIFEST")
	valid_version "$VERSION" || die "the manifest names no valid version"
	[ -z "$WANT_VERSION" ] || [ "$VERSION" = "$WANT_VERSION" ] ||
		die "the release at $RELEASE_URL is $VERSION, not $WANT_VERSION"
	if [ -n "$MIN_VERSION" ] && older "$VERSION" "$MIN_VERSION"; then
		die "the release at $RELEASE_URL is $VERSION, older than --min-version $MIN_VERSION; refusing to continue"
	fi
	say "kelso $VERSION ($OS/$ARCH)"
}

# verify_files: every file of the release for this platform (and for any), checked against the manifest (--verify-only).
verify_files() {
	awk -v o="$OS" -v a="$ARCH" '$1 == "file" && ($3 == o || $3 == "any") && ($4 == a || $4 == "any") { print $2 }' "$TMP/$MANIFEST" |
		sort -u | while read -r _n; do
		artefact "$_n" "$TMP/check.bin"
		say "  $_n: SHA-256 matches the manifest"
	done
}

# artefact NAME OUT: download the manifest's file NAME for this platform (or "any") and check its SHA-256.
artefact() {
	_line=$(awk -v n="$1" -v o="$OS" -v a="$ARCH" \
		'$1 == "file" && $2 == n && ($3 == o || $3 == "any") && ($4 == a || $4 == "any") { print $5, $6; exit }' "$TMP/$MANIFEST")
	[ -n "$_line" ] || die "the release has no $1 for $OS/$ARCH"
	_want=${_line%% *}
	_path=${_line#* }
	matches '^[0-9a-f]{64}$' "$_want" || die "the manifest's checksum of $1 is malformed"
	matches '^[A-Za-z0-9_][A-Za-z0-9._/-]*$' "$_path" || die "the manifest names an invalid path for $1"
	case /$_path/ in */../* | */./* | *//*) die "the manifest names an invalid path for $1" ;; esac
	fetch "$RELEASE_URL/$_path" "$2"
	[ "$(sha256 "$2")" = "$_want" ] || die "$1 does not match the manifest's SHA-256; refusing to install it"
}

# image NAME: the manifest's image reference for NAME, which must be pinned by digest. A release built on this machine
# (make local-release, installed with --insecure-skip-verify) may name an image of this Docker by its id instead: that
# is the SHA-256 of its content too, so no tag can put another image in its place. A downloaded release never may.
image() {
	_ref=$(awk -v n="$1" '$1 == "image" && $2 == n { print $3; exit }' "$TMP/$MANIFEST")
	if [ "$SKIP_VERIFY" = 1 ]; then
		[ -n "$_ref" ] || die "the release has no images, so --mode compose can't install it: run make local-release while Docker runs"
		if matches '^sha256:[0-9a-f]{64}$' "$_ref"; then
			docker image inspect "$_ref" </dev/null >/dev/null 2>&1 ||
				die "the image of $1 is not in this Docker: run make local-release again, here"
			printf '%s' "$_ref"
			return 0
		fi
	fi
	matches '^[a-z0-9.:/_-]+@sha256:[0-9a-f]{64}$' "$_ref" || die "the release names no digest-pinned image for $1"
	printf '%s' "$_ref"
}

# cli_downloads OUT: the CLI builds of every platform in the release, each checked against the manifest's SHA-256,
# into OUT/<os>_<arch>/kelso, and the release's licence and notice files into OUT/licenses, for the web admin's
# Connect page (serve --cli-downloads). Built for a new directory that replaces the old one at once, so the gateway
# never lists a half-copied set. A platform whose build isn't in the release directory (an operator who copied only
# this host's platform) is skipped with a warning: the Connect page then doesn't offer it. A build that is there but
# doesn't match the manifest still stops the install.
cli_downloads() {
	rm -rf "$1.new"
	mkdir -p "$1.new"
	awk '$1 == "file" && $2 == "kelso" { print $3, $4, $5, $6 }' "$TMP/$MANIFEST" | while read -r _o _a _want _path; do
		if ! matches '^(linux|darwin|windows|freebsd)$' "$_o" || ! matches '^(amd64|arm64)$' "$_a"; then continue; fi
		matches '^[0-9a-f]{64}$' "$_want" || die "the manifest's checksum of kelso for $_o/$_a is malformed"
		matches '^[A-Za-z0-9_][A-Za-z0-9._/-]*$' "$_path" || die "the manifest names an invalid path for kelso"
		case /$_path/ in */../* | */./* | *//*) die "the manifest names an invalid path for kelso" ;; esac
		_name=kelso
		[ "$_o" != windows ] || _name=kelso.exe
		mkdir -p "$1.new/${_o}_$_a"
		if ! fetch_optional "$RELEASE_URL/$_path" "$1.new/${_o}_$_a/$_name"; then
			rm -rf "$1.new/${_o}_$_a"
			warn "the release has no kelso CLI for $_o/$_a at $RELEASE_URL/$_path; skipped (the admin's Connect page won't offer it)"
			continue
		fi
		[ "$(sha256 "$1.new/${_o}_$_a/$_name")" = "$_want" ] || die "kelso for $_o/$_a does not match the manifest's SHA-256"
		chmod 0644 "$1.new/${_o}_$_a/$_name"
	done
	# The builds are handed on to other people, so their licences and notices go with them.
	mkdir -p "$1.new/licenses"
	for _name in LICENSE NOTICE THIRD_PARTY_NOTICES.txt; do
		_line=$(awk -v n="$_name" '$1 == "file" && $2 == n && $3 == "any" && $4 == "any" { print $5, $6; exit }' "$TMP/$MANIFEST")
		_want=${_line%% *}
		_path=${_line#* }
		if [ -n "$_line" ]; then
			matches '^[0-9a-f]{64}$' "$_want" || die "the manifest's checksum of $_name is malformed"
			matches '^[A-Za-z0-9_][A-Za-z0-9._/-]*$' "$_path" || die "the manifest names an invalid path for $_name"
			case /$_path/ in */../* | */./* | *//*) die "the manifest names an invalid path for $_name" ;; esac
		fi
		if [ -z "$_line" ] || ! fetch_optional "$RELEASE_URL/$_path" "$1.new/licenses/$_name"; then
			warn "the release has no $_name; the CLI builds the gateway serves come without it"
			continue
		fi
		[ "$(sha256 "$1.new/licenses/$_name")" = "$_want" ] || die "$_name does not match the manifest's SHA-256"
	done
	printf '%s\n' "$VERSION" >"$1.new/VERSION"
	chmod -R a+rX "$1.new"
	rm -rf "$1"
	mv "$1.new" "$1"
}

# --- installation state --------------------------------------------------------------------------------------------

# STATE ($DIR/installed) records an installation, one "key value" per line: the version, the gateway identity,
# whether the broker joined, and the TLS setup the broker was joined with. A re-run reads it to upgrade instead of
# installing again.
state_get() { if [ -f "$STATE" ]; then awk -v k="$1" '$1 == k { print $2; exit }' "$STATE"; fi; }
state_set() {
	{
		if [ -f "$STATE" ]; then awk -v k="$1" '$1 != k' "$STATE"; fi
		printf '%s %s\n' "$1" "$2"
	} >"$STATE.new"
	chmod 0600 "$STATE.new"
	mv -f "$STATE.new" "$STATE"
}

# check_downgrade: refuse a release older than the installed one.
check_downgrade() {
	_have=$(state_get version)
	[ -n "$_have" ] || return 0
	if older "$VERSION" "$_have"; then
		[ "$ALLOW_DOWNGRADE" = 1 ] ||
			die "kelso $_have is installed and this release is $VERSION, which is older; refusing to downgrade (a downgrade can undo security fixes; --allow-downgrade if you mean it)"
		warn "WARNING: downgrading kelso $_have to $VERSION (--allow-downgrade)"
		warn "WARNING: a release from before the broker recorded which OAuth app made a credential can't use the connections that signed in or renewed since: sign in again there, or return to the newer release. Pasted tokens aren't affected."
	fi
}

rand() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }

# tls_files DIR: the gateway's certificate and key in DIR (tls_cert.pem, tls_key.pem), given or made locally. TLS
# records which, for the broker's join: given (verified with the system roots or --ca-file) or self-signed (made
# here; the identity-signed TLS binding authenticates the gateway, --binding-only).
#
# Made here means a small local CA in $DIR/ca (kelso-ca.pem, its key kelso-ca.key 0600 in a 0700 directory no
# service reads) that may sign only server certificates (EKU serverAuth) for HOST and names under it (critical name
# constraints), and a leaf for HOST signed by it. Users trust the CA once: browsers accept a CA in their authority
# store (Firefox and Chrome on Linux use NSS, which refuses a plain server certificate there). A re-run keeps the leaf
# until it has less than SELF_SIGNED_RENEW seconds left, then signs a new one with the same CA, so nothing has to be
# trusted again; brokers accept the new key through the gateway's identity-signed binding. A leaf from an installer
# before the local CA is replaced the same way. Where the gateway runs as the installing user (binary mode without
# root) the CA key is deleted after signing (KEEP_CA_KEY=0), and a renewal makes a new CA.
SELF_SIGNED_DAYS=397
SELF_SIGNED_RENEW=2592000 # 30 days
LOCAL_CA_DAYS=3650
tls_files() {
	if [ -n "$TLS_CERT" ]; then
		cp "$TLS_CERT" "$1/tls_cert.pem"
		cp "$TLS_KEY" "$1/tls_key.pem"
		TLS=given
	elif [ -s "$1/tls_cert.pem" ] && [ -n "$(state_get tls)" ]; then
		TLS=$(state_get tls) # a re-run keeps the certificate and what it was
		if [ "$TLS" = self-signed ] && command -v openssl >/dev/null 2>&1 &&
			! openssl x509 -checkend "$SELF_SIGNED_RENEW" -noout -in "$1/tls_cert.pem" </dev/null >/dev/null 2>&1; then
			warn "the certificate $1/tls_cert.pem expires within 30 days; making a new one"
			self_signed "$1"
		fi
	else
		self_signed "$1"
	fi
}

# local_ca: $DIR/ca/kelso-ca.pem and kelso-ca.key for HOST, kept while it is for HOST, has a year left and its key
# was kept (KEEP_CA_KEY). The CA is limited to server certificates (extendedKeyUsage serverAuth, which Windows, macOS,
# NSS and Chrome apply to everything it issues) for HOST and the names under it (critical name constraints).
local_ca() {
	_ca=$DIR/ca
	mkdir -p "$_ca"
	chmod 0700 "$_ca"
	if [ -s "$_ca/kelso-ca.pem" ] && [ -s "$_ca/kelso-ca.key" ] && [ "$(cat "$_ca/host" 2>/dev/null)" = "$_h" ] &&
		openssl x509 -checkend 31536000 -noout -in "$_ca/kelso-ca.pem" </dev/null >/dev/null 2>&1; then
		return 0
	fi
	# The subject has a few random digits: browsers and certutil can't tell two authorities of one name apart.
	# Only HOST: a DNS host also excludes every IP address, an IP host permits no DNS name but the reserved .invalid.
	case $_san in
	DNS:*) _nc="permitted;DNS:$_h,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::" ;;
	*:*:*) _nc="permitted;IP:$_h/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,permitted;DNS:invalid" ;;
	*) _nc="permitted;IP:$_h/255.255.255.255,permitted;DNS:invalid" ;;
	esac
	(umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days "$LOCAL_CA_DAYS" \
		-subj "/CN=kelso local CA for $_h ($(od -An -N4 -tx1 /dev/urandom | tr -d ' \n'))" -addext "basicConstraints=critical,CA:true,pathlen:0" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" -addext "extendedKeyUsage=serverAuth" \
		-addext "nameConstraints=critical,$_nc" \
		-keyout "$_ca/kelso-ca.key" -out "$_ca/kelso-ca.pem" </dev/null 2>/dev/null) || die "openssl could not make a local CA"
	chmod 0600 "$_ca/kelso-ca.key"
	chmod 0644 "$_ca/kelso-ca.pem"
	printf '%s\n' "$_h" >"$_ca/host"
	NEW_CA=1
}

# self_signed DIR: a new leaf for HOST in DIR, signed by the local CA.
self_signed() {
	command -v openssl >/dev/null 2>&1 || die "openssl is needed to make a certificate; or pass --tls-cert/--tls-key"
	_h=${HOST#[}
	_h=${_h%]}
	case $_h in *:* | *[!0-9.]*) _san="DNS:$_h" ;; *) _san="IP:$_h" ;; esac
	case $_h in *:*) _san="IP:$_h" ;; esac
	local_ca
	printf 'subjectAltName=%s\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
		"$_san" >"$_ca/leaf.ext"
	(umask 077 && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/O=kelso gateway" \
		-keyout "$1/tls_key.pem" -out "$_ca/leaf.csr" </dev/null 2>/dev/null &&
		openssl x509 -req -in "$_ca/leaf.csr" -CA "$_ca/kelso-ca.pem" -CAkey "$_ca/kelso-ca.key" \
			-set_serial "0x$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" -days "$SELF_SIGNED_DAYS" \
			-extfile "$_ca/leaf.ext" -out "$1/tls_cert.pem" </dev/null 2>/dev/null) ||
		die "openssl could not make a certificate"
	rm -f "$_ca/leaf.csr" "$_ca/leaf.ext"
	TLS=self-signed
	if [ "$KEEP_CA_KEY" = 0 ]; then
		# The gateway runs as this user and could read the key; without it, a renewal makes a new CA to trust.
		rm -f "$_ca/kelso-ca.key"
	fi
	if [ -n "$NEW_CA" ]; then
		if [ "$KEEP_CA_KEY" = 0 ]; then
			warn "made a local CA that can sign only server certificates for $_h and names under it: $_ca/kelso-ca.pem"
			warn "(its key is deleted: the gateway runs as this user; a renewal makes a new CA to trust)"
		else
			warn "made a local CA that can sign only server certificates for $_h and names under it: $_ca/kelso-ca.pem"
			warn "(its key stays in $_ca, readable only by $(id -un))"
		fi
	fi
	warn "made a certificate for $_h signed by the local CA, valid $SELF_SIGNED_DAYS days: $1/tls_cert.pem. Running the"
	if [ "$KEEP_CA_KEY" = 0 ]; then
		warn "installer again within 30 days of its expiry makes a new CA and certificate (trust the new CA then). The"
	else
		warn "installer again within 30 days of its expiry signs a new one with the same CA. The"
	fi
	warn "broker authenticates the gateway by its identity."
}

# wait_until SECONDS WHAT CMD...: run CMD every 2 seconds until it succeeds.
wait_until() {
	_end=$(($(date +%s) + $1))
	_what=$2
	shift 2
	until "$@" </dev/null >/dev/null 2>&1; do
		[ "$(date +%s)" -lt "$_end" ] || die "timed out waiting for $_what"
		sleep 2
	done
}

# The gateway answers at its origin on this host: a liveness check only (no trust decision rests on it, hence -k).
# It connects to the address the gateway listens on (loopback when that is every interface), with the origin's name
# for TLS, so it works for a bind to one non-loopback address too. A gateway that reads PROXY headers from loopback
# (KELSO_PROXY_PROTOCOL_FROM) refuses a connection from there without one: the second try sends a v1 header naming
# this connection itself.
gateway_up() {
	_lh=${LISTEN%:*} _lp=${LISTEN##*:}
	case $_lh in '' | 0.0.0.0) _lh=127.0.0.1 ;; \[::\]) _lh='[::1]' ;; esac
	curl -fsSk --max-time 5 --connect-to "$HOST:$PORT:$_lh:$_lp" "$ORIGIN/.well-known/kelso" ||
		curl -fsSk --max-time 5 --haproxy-protocol --connect-to "$HOST:$PORT:$_lh:$_lp" "$ORIGIN/.well-known/kelso"
}

gateway_down() { ! gateway_up; }

# default_dir: where the install goes when --dir is not given (binary mode as root, binary mode as a user, compose).
default_dir() {
	[ -z "$DIR" ] || return 0
	if [ "$MODE" = compose ]; then
		DIR=$HOME/kelso
	elif [ "$ROOT" = 1 ]; then
		DIR=/var/lib/kelso
	else
		DIR=${XDG_DATA_HOME:-$HOME/.local/share}/kelso
	fi
}

# installed_origin: the origin the install in DIR serves (gateway.env's KELSO_ORIGIN, or the compose .env's), empty
# when there is none.
installed_origin() {
	if [ "$MODE" = binary ] && [ -f "$DIR/etc/gateway/gateway.env" ]; then
		# As the installer writes it (single-quoted), or as an operator may have edited it (double-quoted or bare).
		sed -n -e "s/^KELSO_ORIGIN='\(.*\)'\$/\1/p" -e 's/^KELSO_ORIGIN="\{0,1\}\([^"'"'"']*\)"\{0,1\}$/\1/p' \
			"$DIR/etc/gateway/gateway.env" | head -n1
	elif [ "$MODE" = compose ] && [ -f "$DIR/.env" ]; then
		sed -n 's/^KELSO_ORIGIN=\(.*\)$/\1/p' "$DIR/.env" | head -n1
	fi
}

# check_folder: the install folder is not a repository. Its removal would take the repository with it, and the two would
# mix. An installation that already sits in one still gets its updates.
check_folder() {
	if [ "$VERIFY_ONLY" = 1 ] || { [ ! -e "$DIR/.git" ] && [ ! -e "$DIR/deploy/install.sh" ]; }; then return 0; fi
	if [ -n "$INSTALLED_ORIGIN" ] || [ -e "$DIR/installed" ]; then
		warn "$DIR holds a repository beside this installation. Don't delete the folder to remove kelso: the repository would go too (deploy/README.md, Removing an installation)"
		return 0
	fi
	die "$DIR is a repository, not a folder for an installation; nothing was written. Name another folder, for example --dir $(quoted "$DIR-install"), or move the repository"
}

# ignore_folder keeps the install folder, which holds keys and passwords, out of a repository around it (a home folder may
# be one). Removing the folder harms no such repository, so it is no reason to refuse.
ignore_folder() {
	if [ -e "$DIR/.git" ] || [ -e "$DIR/deploy/install.sh" ] || [ -e "$DIR/.gitignore" ]; then return 0; fi
	printf '# Written by kelso: this folder holds secrets.\n*\n' >"$DIR/.gitignore"
}

# choose_origin: --origin when given, else the installed one (a re-run must not move the gateway: passkeys, brokers and
# CLIs are bound to its address), else what the person answers, else the default.
# INSTALLED_ORIGIN is the installed one; origin_changed refuses another before any files are written.
choose_origin() {
	INSTALLED_ORIGIN=$(installed_origin)
	[ -z "$ORIGIN" ] || return 0
	ORIGIN=${INSTALLED_ORIGIN:-$DEFAULT_ORIGIN}
	if [ -n "$INSTALLED_ORIGIN" ]; then
		say "Keeping the installed origin $ORIGIN"
	elif [ "${INTERACTIVE:-0}" = 1 ] && [ "$VERIFY_ONLY" = 0 ] && at_terminal; then
		ask_origin
	fi
}

# ask_origin asks who will open kelso and, for others, under which address. An empty answer (also the end of the input)
# is always "only this computer", so no wrong answer asks forever.
ask_origin() {
	section "Who will open kelso"
	say "Only this computer, or others too, such as your team or your phone? The address is kept for good."
	while :; do
		ask _w "this or others" this
		case $_w in
		this | This | THIS) return 0 ;;
		other | others | Other | Others | OTHERS) break ;;
		*) say "Answer this or others." ;;
		esac
	done
	say "Under which address will they open it? Passkeys belong to this address, chosen when kelso is installed."
	while :; do
		ask _w "Address, for example https://kelso.example.org:8443 (empty: only this computer)"
		if [ -z "$_w" ]; then
			ORIGIN=$DEFAULT_ORIGIN
			note "Only this computer can open kelso."
			return 0
		fi
		case $_w in *://*) ;; *) _w=https://$_w ;; esac
		ORIGIN=$_w
		if ! split_origin; then
			say "That is no address for this: it takes https:// and the full DNS name, with a port if it isn't 443."
			continue
		fi
		case $HOST in
		localhost | *.localhost) say "$HOST is this computer alone. Give the name the others reach it by." ;;
		\[*) say "Passkeys need a name, not an IP address." ;;
		*[!0-9.]*) return 0 ;;
		*) say "Passkeys need a name, not an IP address." ;;
		esac
	done
}

# split_origin: ORIGIN without a trailing slash, its HOST and its PORT; 1 and ORIGIN_PROBLEM when it is no origin.
split_origin() {
	case $ORIGIN in [Hh][Tt][Tt][Pp][Ss]://*) ;; *)
		ORIGIN_PROBLEM="--origin must be an https origin (passkeys need one)"
		return 1
		;;
	esac
	ORIGIN=${ORIGIN%/}
	HOSTPORT=${ORIGIN#*://}
	case $HOSTPORT in
	\[*\]:*) HOST=${HOSTPORT%:*}; PORT=${HOSTPORT##*:} ;;
	\[*\]) HOST=$HOSTPORT; PORT=443 ;;
	*:*) HOST=${HOSTPORT%:*}; PORT=${HOSTPORT##*:} ;;
	*) HOST=$HOSTPORT; PORT=443 ;;
	esac
	ORIGIN_PROBLEM="--origin is https://host[:port]: a DNS name, an IPv4 address or a bracketed IPv6 address"
	matches '^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$|^\[[0-9A-Fa-f:.]+\]$' "$HOST" ||
		return 1
	case $HOST in
	localhost | LOCALHOST | Localhost | *.* | \[*) ;;
	*) ORIGIN_PROBLEM="--origin needs the full DNS name, for example kelso.example.org"; return 1 ;;
	esac
	ORIGIN_PROBLEM="--origin has an invalid port"
	matches '^[0-9]{1,5}$' "$PORT" && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ]
}
origin_changed() {
	[ -n "$INSTALLED_ORIGIN" ] || return 0
	_was=$(printf '%s\n' "${INSTALLED_ORIGIN%/}" | LC_ALL=C tr '[:upper:]' '[:lower:]' | sed 's/:443$//')
	_want=$(printf '%s\n' "${ORIGIN%/}" | LC_ALL=C tr '[:upper:]' '[:lower:]' | sed 's/:443$//')
	if [ "$_was" != "$_want" ]; then
		start_over
		die "this install keeps its address $INSTALLED_ORIGIN; --origin cannot change it. Passkeys, brokers and CLIs are bound to it, so another address needs a fresh installation; nothing was written. For a second one beside it, name another folder with --dir"
	fi
	# Equivalent spellings must keep the stored address and its derived host and port together.
	ORIGIN=$INSTALLED_ORIGIN
	split_origin || die "$ORIGIN_PROBLEM"
	ORIGIN=$INSTALLED_ORIGIN
}

# default_listen: the gateway's listen address when --listen is not given. A re-run keeps what the installed gateway
# listens on (gateway.env, or the compose .env's KELSO_BIND); a new install listens on loopback for a localhost
# origin, else on every interface.
default_listen() {
	_was=
	if [ "$MODE" = binary ] && [ -f "$GW_ETC/gateway.env" ]; then
		_was=$(sed -n "s/^KELSO_LISTEN='\(.*\)'\$/\1/p" "$GW_ETC/gateway.env" | head -n1)
	elif [ "$MODE" = compose ] && [ -f "$DIR/.env" ]; then
		_was=$(sed -n 's/^KELSO_BIND=\(.*\)$/\1/p' "$DIR/.env" | head -n1)
		[ -z "$_was" ] || _was=$_was:$PORT
		[ "$_was" != "0.0.0.0:$PORT" ] || _was=":$PORT"
	fi
	if [ -n "$_was" ] && valid_listen "$_was"; then
		LISTEN=$_was
		return
	fi
	LISTEN=":$PORT"
	case $HOST in localhost | 127.*) LISTEN="127.0.0.1:$PORT" ;; \[::1\]) LISTEN="[::1]:$PORT" ;; esac
}

# port_taken ADDR: a program accepts connections where the gateway would listen. Without a connection it isn't known to be
# taken: the gateway's own start then says so.
port_taken() {
	_h=${1%:*}
	case $_h in '' | 0.0.0.0) _h=127.0.0.1 ;; \[::\]) _h='[::1]' ;; esac
	_n=$(curl -s -o /dev/null --noproxy '*' --connect-timeout 2 --max-time 3 -w '%{num_connects}' "http://$_h:${1##*:}/" </dev/null 2>/dev/null) || true
	matches '^[1-9]' "${_n:-0}"
}

# other_origin: this host's address with a port that nothing listens on, for a hint.
other_origin() {
	_p=$PORT
	[ "$_p" -ge 1024 ] || _p=8442
	_last=$((_p + 50))
	while [ "$_p" -lt "$_last" ] && [ "$_p" -lt 65535 ]; do
		_p=$((_p + 1))
		port_taken "${LISTEN%:*}:$_p" || break
	done
	printf 'https://%s:%s' "$HOST" "$_p"
}

# check_port: another program on the gateway's port would stop the install after its containers and data are there. An
# installation that runs holds its port itself.
check_port() {
	[ -n "$LISTEN" ] || default_listen
	port_taken "$LISTEN" || return 0
	_p=${LISTEN##*:}
	if [ -n "$INSTALLED_ORIGIN" ]; then
		if [ "$MODE" = compose ]; then
			[ -z "$(dc ps -q --status running gateway </dev/null 2>/dev/null)" ] || return 0
		elif gateway_up >/dev/null 2>&1; then
			return 0
		fi
		start_over
		die "another program uses port $_p, and this installation keeps its address $INSTALLED_ORIGIN; nothing was changed. Stop that program, then run the installer again"
	fi
	[ "$_p" = "$PORT" ] || die "another program uses port $_p of this computer; nothing was written. Name another one with --listen and run the installer again"
	die "another program, maybe another kelso, uses port $_p of this computer; nothing was written. Run the installer again with an address on another port, for example --origin $(other_origin)"
}

# start_over: how to take another address after all, while the installation holds nothing yet. Only for a Compose project
# whose containers are all from this folder: down -v removes the data of everybody who shares the name. And only if its
# database says so: the line "broker joined" in STATE is from the installer's own join, so that it is missing proves nothing.
start_over() {
	if [ "$MODE" != compose ] || [ -n "$(awk '$1 == "broker" { print $2 }' "$DIR/installed" 2>/dev/null)" ]; then return 0; fi
	_name=$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' "$DIR/.env" 2>/dev/null | head -n1)
	if [ -z "$_name" ] || [ -e "$DIR/.git" ] || [ -e "$DIR/deploy/install.sh" ]; then return 0; fi
	_all=$(project_folders "com.docker.compose.project=$_name" 2>/dev/null) || return 0
	[ -n "$_all" ] || return 0
	printf '%s\n' "$_all" | while IFS='	' read -r _p _f; do
		[ -n "$_f" ] && same_folder "$_f" || exit 1
	done || return 0
	_d=$(quoted "$DIR")
	_compose="env -u COMPOSE_PROJECT_NAME docker compose --project-directory $_d -f $(quoted "$DIR/compose.yaml")"
	case $(in_use) in
	no) ;;
	yes) return 0 ;;
	*)
		say "The installer can't tell whether the installation in $DIR is in use: its database doesn't answer, or"
		say "is from an older version. Look first:"
		say "if somebody enrolled there or a broker joined, also one on another computer, then removing it loses the passkeys,"
		say "the connections, the permission settings and the activity."
		copy_block "Start its database, then run the installer again as you did now. If the installation holds nothing, it says how to remove it:" "$_compose up -d postgres"
		return 0
		;;
	esac
	say "The installation in $DIR was never finished. Its database says that nobody enrolled and no broker joined, so it"
	say "holds nothing. To take another address, remove it with these commands, one after the other, then run the installer"
	say "with the new --origin."
	for _f in "$DIR"/ca/trusted/*/cert.pem; do
		[ ! -f "$_f" ] || { copy_block "Take back the trust in its certificate, in the folder with the installer:" "sh deploy/install.sh --untrust-ca --mode compose --dir $_d"; break; }
	done
	copy_block "Remove its containers and data:" "$_compose down -v"
	if _own=$(installer_files); then
		copy_block "Remove its folder:" "rm -r $_d"
	else
		copy_block "Remove its files. $DIR holds others too, which stay:" "cd $_d && rm -r $(printf '%s' "$_own" | tr '\n' ' ')"
	fi
}

# in_use: yes if somebody enrolled in this installation or a broker or a pool joined it, no if its database holds none of
# that, nothing if the database can't say. A broker that waits for approval hasn't joined: the installer itself registers
# one before the owner enrols.
in_use() {
	_tables="public.brokers public.oidc_links public_identity.account_passkeys public_identity.broker_pools"
	case $(ask_database "SELECT count(to_regclass(t)) FROM unnest(string_to_array('$_tables', ' ')) t") in
	0) echo no ;;
	4)
		case $(ask_database "SELECT EXISTS (SELECT FROM public.brokers WHERE status <> 'pending')
			OR EXISTS (SELECT FROM public.oidc_links) OR EXISTS (SELECT FROM public_identity.account_passkeys)
			OR EXISTS (SELECT FROM public_identity.broker_pools WHERE status NOT IN ('invited', 'pending'))") in
		f) echo no ;;
		t) echo yes ;;
		esac
		;;
	esac
}
ask_database() { dc exec -T postgres psql -X -U postgres -d kelso -Atc "$1" </dev/null 2>/dev/null || true; }

# installer_files: what the installer put into the install folder, as paths in it, one a line: a folder as a whole when
# nothing else is in it. Fails when the install folder holds anything else.
installer_files() (
	cd "$DIR" || exit 1
	_else=0
	for _e in .[!.]* ..?* *; do
		[ -e "$_e" ] || [ -L "$_e" ] || continue
		_inside=
		case $_e in
		.env | .kelso.new | compose.yaml | gateway.env | broker.env | installed | installed.new | kelso | kelso-gateway | \
			kelso-gateway.new | kelso-broker | kelso-broker.new) ;;
		.gitignore) [ "$(head -n1 "$_e" 2>/dev/null)" = "# Written by kelso: this folder holds secrets." ] || { _else=1; continue; } ;;
		secrets) _inside="pg_superuser pg_owner pg_app pg_identity tls_cert.pem tls_key.pem ca.pem upstream_ca.pem database_url identity_database_url migrate_database_url join_token upstream_client_secret" ;;
		initdb) _inside=10-kelso-roles.sh ;;
		downloads) _inside="cli cli.new" ;;
		ca) _inside="kelso-ca.pem kelso-ca.key host leaf.csr leaf.ext trusted" ;;
		*) _else=1; continue ;;
		esac
		if [ -L "$_e" ] || { [ -z "$_inside" ] && [ ! -f "$_e" ]; } || { [ -n "$_inside" ] && [ ! -d "$_e" ]; }; then _else=1; continue; fi
		[ -n "$_inside" ] || { printf '%s\n' "$_e"; continue; }
		_found='' _mixed=0
		for _f in "$_e"/.[!.]* "$_e"/..?* "$_e"/*; do
			[ -e "$_f" ] || [ -L "$_f" ] || continue
			case "$_e/ $_inside " in
			*" ${_f#"$_e"/} "*) _found="$_found$_f
" ;;
			ca/*) case $_f in ca/review.*) _found="$_found$_f
" ;; *) _mixed=1 ;; esac ;;
			*) _mixed=1 ;;
			esac
		done
		if [ "$_mixed" = 0 ]; then printf '%s\n' "$_e"; else _else=1; printf '%s' "$_found"; fi
	done
	exit "$_else"
)

# valid_listen ADDR: [host]:port with an IPv4 address, a bracketed IPv6 address, a host name or nothing as host.
# A host of digits and dots must be an IPv4 address with every octet at most 255 and no leading zero (Go's address
# parser refuses 010.0.0.1, so the gateway would fail only when it starts).
valid_listen() {
	matches '^(\[[0-9A-Fa-f:.]+\]|[0-9]{1,3}(\.[0-9]{1,3}){3}|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)?:[0-9]{1,5}$' "$1" &&
		[ "${1##*:}" -ge 1 ] && [ "${1##*:}" -le 65535 ] || return 1
	_h=${1%:*}
	case $_h in
	'' | *[!0-9.]*) return 0 ;;
	esac
	matches '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' "$_h" || return 1
	_ifs=$IFS
	IFS=.
	# shellcheck disable=SC2086 # split on the dots
	set -- $_h
	IFS=$_ifs
	for _o; do
		case $_o in 0?*) return 1 ;; esac
		[ "$_o" -le 255 ] || return 1
	done
}

# --- binary mode ---------------------------------------------------------------------------------------------------
#
# As root (systemd system units), the gateway and the broker run as two system users, kelso-gateway and
# kelso-broker, each owning only its own state directory (0700) and reading only its own configuration. The broker
# exists so that a compromised gateway can't reach the credentials: under one user, any code execution in the
# gateway could read the broker's identity and sealing keys and its store. The units also drop every capability
# (the gateway keeps CAP_NET_BIND_SERVICE for a port below 1024), restrict the system calls and address families,
# make the rest of the file system read-only and the other service's directories inaccessible.
#
# Without root (systemd user units, or none) both run as the installing user, which gives no separation between
# them: the installer says so. Install as root for a host that holds real credentials.

# run_as USER CMD...: run CMD as USER when installing as root, else as this user.
run_as() {
	_u=$1
	shift
	if [ "$ROOT" = 1 ]; then
		if command -v runuser >/dev/null 2>&1; then
			runuser -u "$_u" -- "$@"
		else
			setpriv --reuid="$_u" --regid="$_u" --init-groups -- "$@"
		fi
	else
		"$@"
	fi
}

# protect_output: what the installer prints includes the enrol code (never the recovery key: the owner sets that in
# the web admin, ADR-0045). When its output goes to a
# file (`sh install.sh >install.log`, systemd-run's StandardOutput=file:…), the caller's umask (often 022) made that
# file readable by everyone: make it 0600 before anything secret is written. Only a file this user owns (the caller
# created it for this run, as this user) is changed; another's is left alone, with a warning. A pipe (`| tee log`)
# can't be reached from here; deploy/README.md says so. Linux only (/proc); elsewhere it does nothing.
protect_output() {
	for _fd in 1 2; do
		_f=$(readlink "/proc/$$/fd/$_fd" 2>/dev/null) || continue
		[ -f "$_f" ] || continue
		# Owned by this user: find's -user, since test -O is not POSIX (dash has it, other sh may not).
		if [ -z "$(find "$_f" -prune -user "$(id -u)" 2>/dev/null)" ]; then
			warn "WARNING: the output goes to $_f, which another user owns; it will hold the enrol code"
			continue
		fi
		chmod 0600 "$_f" 2>/dev/null || warn "WARNING: cannot make $_f 0600; it will hold the enrol code"
	done
}

# host_addr BROKER NAME: print NAME's first address as the broker resolves it (`kelso-broker resolve`, the release's
# broker binary). When that binary can't run here (a temporary directory mounted noexec, as hardened servers mount
# /tmp: exit 126) or has no resolve command, the system's resolver answers instead (getent, which reads the same
# /etc/hosts and DNS servers). Returns 0 with an address, 1 when there is none, 3 when the broker's DNS lookup failed,
# 2 when nothing could tell.
# Its variables are its own (_h*): a caller's _rc must not see the broker's exit code when getent answered.
host_addr() {
	_hrc=0
	_hout=$("$1" resolve "$2" 2>/dev/null) || _hrc=$?
	case $_hrc in
	0) printf '%s\n' "$_hout" | head -n1; return 0 ;;
	1) return 1 ;; # the broker's resolver: no such host
	3) return 3 ;; # the broker's resolver: the lookup failed (a timeout, a failing DNS server)
	esac
	command -v getent >/dev/null 2>&1 || return 2
	_hout=$(getent hosts "$2" 2>/dev/null | awk '{ print $1; exit }')
	[ -n "$_hout" ] || return 1
	printf '%s\n' "$_hout"
}

# origin_resolves BROKER: the broker on this host dials the origin by its name, at join and on every reconnect. When
# this host can't resolve that name (a tailnet name with MagicDNS off here, a name only other machines' DNS knows),
# the join fails with "no such host". The release's broker binary (not yet installed) answers with its own resolver
# (host_addr), so the check is the broker's, not the system's NSS: stop before installing anything, and name the fix:
# the /etc/hosts line pointing the name at the address the gateway listens on.
origin_resolves() {
	# An address needs no lookup: a bracketed IPv6 literal (HOST keeps its brackets) or an IPv4 one.
	case $HOST in \[*\]) return 0 ;; esac
	if matches '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' "$HOST"; then return 0; fi
	_rc=0
	host_addr "$1" "$HOST" >/dev/null || _rc=$?
	case $_rc in
	0) return 0 ;;
	1) ;; # the broker's resolver says the name doesn't exist
	3)
		# A timeout or a failing DNS server, not a missing name: it may pass by the time the broker joins.
		warn "The DNS lookup of $HOST failed on this host (not \"no such host\"); continuing. If the join fails, check DNS."
		return 0
		;;
	*)
		warn "Could not check that this host resolves $HOST as the broker will; continuing."
		return 0
		;;
	esac
	_lh=${LISTEN%:*}
	case $_lh in
	'' | 0.0.0.0) _ip=127.0.0.1 ;;
	\[::\]) _ip=::1 ;;
	\[*\]) _ip=${_lh#\[}; _ip=${_ip%\]} ;;
	*[!0-9.]*) _ip=$(host_addr "$1" "$_lh") || _ip= ;; # --listen names a host: its address
	*) _ip=$_lh ;;
	esac
	warn "This host can't resolve $HOST, the origin's host name, so the broker installed here couldn't reach the gateway."
	warn "Make the name resolve on this host (a tailnet name: turn on MagicDNS here, e.g. tailscale set --accept-dns=true),"
	if [ -n "$_ip" ]; then
		warn "or point it at the gateway on this host, then run the installer again:"
		warn "  echo '$_ip $HOST' >>/etc/hosts"
	else
		warn "or add the address the gateway listens on ($_lh doesn't resolve here either) for $HOST to /etc/hosts."
	fi
	die "the origin's host name $HOST does not resolve on this host"
}

# system_user NAME HOME: create the system user NAME (and its group) unless it exists.
system_user() {
	if getent passwd "$1" >/dev/null 2>&1; then
		return 0
	fi
	_nologin=/usr/sbin/nologin
	[ -x "$_nologin" ] || _nologin=/sbin/nologin
	useradd --system --user-group --no-create-home --home-dir "$2" --shell "$_nologin" "$1" </dev/null ||
		die "cannot create the system user $1"
	say "Created the system user $1"
}

# own USER:GROUP MODE PATH...: as root, give PATHs to USER:GROUP with MODE; else MODE only.
own() {
	_o=$1 _m=$2
	shift 2
	if [ "$ROOT" = 1 ]; then
		chown "$_o" "$@" || die "cannot chown $*"
	fi
	chmod "$_m" "$@"
}

# unit NAME DESCRIPTION USER ENVFILE RWDIR HIDE EXEC: a systemd unit for one service. RWDIR is the only path it may
# write; HIDE is the other service's paths, inaccessible to it. A service that fails to start (a --listen address,
# such as a tailnet's, that comes up late after boot) is restarted every 5 seconds without a start limit, instead of
# systemd's default five quick tries before it gives up.
unit() {
	_n=$1 _d=$2 _u=$3 _e=$4 _rw=$5 _hide=$6
	shift 6
	cat <<EOF
[Unit]
Description=$_d
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
EnvironmentFile=$_e
ExecStart=$*
Restart=on-failure
RestartSec=5s
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=$_rw
EOF
	if [ "$SYSTEMD" = system ]; then
		_caps=
		if [ "$_n" = kelso-gateway ] && [ "$PORT" -lt 1024 ]; then _caps=CAP_NET_BIND_SERVICE; fi
		_home=yes
		case "$DIR/ $PREFIX/" in /home/* | /root/* | *' /home/'* | *' /root/'*) _home=read-only ;; esac
		cat <<EOF
User=$_u
Group=$_u
InaccessiblePaths=$_hide
CapabilityBoundingSet=$_caps
AmbientCapabilities=$_caps
ProtectHome=$_home
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
EOF
	fi
	cat <<EOF

[Install]
WantedBy=$([ "$SYSTEMD" = user ] && echo default.target || echo multi-user.target)
EOF
}

install_binary() {
	if [ "$ROOT" = 1 ]; then
		[ "$OS" = linux ] || die "--mode binary as root runs the services as system users under systemd, on Linux"
		PREFIX=${PREFIX:-/usr/local/bin}
		SYSTEMD=${SYSTEMD:-system}
		[ "$SYSTEMD" != user ] || die "--systemd user is for installs without root"
		GW_USER=kelso-gateway BR_USER=kelso-broker
	else
		PREFIX=${PREFIX:-$HOME/.local/bin}
		SYSTEMD=${SYSTEMD:-user}
		[ "$SYSTEMD" != system ] || die "--systemd system needs root (it runs the services as their own system users)"
		GW_USER=$(id -un) BR_USER=$GW_USER
		KEEP_CA_KEY=0
		warn "WARNING: installing without root: the gateway and the broker run as the same user ($GW_USER), so nothing"
		warn "separates them; code running in the gateway could read the broker's keys and credentials. Install as root"
		warn "(sudo sh) on a host that holds real credentials: each service then runs as its own system user."
	fi
	case $SYSTEMD in system | user | none) ;; *) die "--systemd is system, user or none" ;; esac
	STATE=$DIR/installed
	GW_ETC=$DIR/etc/gateway BR_ETC=$DIR/etc/broker
	check_downgrade
	[ -n "$LISTEN" ] || default_listen

	# A re-run reuses the database URL it stored, and asks for the schema owner's (never stored) only when the
	# release changes: the same release has no migrations to run.
	if [ -z "$DATABASE_URL" ] && [ -s "$GW_ETC/database_url" ]; then
		DATABASE_URL=$(head -n 1 "$GW_ETC/database_url")
	fi
	if [ -z "$DATABASE_URL" ]; then
		ask_secret DATABASE_URL "The gateway's database URL (role kelso_app; or set KELSO_DATABASE_URL)"
	fi
	[ -n "$DATABASE_URL" ] || die "--mode binary needs the database URL of an existing Postgres (role kelso_app)"
	one_line "the database URL" "$DATABASE_URL"
	# Accounts, passkeys and web sessions are in the identity schema, which kelso_app can't read: the gateway's
	# second pool logs in as the install's identity role (29 The identity schema).
	if [ -z "$IDENTITY_DATABASE_URL" ] && [ -s "$GW_ETC/identity_database_url" ]; then
		IDENTITY_DATABASE_URL=$(head -n 1 "$GW_ETC/identity_database_url")
	fi
	if [ -z "$IDENTITY_DATABASE_URL" ]; then
		ask_secret IDENTITY_DATABASE_URL "The gateway's identity database URL (role public_identity; or set KELSO_IDENTITY_DATABASE_URL)"
	fi
	[ -n "$IDENTITY_DATABASE_URL" ] || die "--mode binary needs the identity database URL (role public_identity)"
	[ "$IDENTITY_DATABASE_URL" != "$DATABASE_URL" ] || die "the identity database URL must log in as the identity role, not kelso_app"
	one_line "the identity database URL" "$IDENTITY_DATABASE_URL"
	if [ -z "$MIGRATE_DATABASE_URL" ] && [ -z "${KELSO_MIGRATE_DATABASE_URL+set}" ] && [ "$(state_get version)" != "$VERSION" ]; then
		ask_secret MIGRATE_DATABASE_URL "The schema owner's database URL, to run the migrations (empty: they were run already)"
	fi
	one_line "the migration database URL" "$MIGRATE_DATABASE_URL"
	if [ -z "${KELSO_DATABASE_ALLOW_UNVERIFIED_TLS+set}" ] && [ -f "$GW_ETC/gateway.env" ]; then
		DATABASE_UNVERIFIED=$(sed -n "s/^KELSO_DATABASE_ALLOW_UNVERIFIED_TLS='\{0,1\}\([a-z]*\)'\{0,1\}\$/\1/p" "$GW_ETC/gateway.env" | tail -n1)
	fi
	case $DATABASE_UNVERIFIED in
	true) ;;
	'' | false) DATABASE_UNVERIFIED=false ;;
	*) die "KELSO_DATABASE_ALLOW_UNVERIFIED_TLS is true or false" ;;
	esac

	# The release's binaries, checked against the manifest, before anything on the host changes; its broker answers
	# whether this host resolves the origin's name as the installed broker will.
	for b in kelso-gateway kelso-broker kelso; do
		artefact "$b" "$TMP/$b"
	done
	chmod 0755 "$TMP/kelso-broker"
	origin_resolves "$TMP/kelso-broker"
	check_port

	if [ "$ROOT" = 1 ]; then
		system_user "$GW_USER" "$DIR/gateway"
		system_user "$BR_USER" "$DIR/broker"
	fi
	mkdir -p "$DIR/gateway" "$DIR/broker" "$GW_ETC" "$BR_ETC" "$PREFIX"
	ignore_folder
	chmod 0755 "$DIR" "$DIR/etc"
	own "$GW_USER:$GW_USER" 0700 "$DIR/gateway"
	own "$BR_USER:$BR_USER" 0700 "$DIR/broker"
	own "root:$GW_USER" 0750 "$GW_ETC"
	own "root:$BR_USER" 0750 "$BR_ETC"

	# Each binary is copied next to its final name and renamed over it: a running service or a concurrent reader
	# never sees a half-written file.
	for b in kelso-gateway kelso-broker kelso; do
		cp "$TMP/$b" "$PREFIX/.$b.new"
		chmod 0755 "$PREFIX/.$b.new"
		mv -f "$PREFIX/.$b.new" "$PREFIX/$b"
	done
	say "Installed kelso-gateway, kelso-broker and kelso $VERSION into $PREFIX"
	cli_downloads "$DIR/downloads"

	tls_files "$GW_ETC"
	own "root:$GW_USER" 0640 "$GW_ETC/tls_cert.pem" "$GW_ETC/tls_key.pem"
	if [ -n "$CA_FILE" ]; then
		cp "$CA_FILE" "$BR_ETC/ca.pem"
		own "root:$BR_USER" 0640 "$BR_ETC/ca.pem"
		BR_CA=$BR_ETC/ca.pem
	fi
	# The identity provider's roots (a private CA): init's host commands and serve read them. A re-run keeps them.
	if [ -n "$UP_CA_FILE" ]; then
		cp "$UP_CA_FILE" "$GW_ETC/upstream_ca.pem"
	fi
	_upca=
	if [ -s "$GW_ETC/upstream_ca.pem" ]; then
		own "root:$GW_USER" 0640 "$GW_ETC/upstream_ca.pem"
		_upca="KELSO_UPSTREAM_CA_FILE='$GW_ETC/upstream_ca.pem'"
	fi
	[ -n "$LISTEN" ] || default_listen
	# The database URL holds a password: a file only the gateway's user reads, named by KELSO_DATABASE_URL_FILE,
	# so it is in no process's environment.
	printf '%s\n' "$DATABASE_URL" >"$GW_ETC/database_url"
	own "root:$GW_USER" 0640 "$GW_ETC/database_url"
	printf '%s\n' "$IDENTITY_DATABASE_URL" >"$GW_ETC/identity_database_url"
	own "root:$GW_USER" 0640 "$GW_ETC/identity_database_url"
	# The env files are read by systemd (as root), this installer and the host commands (pkg/hostenv): they hold
	# paths, no secrets, so the service's group may read its own (a host command run as that user finds its state).
	# The installer writes its own settings; every other line an operator added (KELSO_ADMIN_SESSION_MAX,
	# KELSO_BROKER_LOG_LEVEL, comments) survives a re-run, before them (write_env).
	write_env "$GW_ETC/gateway.env" 'STATE_DIR|ORIGIN|LISTEN|TLS_CERT|TLS_KEY|DATABASE_URL|DATABASE_URL_FILE|IDENTITY_DATABASE_URL|IDENTITY_DATABASE_URL_FILE|DATABASE_ALLOW_UNVERIFIED_TLS|CLI_DOWNLOADS|CLI|UPSTREAM_CA_FILE|UPSTREAM_CLIENT_SECRET|UPSTREAM_CLIENT_SECRET_FILE' <<EOF
KELSO_STATE_DIR='$DIR/gateway'
KELSO_ORIGIN='$ORIGIN'
KELSO_LISTEN='$LISTEN'
KELSO_TLS_CERT='$GW_ETC/tls_cert.pem'
KELSO_TLS_KEY='$GW_ETC/tls_key.pem'
KELSO_DATABASE_URL_FILE='$GW_ETC/database_url'
KELSO_IDENTITY_DATABASE_URL_FILE='$GW_ETC/identity_database_url'
KELSO_DATABASE_ALLOW_UNVERIFIED_TLS='$DATABASE_UNVERIFIED'
KELSO_CLI_DOWNLOADS='$DIR/downloads'
KELSO_CLI='$(pages_cli)'${_upca:+
$_upca}
EOF
	write_env "$BR_ETC/broker.env" 'BROKER_HOME' <<EOF
KELSO_BROKER_HOME='$DIR/broker'
EOF
	own "root:$GW_USER" 0640 "$GW_ETC/gateway.env"
	own "root:$BR_USER" 0640 "$BR_ETC/broker.env"
	link_host_env

	if [ "$SYSTEMD" != none ]; then
		UNITS=$SYSTEMD_UNIT_DIR
		[ "$SYSTEMD" = user ] && UNITS=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
		mkdir -p "$UNITS"
		unit kelso-gateway "kelso gateway" "$GW_USER" "$GW_ETC/gateway.env" "$DIR/gateway" "$DIR/broker $BR_ETC" \
			"$PREFIX/kelso-gateway serve" >"$UNITS/kelso-gateway.service"
		unit kelso-broker "kelso broker" "$BR_USER" "$BR_ETC/broker.env" "$DIR/broker" "$DIR/gateway $GW_ETC" \
			"$PREFIX/kelso-broker run" >"$UNITS/kelso-broker.service"
		chmod 0644 "$UNITS/kelso-gateway.service" "$UNITS/kelso-broker.service"
		say "Wrote systemd units to $UNITS"
	fi
}

# write_env FILE MANAGED: FILE becomes every line of the old FILE that doesn't set one of the installer's own keys
# (KELSO_<name> for a name in the ERE alternation MANAGED), followed by the installer's lines (standard input): what
# an operator added by hand stays, in its order. A line sets a key however a reader of the file spells it: systemd and
# pkg/hostenv skip leading blanks and blanks before "=", sh and pkg/hostenv take an "export " prefix; so a stale or
# hand-written line can't set an installer-owned key (the database URL's file, the TLS paths, the origin), and the
# installer's lines come last, which every reader takes over an earlier one. KELSO_DATABASE_URL counts as the
# gateway's own: the URL lives in database_url (KELSO_DATABASE_URL_FILE), and the gateway refuses both. Written
# beside FILE and renamed over it, so no reader sees half a file.
write_env() {
	_re="^[[:space:]]*(export[[:space:]]+)?KELSO_($2)[[:space:]]*="
	: >"$1.new"
	chmod 0600 "$1.new"
	if [ -f "$1" ]; then
		_n=$(grep -Evc "$_re" "$1" || true)
		if [ "${_n:-0}" -gt 0 ]; then
			grep -Ev "$_re" "$1" >>"$1.new" || true
			say "Kept $_n line(s) added by hand to $1"
		fi
	fi
	cat >>"$1.new"
	mv -f "$1.new" "$1"
}

# link_host_env links the env files where the host commands look for them (pkg/hostenv), so `kelso-gateway admin
# enrol-code` or `kelso-broker credential set …` work without sourcing them: /etc/kelso as root, else the user's
# config directory (kelso-host); KELSO_HOST_ENV_DIR overrides both.
link_host_env() {
	HOST_ENV=${KELSO_HOST_ENV_DIR:-}
	if [ -z "$HOST_ENV" ]; then
		if [ "$ROOT" = 1 ]; then
			HOST_ENV=/etc/kelso
		elif [ "$OS" = darwin ]; then
			HOST_ENV="$HOME/Library/Application Support/kelso-host"
		else
			HOST_ENV=${XDG_CONFIG_HOME:-$HOME/.config}/kelso-host
		fi
	fi
	# pkg/hostenv trusts the directory only if it is this user's or root's and writable by no one else.
	mkdir -p "$HOST_ENV"
	if [ "$ROOT" = 1 ]; then
		own root:root 0755 "$HOST_ENV"
	else
		chmod 0700 "$HOST_ENV"
	fi
	ln -sf "$GW_ETC/gateway.env" "$HOST_ENV/gateway.env"
	ln -sf "$BR_ETC/broker.env" "$HOST_ENV/broker.env"
}

# The binary mode's steps. Every command runs as the service's user; stdin is /dev/null unless the caller pipes.
#
# The env files are never sourced here: they hold lines an operator added, and this script often runs as root, so a
# line such as KELSO_X=$(…) would run as root, and KELSO_X=a b would run b. The commands get the installer's own
# settings, the values it wrote to the files (gw_env, br_env), and nothing else from them.
gw_env() {
	KELSO_STATE_DIR=$DIR/gateway KELSO_ORIGIN=$ORIGIN KELSO_LISTEN=$LISTEN KELSO_TLS_CERT=$GW_ETC/tls_cert.pem \
		KELSO_TLS_KEY=$GW_ETC/tls_key.pem KELSO_DATABASE_URL_FILE=$GW_ETC/database_url KELSO_CLI_DOWNLOADS=$DIR/downloads
	KELSO_IDENTITY_DATABASE_URL_FILE=$GW_ETC/identity_database_url KELSO_DATABASE_ALLOW_UNVERIFIED_TLS=$DATABASE_UNVERIFIED
	export KELSO_STATE_DIR KELSO_ORIGIN KELSO_LISTEN KELSO_TLS_CERT KELSO_TLS_KEY KELSO_DATABASE_URL_FILE KELSO_CLI_DOWNLOADS \
		KELSO_IDENTITY_DATABASE_URL_FILE KELSO_DATABASE_ALLOW_UNVERIFIED_TLS
	# The URLs given to the installer are in database_url and identity_database_url now; the gateway refuses both
	# forms at once.
	unset KELSO_DATABASE_URL KELSO_IDENTITY_DATABASE_URL KELSO_UPSTREAM_CA_FILE KELSO_UPSTREAM_CLIENT_SECRET \
		KELSO_UPSTREAM_CLIENT_SECRET_FILE
	if [ -s "$GW_ETC/upstream_ca.pem" ]; then
		KELSO_UPSTREAM_CA_FILE=$GW_ETC/upstream_ca.pem
		export KELSO_UPSTREAM_CA_FILE
	fi
}
br_env() {
	KELSO_BROKER_HOME=$DIR/broker
	export KELSO_BROKER_HOME
}
# bin_gw_init ARGS...: init with the schema owner's URL.
bin_gw_init() {
	(gw_env && KELSO_MIGRATE_DATABASE_URL=$MIGRATE_DATABASE_URL && export KELSO_MIGRATE_DATABASE_URL &&
		run_as "$GW_USER" "$PREFIX/kelso-gateway" init "$@" </dev/null)
}
bin_gw_join_token() {
	(gw_env && run_as "$GW_USER" "$PREFIX/kelso-gateway" admin join-token --json </dev/null)
}
# bin_broker_join TOKENFILE ARGS...: the token reaches the broker as a file, never a command line.
bin_broker_join() {
	_t=$1
	shift
	(br_env && KELSO_JOIN_TOKEN_FILE=$_t && export KELSO_JOIN_TOKEN_FILE &&
		run_as "$BR_USER" "$PREFIX/kelso-broker" join "$@" </dev/null)
}
# bin_join_token_file TOKEN: a file only the broker's user reads; join removes it.
bin_join_token_file() {
	printf '%s\n' "$1" >"$BR_ETC/join_token" && own "root:$BR_USER" 0640 "$BR_ETC/join_token" && echo "$BR_ETC/join_token"
}
bin_broker() { (br_env && run_as "$BR_USER" "$PREFIX/kelso-broker" "$@"); }
bin_start() { # bin_start SERVICE: start it, or restart it on an upgrade
	case $SYSTEMD in
	system) systemctl daemon-reload </dev/null && systemctl enable "$1" </dev/null && systemctl restart "$1" </dev/null ;;
	user) systemctl --user daemon-reload </dev/null && systemctl --user enable "$1" </dev/null &&
		systemctl --user restart "$1" </dev/null ;;
	none)
		_env=$GW_ETC/gateway.env _cmd=serve _u=$GW_USER
		if [ "$1" = kelso-broker ]; then _env=$BR_ETC/broker.env _cmd=run _u=$BR_USER; fi
		say ""
		say "Start (or restart) $1 now, in another terminal (--systemd none):"
		if [ "$ROOT" = 1 ]; then
			say "  sh -c 'set -a; . $_env; exec runuser -u $_u -- $PREFIX/$1 $_cmd'"
		else
			say "  sh -c 'set -a; . $_env; exec $PREFIX/$1 $_cmd'"
		fi
		;;
	esac
}

bin_stop() { # bin_stop SERVICE: stop it (--systemd none: ask for that)
	case $SYSTEMD in
	system) systemctl stop "$1" </dev/null ;;
	user) systemctl --user stop "$1" </dev/null ;;
	none) say "Stop $1 now, in another terminal (--systemd none)." ;;
	esac
}

# --- compose mode --------------------------------------------------------------------------------------------------

# choose_project: PROJECT, the name Compose gives this installation's containers, networks and volumes. It is kept in
# .env, so every docker compose command in the install folder means this installation. An installation keeps its own
# name, whatever the shell says: under another it would start empty, beside its own data. One from before .env held
# the name has it in its host scripts (without one there: the compose file's name), one from before those in its
# broker's network or on its containers.
choose_project() {
	PROJECT='' _installed=
	if [ -f "$DIR/.env" ]; then
		_installed=1
		PROJECT=$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' "$DIR/.env" | head -n1)
	fi
	if [ -z "$PROJECT" ] && [ -f "$DIR/kelso-gateway" ]; then
		_installed=1
		PROJECT=$(sed -n "s/^export COMPOSE_PROJECT_NAME='\(.*\)'\$/\1/p" "$DIR/kelso-gateway" | head -n1)
		PROJECT=${PROJECT:-kelso}
	fi
	if [ -z "$PROJECT" ] && [ -n "$_installed" ]; then
		PROJECT=$(sed -n 's/^KELSO_BROKER_NETWORK=\(.*\)_edge$/\1/p' "$DIR/.env" | head -n1)
		[ -n "$PROJECT" ] || PROJECT=$(project_here) || exit 1
		[ -n "$PROJECT${COMPOSE_PROJECT_NAME:-}" ] || die "cannot tell which Compose project the installation in $DIR is; nothing was written. Run the installer again with COMPOSE_PROJECT_NAME set to its name: kelso, unless you chose another when you installed it. docker compose ls -a and docker volume ls show the names in use"
	fi
	if [ -n "$PROJECT" ] && [ "${COMPOSE_PROJECT_NAME:-$PROJECT}" != "$PROJECT" ]; then
		warn "this installation keeps its Compose project name $PROJECT; COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-} is not used"
	fi
	PROJECT=${PROJECT:-${COMPOSE_PROJECT_NAME:-kelso}}
	matches '^[a-z0-9][a-z0-9_-]*$' "$PROJECT" ||
		die "COMPOSE_PROJECT_NAME takes lower-case letters, digits, - and _, and starts with a letter or digit; nothing was written"
	check_project
}

# project_folders FILTER: "project<TAB>folder" of the containers with this label, each pair once.
project_folders() {
	_l=$(docker ps -a --filter "label=$1" \
		--format '{{.Label "com.docker.compose.project"}}{{"\t"}}{{.Label "com.docker.compose.project.working_dir"}}' </dev/null) ||
		die "docker ps failed; nothing was written"
	[ -z "$_l" ] || printf '%s\n' "$_l" | sort -u
}

# project_here: the project whose containers were started from this folder; empty when there is none, or more than one.
project_here() {
	_all=$(project_folders com.docker.compose.project.working_dir) || exit 1
	printf '%s\n' "$_all" | while IFS='	' read -r _p _f; do
		if [ -n "$_f" ] && same_folder "$_f"; then printf '%s\n' "$_p"; fi
	done | sort -u | awk '{ p = $0 } END { if (NR == 1) print p }'
}

# same_folder FOLDER: FOLDER is the install folder, also by another path.
same_folder() {
	_here=$(cd "$DIR" 2>/dev/null && pwd -P) || return 1
	_there=$(cd "$1" 2>/dev/null && pwd -P) || return 1
	[ "$_here" = "$_there" ]
}

# folder_gone FOLDER: no installation is in FOLDER any more. One that this user may not look into counts as there.
folder_gone() {
	_up=$1
	while [ ! -e "$_up" ] && [ "$_up" != / ] && [ "$_up" != . ]; do _up=$(dirname "$_up"); done
	[ -x "$_up" ] && [ ! -e "$1/compose.yaml" ]
}

# check_project: no other installation has the name PROJECT. Two with one name share their containers and data: the
# second would take over the first one's, and removing one removes both. Volumes don't say which folder they belong to,
# so for a new installation any is another one's. An installation whose folder was moved still has containers that name
# the folder from before, where nothing is now.
check_project() {
	[ -n "$LISTEN" ] || default_listen
	_address=
	if [ -z "$_installed" ] && port_taken "$LISTEN"; then _address=" and a port of its own, --origin $(other_origin),"; fi
	_own="choose a name of its own for this installation, for example COMPOSE_PROJECT_NAME=$PROJECT-2,$_address and run the installer again"
	_folders=$(project_folders "com.docker.compose.project=$PROJECT") || exit 1
	if [ -z "$_installed" ]; then
		[ -z "$_folders" ] ||
			die "the Compose project $PROJECT is there already, from $(printf '%s\n' "$_folders" | cut -f2 | tr '\n' ' ' | sed 's/ $//'); nothing was written. For an installation beside it, $_own. If that one was moved, give its folder with --dir"
		_vols=$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" </dev/null) || die "docker volume ls failed; nothing was written"
		[ -z "$_vols" ] ||
			die "volumes of a Compose project $PROJECT are there already ($(printf '%s' "$_vols" | tr '\n' ' ')); nothing was written. They hold the data of an installation that is stopped, or whose folder was deleted. To keep them, $_own"
		return 0
	fi
	printf '%s\n' "$_folders" | while IFS='	' read -r _p _f; do
		if [ -z "$_p" ] || same_folder "$_f"; then continue; fi
		if [ -n "$_f" ] && folder_gone "$_f"; then
			warn "the containers of $PROJECT were started from $_f, where no installation is any more: this one counts as moved from there"
			continue
		fi
		die "the Compose project $PROJECT belongs to another folder too, ${_f:-unknown to Docker}; nothing was written. Two installations with one name share their data. If $DIR is a copy, run the installer for that folder instead, or move that folder away to go on here. For a new installation take a new --dir, and $_own"
	done || exit 1
}

install_compose() {
	command -v docker >/dev/null 2>&1 || die "--mode compose needs Docker with the compose plugin"
	docker compose version </dev/null >/dev/null 2>&1 || die "--mode compose needs the Docker compose plugin (docker compose)"
	STATE=$DIR/installed
	choose_project
	check_port
	mkdir -p "$DIR/secrets" "$DIR/initdb"
	chmod 0700 "$DIR" "$DIR/secrets"
	ignore_folder
	check_downgrade
	artefact compose.yaml "$TMP/compose.yaml"
	artefact 10-kelso-roles.sh "$TMP/10-kelso-roles.sh"
	GATEWAY_IMAGE=$(image kelso-gateway)
	BROKER_IMAGE=$(image kelso-broker)
	mv -f "$TMP/compose.yaml" "$DIR/compose.yaml"
	mv -f "$TMP/10-kelso-roles.sh" "$DIR/initdb/10-kelso-roles.sh"
	chmod 0644 "$DIR/compose.yaml"
	chmod 0755 "$DIR/initdb" "$DIR/initdb/10-kelso-roles.sh"
	for s in pg_superuser pg_owner pg_app pg_identity; do
		[ -s "$DIR/secrets/$s" ] || rand >"$DIR/secrets/$s"
	done
	tls_files "$DIR/secrets"
	# The broker's extra roots, mounted into its container (an empty file when there are none).
	if [ -n "$CA_FILE" ]; then
		cp "$CA_FILE" "$DIR/secrets/ca.pem"
	elif [ ! -f "$DIR/secrets/ca.pem" ]; then
		: >"$DIR/secrets/ca.pem"
	fi
	# The identity provider's roots, mounted into the gateway's container (empty when there are none, and then
	# KELSO_UPSTREAM_CA_FILE is empty in .env, which the gateway reads as unset). A re-run keeps them.
	if [ -n "$UP_CA_FILE" ]; then
		cp "$UP_CA_FILE" "$DIR/secrets/upstream_ca.pem"
	elif [ ! -f "$DIR/secrets/upstream_ca.pem" ]; then
		: >"$DIR/secrets/upstream_ca.pem"
	fi
	_upca=
	[ ! -s "$DIR/secrets/upstream_ca.pem" ] || _upca=/run/secrets/upstream_ca
	# Compose bind-mounts these files into the containers, which read them as their own users (postgres, nonroot),
	# so the files are 0644; the secrets directory (0700) keeps the other users of this host out.
	# The gateway's database URL is a compose secret too (KELSO_DATABASE_URL_FILE): no secret is in a container's
	# environment, where `docker inspect` shows it.
	printf 'postgres://kelso_app:%s@postgres:5432/kelso?sslmode=disable\n' "$(cat "$DIR/secrets/pg_app")" >"$DIR/secrets/database_url"
	# The identity pool's URL (KELSO_IDENTITY_DATABASE_URL_FILE): the install's identity role, public_identity.
	printf 'postgres://public_identity:%s@postgres:5432/kelso?sslmode=disable\n' "$(cat "$DIR/secrets/pg_identity")" \
		>"$DIR/secrets/identity_database_url"
	chmod 0644 "$DIR/secrets/pg_superuser" "$DIR/secrets/pg_owner" "$DIR/secrets/pg_app" "$DIR/secrets/pg_identity" \
		"$DIR/secrets/tls_cert.pem" "$DIR/secrets/tls_key.pem" "$DIR/secrets/ca.pem" "$DIR/secrets/database_url" \
		"$DIR/secrets/identity_database_url" "$DIR/secrets/upstream_ca.pem"
	[ -n "$LISTEN" ] || default_listen
	# Compose publishes the gateway's port on one address of this host (the container listens on every interface).
	PUBLISH=${LISTEN%:*}
	[ "${LISTEN##*:}" = "$PORT" ] || die "--mode compose publishes the origin's port $PORT: --listen ADDR:$PORT"
	case $PUBLISH in
	'') PUBLISH=0.0.0.0 ;;
	\[*\]) ;;
	*[!0-9.]*) die "--mode compose needs an IP address in --listen, not a host name" ;;
	esac
	cat >"$DIR/.env" <<EOF
COMPOSE_PROJECT_NAME=$PROJECT
KELSO_VERSION=$VERSION
KELSO_GATEWAY_IMAGE=$GATEWAY_IMAGE
KELSO_BROKER_IMAGE=$BROKER_IMAGE
KELSO_ORIGIN=$ORIGIN
KELSO_PORT=$PORT
KELSO_BIND=$PUBLISH
KELSO_UPSTREAM_CA_FILE=$_upca
EOF
	chmod 0600 "$DIR/.env"
	# The operator's settings, one file per container: made once, and theirs from then on.
	for s in gateway broker; do
		[ -e "$DIR/$s.env" ] || printf '# Settings of kelso-%s, NAME=value a line. install.sh keeps this file; run it again to apply a change.\n' "$s" >"$DIR/$s.env"
		chmod 0600 "$DIR/$s.env"
	done
	host_script gateway
	host_script broker
	# The builds are in a folder below the mounted one: cli_downloads replaces it, and the running container sees the new one.
	mkdir -p "$DIR/downloads"
	chmod 0755 "$DIR/downloads"
	cli_downloads "$DIR/downloads/cli"
	install_cli
	printf "KELSO_CLI='%s'\n" "$(pages_cli)" >>"$DIR/.env"
	say "Wrote $DIR/compose.yaml; images pinned by digest:"
	say "  $GATEWAY_IMAGE"
	say "  $BROKER_IMAGE"
	say "Pulling the images…"
	# An image named by its id is in this Docker already, and no registry has it under that name.
	set -- postgres
	case $GATEWAY_IMAGE in sha256:*) ;; *) set -- "$@" gateway ;; esac
	case $BROKER_IMAGE in sha256:*) ;; *) set -- "$@" broker ;; esac
	dc pull "$@" </dev/null || die "docker compose pull failed"
}

# install_cli puts the release's CLI for this computer, which cli_downloads checked, into the install folder.
install_cli() {
	_c=$DIR/downloads/cli/${OS}_$ARCH/kelso
	if [ ! -f "$_c" ]; then
		warn "the release has no kelso CLI for this computer ($OS/$ARCH)"
		return 0
	fi
	cp "$_c" "$DIR/.kelso.new"
	chmod 0755 "$DIR/.kelso.new"
	mv -f "$DIR/.kelso.new" "$DIR/kelso"
	say "The kelso CLI is $DIR/kelso"
}

# cli_command: how this install's CLI is called, as the hints print it: by its path, unless PATH finds this very file.
# /usr/local/bin is on a terminal's PATH everywhere, though a service manager or a cron job may run this without it.
cli_command() {
	_c=$(cli_file)
	case $(command -v kelso 2>/dev/null):$_c in
	"$_c:$_c" | :/usr/local/bin/kelso) _c= ;;
	esac
	if [ ! -x "$_c" ]; then
		printf kelso
		return
	fi
	case $_c in *[!a-zA-Z0-9._,/-]*) quoted "$_c" ;; *) printf '%s' "$_c" ;; esac
}

# pages_cli: the CLI's path for the commands on the web pages, where a bare kelso would be another program or none. Empty
# when kelso alone is right, when the pages are opened on other computers too, which have a CLI of their own, and for a
# path that isn't one plain word in a shell.
pages_cli() {
	case $HOST in localhost | *.localhost | 127.* | \[::1\]) ;; *) return 0 ;; esac
	[ "$(cli_command)" != kelso ] || return 0
	_c=$(cd "$(dirname "$(cli_file)")" && pwd)/kelso
	! matches '^(/[A-Za-z0-9._-]+)+$' "$_c" || printf '%s' "$_c"
}

# cli_file is where this installation keeps the CLI.
cli_file() { if [ "$MODE" = compose ]; then printf '%s' "$DIR/kelso"; else printf '%s' "$PREFIX/kelso"; fi; }

# quoted STRING: STRING as one word of a shell script.
quoted() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

# host_script gateway|broker: $DIR/kelso-gateway or $DIR/kelso-broker, the command of that name for this install: with
# compose the programs are only in the containers, while the admin's pages and the hints name them as commands. The
# broker's reaches the running broker in its container; the gateway's gets a container of its own, like the
# installer's. The environment is cleared as dc does.
host_script() {
	_f=$DIR/kelso-$1
	{
		printf '#!/bin/sh\n# kelso-%s of the install in this folder, run in its container. install.sh writes this file at every run.\n' "$1"
		printf '# A file named on the command line is looked for in the container: give its content on standard input instead.\n'
		printf 'DIR=%s\n' "$(quoted "$(cd "$DIR" && pwd)")"
		cat <<'EOF'
unset KELSO_VERSION KELSO_GATEWAY_IMAGE KELSO_BROKER_IMAGE KELSO_ORIGIN KELSO_PORT KELSO_BIND KELSO_DATABASE_URL \
	KELSO_IDENTITY_DATABASE_URL KELSO_UPSTREAM_CA_FILE KELSO_CLI COMPOSE_PROJECT_NAME
dc() { docker compose --project-directory "$DIR" -f "$DIR/compose.yaml" "$@"; }
if [ -t 0 ] && [ -t 1 ]; then T=; else T=-T; fi
EOF
		if [ "$1" = broker ]; then
			cat <<'EOF'
if [ -n "$(dc ps -q --status running broker </dev/null)" ]; then
	dc exec $T broker /usr/local/bin/kelso "$@"
	exit
fi
EOF
		fi
		# shellcheck disable=SC2016 # expanded by the script it writes
		printf 'dc run --rm $T %s "$@"\n' "$1"
	} >"$_f.new"
	chmod 0700 "$_f.new"
	mv -f "$_f.new" "$_f"
}

# gw_host_command: how the operator runs a kelso-gateway host command on this install, as the hints print it. As
# root (binary mode) it is sudo with the full path (sudo's PATH may lack the prefix); kelso-gateway then reads the
# env file and acts as the gateway's user, whose state it is. In compose mode it is the script in the install folder.
gw_host_command() {
	if [ "$MODE" = compose ]; then
		printf '%s/kelso-gateway' "$DIR"
	elif [ "$ROOT" = 1 ]; then
		printf 'sudo %s/kelso-gateway' "$PREFIX"
	else
		printf '%s/kelso-gateway' "$PREFIX"
	fi
}

# br_host_command: the same for kelso-broker.
br_host_command() { gw_host_command | sed 's/gateway$/broker/'; }

# The compose mode's steps. -T and /dev/null: no container gets this script's standard input. Compose prefers the
# shell's environment to .env, so the names .env sets are cleared first: a KELSO_DATABASE_URL exported for binary
# mode must not replace the compose stack's.
dc() {
	(unset KELSO_VERSION KELSO_GATEWAY_IMAGE KELSO_BROKER_IMAGE KELSO_ORIGIN KELSO_PORT KELSO_BIND KELSO_DATABASE_URL \
		KELSO_IDENTITY_DATABASE_URL KELSO_UPSTREAM_CA_FILE KELSO_CLI COMPOSE_PROJECT_NAME &&
		docker compose --project-directory "$DIR" -f "$DIR/compose.yaml" "$@")
}
# The owner's URL reaches init as a file mounted for that run only, never a command line (ps shows those) or the
# container's environment (docker inspect shows that); the file is removed afterwards.
dc_gw_init() {
	_mig=$DIR/secrets/migrate_database_url
	printf 'postgres://kelso_owner:%s@postgres:5432/kelso?sslmode=disable\n' "$(cat "$DIR/secrets/pg_owner")" >"$_mig"
	chmod 0644 "$_mig"
	_rc=0
	dc run --rm -T -v "$_mig:/run/secrets/migrate_database_url:ro" \
		-e KELSO_MIGRATE_DATABASE_URL_FILE=/run/secrets/migrate_database_url gateway init "$@" </dev/null || _rc=$?
	rm -f "$_mig"
	return "$_rc"
}
dc_gw_join_token() { dc run --rm -T gateway admin join-token --json </dev/null; }
# dc_broker_join TOKENFILE ARGS...: the token is mounted for that one run, never on a command line.
dc_broker_join() {
	_t=$1
	shift
	dc run --rm -T -v "$_t:/run/secrets/join_token:ro" -e KELSO_JOIN_TOKEN_FILE=/run/secrets/join_token broker join "$@" </dev/null
}
# The broker's container reads the file as its own user; secrets/ is 0700 on the host.
dc_join_token_file() {
	printf '%s\n' "$1" >"$DIR/secrets/join_token" && chmod 0644 "$DIR/secrets/join_token" && echo "$DIR/secrets/join_token"
}
dc_broker() { dc exec -T broker /usr/local/bin/kelso "$@"; }
dc_start() { dc up -d "${1#kelso-}" </dev/null; }

dc_stop() { dc stop -t 60 "${1#kelso-}" </dev/null; }

gw_init() { if [ "$MODE" = binary ]; then bin_gw_init "$@"; else dc_gw_init "$@"; fi; }
broker_join() { if [ "$MODE" = binary ]; then bin_broker_join "$@"; else dc_broker_join "$@"; fi; }
gw_join_token() { if [ "$MODE" = binary ]; then bin_gw_join_token; else dc_gw_join_token; fi; }
join_token_file() { if [ "$MODE" = binary ]; then bin_join_token_file "$1"; else dc_join_token_file "$1"; fi; }
broker() { if [ "$MODE" = binary ]; then bin_broker "$@"; else dc_broker "$@"; fi; }
# Host commands also work before the broker starts, using its local state and control socket if present.
broker_host() { if [ "$MODE" = binary ]; then bin_broker "$@"; else dc run --rm -T broker "$@"; fi; }
start() { if [ "$MODE" = binary ]; then bin_start "$1"; else dc_start "$1"; fi; }
stop() { if [ "$MODE" = binary ]; then bin_stop "$1"; else dc_stop "$1"; fi; }

# check_upgrade: what the new release can't convert is named while the old gateway still runs: its owner changes the
# policy there. Without the schema owner's URL nothing is migrated here.
check_upgrade() {
	[ "$MODE" = compose ] || [ -n "$MIGRATE_DATABASE_URL" ] || return 0
	say "Checking that the new release can convert this gateway's policies…"
	if ! gw_init --check >"$TMP/check.out" 2>&1; then
		cat "$TMP/check.out" >&2
		die "the upgrade stops here: nothing was migrated, and the gateway you have runs on. Don't restart it. Change what is named above, then run the installer again"
	fi
}

# stop_old_gateway: an older gateway must be gone before the migrations: they take away columns that it reads at every
# request, and it doesn't know how the new one records calls (docs/design/16-operations.md, Upgrades).
stop_old_gateway() {
	say "After the migrations an older release can't run on this database: the only way back is a backup from before."
	say "Stopping the gateway for the upgrade…"
	stop kelso-gateway || die "the old gateway could not be stopped; nothing was migrated. Stop it, then run the installer again"
	_by_hand='' _wait=15
	if [ "$MODE" = binary ] && [ "$SYSTEMD" = none ]; then _by_hand=1 _wait=300; fi
	# Also when the service has stopped: one that was started by hand would run on.
	(wait_until "$_wait" "it to stop" gateway_down) 2>/dev/null ||
		die "a gateway still answers at $ORIGIN; nothing was migrated. Stop it, then run the installer again"
	GW_STOPPED=1
	if [ -n "$_by_hand" ]; then
		say "It answers no more. Waiting for its running calls, which may take 30 seconds…"
		sleep 35
	fi
}

# join_flags: how the broker trusts the gateway's certificate (in compose, a path inside the broker's container).
join_flags() {
	if [ -n "$CA_FILE" ]; then
		if [ "$MODE" = compose ]; then
			printf -- '--ca-file\n/run/secrets/kelso_ca\n'
		else
			printf -- '--ca-file\n%s\n' "$BR_CA"
		fi
	elif [ "$TLS" = self-signed ]; then
		printf -- '--binding-only\n'
	fi
}

# --- 4. sign-in and confirmations ---------------------------------------------------------------------------------

# valid_list LIST: a comma-separated list of amr or acr values (URIs included), or empty (any value).
valid_list() { matches '^([A-Za-z0-9._:/+-]+(,[A-Za-z0-9._:/+-]+)*)?$' "$1"; }

# check_signin_options: the sign-in and confirmation options agree with each other, before anything is downloaded.
check_signin_options() {
	case $SIGN_IN in passkey | upstream) ;; *) die "--sign-in is passkey or upstream" ;; esac
	case $CONFIRM in '' | passkey | upstream | per_person) ;; *) die "--confirm is passkey, upstream or per_person" ;; esac
	if [ "$SIGN_IN" = passkey ]; then
		case $CONFIRM in upstream | per_person)
			die "--confirm $CONFIRM needs --sign-in upstream and the provider (--upstream-issuer, --upstream-client-id)" ;;
		esac
		[ -z "$UP_GIVEN" ] || die "--upstream-issuer and the other --upstream- options go with --sign-in upstream"
	else
		if [ -z "$UP_ISSUER" ] || [ -z "$UP_CLIENT_ID" ]; then
			die "--sign-in upstream needs --upstream-issuer, --upstream-client-id and the client secret (--upstream-client-secret-file, or answer the prompt)"
		fi
		matches '^https://[^[:space:]/?#@]+(/[^[:space:]?#]*)?$' "$UP_ISSUER" ||
			die "--upstream-issuer is an https URL, such as https://id.example.org/realms/main"
		matches '^[A-Za-z0-9._@:/-]{1,256}$' "$UP_CLIENT_ID" || die "the client id is malformed (--upstream-client-id)"
		[ -z "$UP_SECRET_FILE" ] || [ -r "$UP_SECRET_FILE" ] || die "cannot read --upstream-client-secret-file $UP_SECRET_FILE"
		[ -z "$UP_CA_FILE" ] || [ -r "$UP_CA_FILE" ] || die "cannot read --upstream-ca-file $UP_CA_FILE"
	fi
	if [ "$CONFIRM" != upstream ] && [ "$CONFIRM" != per_person ]; then
		[ -z "$FLOOR" ] || die "--floor-passkey goes with --confirm upstream or per_person"
		if [ "$UP_AMR_SET" = 1 ] || [ "$UP_ACR_SET" = 1 ]; then
			die "--upstream-amr-any and --upstream-acr-any go with --confirm upstream or per_person"
		fi
	fi
	case $FLOOR in '' | on | off) ;; *) die "--floor-passkey is on or off" ;; esac
	[ "$UP_AMR_SET" = 0 ] || valid_list "$UP_AMR" || die "--upstream-amr-any is a comma-separated list of values, such as mfa,hwk"
	[ "$UP_ACR_SET" = 0 ] || valid_list "$UP_ACR" || die "--upstream-acr-any is a comma-separated list of values"
	for _r in $INVITES; do
		case $_r in
		member | approver | auditor | admin) ;;
		*) die "--invite takes member, approver, auditor or admin (owners are made by promotion, never invited)" ;;
		esac
	done
}

# choose_confirm asks what the options left open for an upstream sign-in: the confirmation method, and for
# confirmations at the provider (upstream, per_person) the floor passkey and the amr values a confirmation must carry.
choose_confirm() {
	[ "$SIGN_IN" = upstream ] || return 0
	if [ -z "$CONFIRM" ]; then
		say ""
		say "Step-ups and approvals are confirmed with a passkey, or by a fresh sign-in at the identity provider. At"
		say "the provider no passkey is needed, but a confirmation is only as strong as the provider's sign-in, and"
		say "whoever controls the provider can confirm as anyone. per_person confirms each person at the provider when"
		say "their sign-in there carries the amr values asked for below (people signing in through another company's"
		say "provider often carry none), and everyone else with a passkey, which they are asked to add."
		ask CONFIRM "Confirm with: passkey, upstream or per_person" per_person
		case $CONFIRM in passkey | upstream | per_person) ;; *) die "the confirmation method is passkey, upstream or per_person (--confirm)" ;; esac
	fi
	[ "$CONFIRM" != passkey ] || return 0
	if [ -z "$FLOOR" ]; then
		say ""
		say "Floor actions (what kelso always holds for a person, whatever the policy says) can need a passkey as"
		say "well, so that an account taken over at the provider can't confirm them alone. Choose on wherever the"
		say "people who approve them have passkeys; off means a provider sign-in alone confirms them too."
		ask FLOOR "Floor actions also need a passkey: on or off"
		case $FLOOR in on | off) ;; *) die "the floor passkey is on or off (--floor-passkey)" ;; esac
	fi
	if [ "$UP_AMR_SET" = 0 ]; then
		say ""
		say "A confirmation can require how the person signed in at the provider (the amr values in its ID token), so"
		say "that a password alone doesn't confirm. Your provider's documentation names the values it sends (mfa, hwk…)."
		ask UP_AMR "amr values a confirmation must carry (comma separated; empty: any)"
		valid_list "$UP_AMR" || die "the amr values are a comma-separated list, such as mfa,hwk (--upstream-amr-any)"
		UP_AMR_SET=1
	fi
}

# gw_admin ARGS...: kelso-gateway admin ARGS on this install, as the gateway's user (binary) or in its image
# (compose), with the provider's client secret file when SECRET_FILE names one (read through
# KELSO_UPSTREAM_CLIENT_SECRET_FILE, never an argument).
gw_admin() {
	if [ "$MODE" = binary ]; then
		(gw_env && if [ -n "${SECRET_FILE:-}" ]; then
			KELSO_UPSTREAM_CLIENT_SECRET_FILE=$SECRET_FILE && export KELSO_UPSTREAM_CLIENT_SECRET_FILE
		fi && run_as "$GW_USER" "$PREFIX/kelso-gateway" admin "$@" </dev/null)
	elif [ -n "${SECRET_FILE:-}" ]; then
		dc run --rm -T -v "$SECRET_FILE:/run/secrets/upstream_client_secret:ro" \
			-e KELSO_UPSTREAM_CLIENT_SECRET_FILE=/run/secrets/upstream_client_secret gateway admin "$@" </dev/null
	else
		dc run --rm -T gateway admin "$@" </dev/null
	fi
}

# json_list KEY FILE: the strings of a flat JSON array, one per line (hosts and warnings: no quotes inside).
json_list() {
	sed -n "s/.*\"$1\":\[\([^]]*\)\].*/\1/p" "$2" | head -n1 | sed 's/^"//; s/"$//; s/","/\
/g'
}

# setup_upstream adds the workspace's identity provider, or changes it to what the options say. It previews the
# provider first (kelso-gateway admin upstream test --issuer, which stores nothing): what to register there and the
# hosts its discovery document names. Only once those hosts are confirmed does it store the provider (admin upstream
# set --accept-hosts with the confirmed list, which also accepts a stored provider's changed hosts), so a "no"
# leaves a running install's provider as it was.
setup_upstream() {
	set -- upstream test --json --issuer "$UP_ISSUER"
	[ "$UP_PRIVATE" = 0 ] || set -- "$@" --allow-private-network
	gw_admin "$@" >"$TMP/upstream-preview.json" 2>"$TMP/upstream.err" || {
		cat "$TMP/upstream.err" >&2
		die "kelso-gateway admin upstream test failed: the provider at $UP_ISSUER (its discovery document) can't be used"
	}
	_redirect=$(json_str redirect_uri "$TMP/upstream-preview.json")
	_logout=$(json_str post_logout_redirect_uri "$TMP/upstream-preview.json")
	_hosts=$(json_list hosts "$TMP/upstream-preview.json")
	[ -n "$_redirect" ] && [ -n "$_hosts" ] || die "kelso-gateway admin upstream test printed no redirect URI or hosts"
	section "Identity provider"
	say "Register kelso at the provider, for client id $UP_CLIENT_ID (client authentication client_secret_basic):"
	copy_block "Redirect URI (sign-in, linking and confirmations):" "$_redirect"
	copy_block "Post-logout redirect URI:" "$_logout"
	note "Connections that sign in with OAuth register $ORIGIN/oauth/callback at their own services, as before."
	say "The provider's hosts, from its discovery document (kelso will talk to no other host for it):"
	printf '%s\n' "$_hosts" | while IFS= read -r _h; do say "  $_h"; done
	_ok=
	ask _ok "Are these your provider's hosts? (yes or no)" no
	case $_ok in
	y | yes) ;;
	*) die "stopped before the provider is stored or the gateway starts: the provider is unchanged. Check the issuer ($UP_ISSUER) and its discovery document, then run the installer again" ;;
	esac
	_accept=$(printf '%s\n' "$_hosts" | paste -sd, -)

	SECRET_FILE=
	if [ "$MODE" = binary ]; then
		SECRET_FILE=$GW_ETC/upstream_client_secret
	else
		SECRET_FILE=$DIR/secrets/upstream_client_secret
	fi
	: >"$SECRET_FILE"
	if [ -n "$UP_SECRET_FILE" ]; then
		cat "$UP_SECRET_FILE" >"$SECRET_FILE"
	else
		ask_secret _secret "The client secret of client $UP_CLIENT_ID at the provider"
		[ -n "$_secret" ] || die "the provider's client secret is empty"
		printf '%s\n' "$_secret" >"$SECRET_FILE"
		_secret=
	fi
	if [ "$MODE" = binary ]; then
		own "root:$GW_USER" 0640 "$SECRET_FILE"
	else
		chmod 0644 "$SECRET_FILE" # read by the container's user; secrets/ is 0700
	fi
	# The confirmed hosts bind the provider: a discovery document that names others by now is refused.
	set -- upstream set --json --issuer "$UP_ISSUER" --client-id "$UP_CLIENT_ID" --client-auth client_secret_basic \
		--accept-hosts "$_accept"
	[ "$UP_PRIVATE" = 0 ] || set -- "$@" --allow-private-network
	[ "$UP_AMR_SET" = 0 ] || set -- "$@" --amr-any "$UP_AMR"
	[ "$UP_ACR_SET" = 0 ] || set -- "$@" --acr-any "$UP_ACR"
	_rc=0
	gw_admin "$@" >"$TMP/upstream.json" 2>"$TMP/upstream.err" || _rc=$?
	rm -f "$SECRET_FILE"
	SECRET_FILE=
	if [ "$_rc" != 0 ]; then
		cat "$TMP/upstream.err" >&2
		die "kelso-gateway admin upstream set failed: the provider at $UP_ISSUER (its discovery document, keys and client) wasn't stored"
	fi
	if [ -n "$UP_SECRET_FILE" ]; then
		note "kelso keeps the client secret, sealed in its database: delete your own copy, $UP_SECRET_FILE."
	fi
	json_list warnings "$TMP/upstream.json" | while IFS= read -r _w; do [ -z "$_w" ] || note "Note: $_w"; done
}

# setup_confirmations sets how step-ups and approvals are confirmed, when the options or the answers say
# (kelso-gateway admin confirmations set; the host needs no confirmation of its own). Its notice and the settings
# are shown as the gateway prints them.
setup_confirmations() {
	[ -n "$CONFIRM" ] || return 0
	section "Confirmations"
	if [ "$CONFIRM" != passkey ]; then
		gw_admin confirmations set "$CONFIRM" --floor-passkey "$FLOOR" || die "kelso-gateway admin confirmations set $CONFIRM failed"
	else
		gw_admin confirmations set passkey || die "kelso-gateway admin confirmations set passkey failed"
	fi
}

# --- 5. join -------------------------------------------------------------------------------------------------------

# join_broker: the broker joins with the token init minted (its join_command), or, for a gateway set up before, a
# new one from `kelso-gateway admin join-token --json` on this host.
join_broker() {
	JOINCMD=$(json_str join_command "$TMP/init.json")
	if [ -z "$JOINCMD" ]; then
		gw_join_token >"$TMP/join.json" || die "kelso-gateway admin join-token failed"
		JOINCMD=$(json_str join_command "$TMP/join.json")
		[ -n "$JOINCMD" ] || die "kelso-gateway admin join-token printed no join command"
	fi
	token=$(printf '%s\n' "$JOINCMD" | sed -n 's/.*--token[ =]\([^ ]*\).*/\1/p')
	tbh=$(printf '%s\n' "$JOINCMD" | sed -n 's/.*--trust-bundle-hash[ =]\([^ ]*\).*/\1/p')
	jid=$(printf '%s\n' "$JOINCMD" | sed -n 's/.*--gateway-identity[ =]\([^ ]*\).*/\1/p')
	jgw=$(printf '%s\n' "$JOINCMD" | sed -n 's/.*--gateway[ =]\([^ ]*\).*/\1/p')
	if [ -z "$token" ] || [ -z "$tbh" ]; then
		die "that is not a kelso-broker join command (no --token or --trust-bundle-hash)"
	fi
	{ matches '^[A-Za-z0-9._~-]+$' "$token" && matches '^[A-Za-z0-9:._-]+$' "$tbh"; } ||
		die "the join command's token or trust bundle hash is malformed"
	[ -z "$jid" ] || [ "$jid" = "$GID" ] || die "the join command names gateway $jid, but this gateway is $GID; refusing to join"
	[ -z "$jgw" ] || [ "${jgw%/}" = "$ORIGIN" ] || die "the join command names gateway $jgw, not $ORIGIN; refusing to join"
	_tf=$(join_token_file "$token") || die "cannot write the join token for the broker"
	# The token's id (never the token): what the admin page's broker card and the audit log name.
	_jtid=$(printf '%s\n' "$token" | sed -n 's/^kelso_join_\([a-z0-9]*\)_.*/join_\1/p')
	token=
	section "Joining the broker on this host"
	[ -z "$_jtid" ] || note "Join token $_jtid (single use), used now."
	_rc=0
	join_with "$_tf" ${ALLOW_CHANGES:+"$ALLOW_CHANGES"} --register-only >"$TMP/registered.json" || _rc=$?
	if [ "$_rc" = 0 ] && [ "$(json_str status "$TMP/registered.json")" != joined ]; then
		approve_own_broker || _rc=$?
		# The broker's own words are for a broker joined by hand: how to approve and to start it. Both happen here.
		[ "$_rc" != 0 ] || join_with "$_tf" ${ALLOW_CHANGES:+"$ALLOW_CHANGES"} >"$TMP/joined.out" || _rc=$?
		if [ "$_rc" = 0 ]; then sed -n -e '/^Pinned /,/^$/p' -e 's/^\(Joined workspace [^.]*\.\).*/\1/p' "$TMP/joined.out"; else cat "$TMP/joined.out" 2>/dev/null || true; fi
	fi
	rm -f "$_tf"
	[ "$_rc" = 0 ] || die "kelso-broker join failed"
	state_set broker joined
}

# ca_hash reads only the public certificate, never its key. Receipts and store names use the full fingerprint.
ca_hash() {
	if [ "$#" = 0 ]; then openssl x509 -noout -fingerprint -sha256; else openssl x509 -in "$1" -noout -fingerprint -sha256; fi |
		sed 's/.*=//; s/://g; y/abcdef/ABCDEF/'
}

# The preview records which mutations were shown. A changed store may need another review, never extra commands.
ca_plan_reset() {
	rm -rf "$ct_plan_dir"
	mkdir -p "$ct_plan_dir"
}
ca_allow() {
	if [ "$CT_EXEC" = 0 ]; then
		: >"$ct_plan_dir/$1"
	elif [ ! -f "$ct_plan_dir/$1" ]; then
		warn "Certificate trust changed after the preview; review the commands again."
		return 1
	fi
}

# ca_heading names the commands that follow in the preview. It is printed with the first of them (ca_headed), so a
# store with nothing to do has no heading.
ca_heading() { [ "$CT_EXEC" = 1 ] || ct_heading=$1; }
ca_headed() {
	[ -z "${ct_heading:-}" ] || say "$ct_heading"
	ct_heading=
}

# ca_cmd previews exactly the argv it will execute. Passwords belong to the system tools, not installer prompts.
ca_print() {
	ca_headed
	printf '    '
	for ct_arg in "$@"; do quoted "$ct_arg"; printf ' '; done
	printf '\n'
}
ca_cmd() {
	ct_cmd_hash=$(printf '%s\000' "$@" | openssl dgst -sha256 | sed 's/.*=//; s/ //g; y/abcdef/ABCDEF/')
	matches '^[A-F0-9]{64}$' "$ct_cmd_hash" || return 1
	if [ "$CT_EXEC" = 0 ]; then
		: >"$ct_plan_dir/cmd-$ct_cmd_hash"
	elif [ ! -f "$ct_plan_dir/cmd-$ct_cmd_hash" ]; then
		warn "A command changed after the preview; review the commands again."
		return 1
	fi
	ca_print "$@"
	[ "$CT_EXEC" = 1 ] || return 0
	if at_terminal; then "$@" </dev/tty; else "$@" </dev/null; fi
}
ca_priv() {
	if [ "$ROOT" = 1 ]; then ca_cmd "$@"; else ca_cmd sudo -- "$@"; fi
}

# Mark an attempted mutation before running it: a failed store refresh must remain removable and retryable.
ca_mark() {
	[ "$CT_EXEC" = 1 ] || return 0
	mkdir -p "$ct_receipt" || return 1
	if [ -e "$ct_receipt/cert.pem" ]; then
		[ "$(ca_hash "$ct_receipt/cert.pem")" = "$ct_fp" ] || return 1
	fi
	cp "$ct_cert" "$ct_receipt/cert.pem" || return 1
	printf '%s\n' "${2:-}" >"$ct_receipt/$1"
}
ca_clear() { [ "$CT_EXEC" != 1 ] || rm -f "$ct_receipt/$1"; }

# NSS is read and changed as its user, including when sudo started the installer.
ca_nss_context() {
	ct_nss_home=${HOME:-}
	ct_nss_user=
	if [ "$ROOT" = 1 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
		ct_nss_uid=$(id -u "$SUDO_USER") || return 1
		matches '^[0-9]+$' "$ct_nss_uid" && [ "$ct_nss_uid" != 0 ] || return 1
		ct_nss_home=$(getent passwd "$ct_nss_uid" | cut -d: -f6)
		ct_nss_user=$SUDO_USER
	elif [ -z "$ct_nss_home" ]; then
		# A systemd-run install may have no HOME; use its user's home without changing the environment.
		ct_nss_home=$(getent passwd "$(id -u)" | cut -d: -f6)
	fi
	case $ct_nss_home in /*) ;; *) return 1 ;; esac
	if [ "$ROOT" = 1 ] && [ -z "$ct_nss_user" ]; then
		for ct_nss_path in "$ct_nss_home" "$ct_nss_home/.pki" "$ct_nss_home/.pki/nssdb" "$ct_nss_home/.pki/nssdb/"*.db; do
			if [ -L "$ct_nss_path" ] || { [ -e "$ct_nss_path" ] && [ "$(stat -c %u "$ct_nss_path")" != 0 ]; }; then
				warn "NSS belongs to another user; run its import as that user."
				return 1
			fi
		done
	fi
	ct_nss_db=$ct_nss_home/.pki/nssdb
	if [ "$ct_action" = add ] && [ -n "$ct_nss_user" ]; then
		# The public certificate must be readable without opening the installation's private directories. Include the
		# copy command in the preview so the manual instructions still work after the temporary copy is removed.
		[ -n "${CA_PUBLIC_TEMP:-}" ] || CA_PUBLIC_TEMP=$(mktemp)
		ca_allow nss-public-copy || return 1
		ca_cmd install -m 0644 "$ct_cert" "$CA_PUBLIC_TEMP" || return 1
	fi
}
ca_nss_read() {
	if [ -n "$ct_nss_user" ]; then sudo -u "$ct_nss_user" -- certutil "$@" </dev/null; else certutil "$@" </dev/null; fi
}
ca_nss_cmd() {
	if [ -n "$ct_nss_user" ]; then ca_cmd sudo -u "$ct_nss_user" -- "$@"; else ca_cmd "$@"; fi
}
ca_public_clear() {
	if [ -n "${CA_PUBLIC_TEMP:-}" ]; then rm -f "$CA_PUBLIC_TEMP"; CA_PUBLIC_TEMP=; fi
}

# ca_pem_contains: 0 when this certificate is among those on standard input, 1 when it isn't, 2 when one is unreadable.
# Asked for one nickname, certutil prints every certificate with the same subject, the newest first, and the local CAs
# of two installations may share a subject.
ca_pem_contains() {
	ct_pem_one='' ct_pem_found=1
	while IFS= read -r ct_pem_line; do
		case $ct_pem_line in
		*-----BEGIN*) ct_pem_one=$ct_pem_line ;;
		*-----END*)
			ct_pem_hash=$(printf '%s\n%s\n' "$ct_pem_one" "$ct_pem_line" | ca_hash 2>/dev/null) || return 2
			matches '^[A-F0-9]{64}$' "$ct_pem_hash" || return 2
			[ "$ct_pem_hash" != "$ct_fp" ] || ct_pem_found=0
			ct_pem_one=
			;;
		*) [ -z "$ct_pem_one" ] || ct_pem_one=$(printf '%s\n%s' "$ct_pem_one" "$ct_pem_line") ;;
		esac
	done
	return "$ct_pem_found"
}

# Return 0 for this certificate, 1 for its absence, 2 when the database cannot safely be inspected. A nickname with
# whitespace or quotes is still an argument, never shell text; an unparseable listing leaves the database alone.
ca_nss_contains() {
	ct_nss_list=$(ca_nss_read -d "sql:$ct_nss_db" -L 2>/dev/null) || return 2
	ct_nss_names=$(printf '%s\n' "$ct_nss_list" | awk '
		/^[[:space:]]*$/ || /^[[:space:]]*Certificate Nickname[[:space:]]+Trust Attributes[[:space:]]*$/ || /^[[:space:]]*SSL,S\/MIME,JAR\/XPI[[:space:]]*$/ { next }
		/[[:space:]]+[[:alpha:]]*,[[:alpha:]]*,[[:alpha:]]*[[:space:]]*$/ { sub(/[[:space:]]+[[:alpha:]]*,[[:alpha:]]*,[[:alpha:]]*[[:space:]]*$/, ""); print; next }
		{ exit 2 }') || return 2
	while IFS= read -r ct_nss_name; do
		[ -n "$ct_nss_name" ] || continue
		ct_nss_pem=$(ca_nss_read -d "sql:$ct_nss_db" -L -n "$ct_nss_name" -a 2>/dev/null) || return 2
		ct_nss_found=0
		printf '%s\n' "$ct_nss_pem" | ca_pem_contains || ct_nss_found=$?
		[ "$ct_nss_found" = 1 ] || return "$ct_nss_found"
	done <<EOF_NSS_NAMES
$ct_nss_names
EOF_NSS_NAMES
	return 1
}

ca_nss() {
	ct_nss_title="For Chrome and Chromium, for you alone:"
	ca_heading "$ct_nss_title"
	ca_nss_context || { warn "Cannot choose the NSS user safely; use the manual import."; return 1; }
	ct_nss_nickname="kelso local CA $ct_fp"
	if [ "$ct_action" = remove ]; then
		[ -f "$ct_receipt/nss" ] || return 0
		ct_nss_saved_home=$(cat "$ct_receipt/nss")
		if [ "$ct_nss_saved_home" != "$ct_nss_home" ]; then
			warn "NSS trust was added for another home; run removal as that user."
			return 1
		fi
	fi
	ct_nss_missing=0
	ct_nss_install="For the whole computer: install certutil, the tool that changes the certificates of Chrome and Chromium:"
	if ! command -v certutil >/dev/null 2>&1; then
		ct_nss_missing=1
		if [ "$ct_action" = remove ]; then
			warn "Install libnss3-tools or nss-tools to remove this CA from NSS."
			return 1
		elif command -v apt-get >/dev/null 2>&1; then
			ca_allow nss-package-apt || return 1
			ca_heading "$ct_nss_install"
			ca_priv apt-get install --yes libnss3-tools || return 1
		elif command -v dnf >/dev/null 2>&1; then
			ca_allow nss-package-dnf || return 1
			ca_heading "$ct_nss_install"
			ca_priv dnf install --assumeyes nss-tools || return 1
		else
			warn "NSS needs certutil (libnss3-tools or nss-tools); use the manual browser import."
			return 1
		fi
		ca_heading "$ct_nss_title"
	fi
	ct_nss_exists=0
	for ct_nss_file in cert9.db key4.db cert8.db key3.db; do
		[ ! -e "$ct_nss_db/$ct_nss_file" ] || ct_nss_exists=1
	done
	if [ "$ct_nss_exists" = 0 ]; then
		if [ "$ct_action" = remove ]; then ca_clear nss; return 0; fi
		ca_allow nss-initialize || return 1
		ca_nss_cmd mkdir -p "$ct_nss_db" || return 1
		ca_nss_cmd certutil -N -d "sql:$ct_nss_db" --empty-password || return 1
	elif [ ! -e "$ct_nss_db/cert9.db" ]; then
		warn "The existing NSS database needs manual attention; it will not be reset or migrated."
		return 1
	fi
	if [ "$ct_action" = add ]; then
		if [ "$ct_nss_exists" = 1 ]; then
			ct_nss_result=0
			if [ "$CT_EXEC:$ct_nss_missing" = 0:1 ]; then
				ca_headed
				say "After certutil is installed, import only if this CA is absent from NSS:"
				ct_nss_result=1
			else
				ca_nss_contains || ct_nss_result=$?
			fi
			case $ct_nss_result in
			0) ca_headed; say "This CA is already in NSS; its existing trust settings are kept."; return 0 ;;
			1) ;;
			*) warn "Cannot inspect NSS safely; its existing certificates are kept. Use the manual import."; return 1 ;;
			esac
		fi
		if [ "$ct_nss_exists" = 1 ] && [ "$CT_EXEC:$ct_nss_missing" != 0:1 ] &&
			ca_nss_read -d "sql:$ct_nss_db" -L -n "$ct_nss_nickname" -a >/dev/null 2>&1; then
			warn "The NSS nickname already holds another certificate; it is kept. Use the manual import."
			return 1
		fi
		ca_allow nss-add || return 1
		ca_mark nss "$ct_nss_home" || return 1
		ca_nss_cmd certutil -d "sql:$ct_nss_db" -A -t C,, -n "$ct_nss_nickname" -i "${CA_PUBLIC_TEMP:-$ct_cert}"
	else
		ct_nss_pem=$(ca_nss_read -d "sql:$ct_nss_db" -L -n "$ct_nss_nickname" -a 2>/dev/null) || {
			ct_nss_result=0
			ca_nss_contains || ct_nss_result=$?
			if [ "$ct_nss_result" = 1 ]; then ca_clear nss; return 0; fi
			warn "The recorded NSS entry cannot be identified; it is kept for manual removal."
			return 1
		}
		printf '%s\n' "$ct_nss_pem" | ca_pem_contains || {
			warn "The recorded NSS nickname now holds another certificate; it is kept."
			return 1
		}
		ca_allow nss-remove || return 1
		ca_nss_cmd certutil -d "sql:$ct_nss_db" -D -n "$ct_nss_nickname" || return 1
		if [ "$CT_EXEC" = 1 ]; then
			ct_nss_result=0
			ca_nss_contains || ct_nss_result=$?
			[ "$ct_nss_result" = 1 ] || { warn "NSS still holds this CA; remove it by hand."; return 1; }
		fi
		ca_clear nss
	fi
}

ca_store_dir() {
	case $1 in
	debian) printf '%s' /usr/local/share/ca-certificates ;;
	fedora) printf '%s' /etc/pki/ca-trust/source/anchors ;;
	*) return 1 ;;
	esac
}
ca_linux_store() {
	ct_store=$1
	ct_store_dir=$(ca_store_dir "$ct_store") || return 1
	ct_store_file=$ct_store_dir/kelso-$ct_fp.crt
	if [ "$ct_action" = remove ]; then
		[ -f "$ct_receipt/$ct_store" ] || return 0
		if [ -e "$ct_store_file" ]; then
			[ "$(ca_hash "$ct_store_file")" = "$ct_fp" ] || { warn "The system CA file was replaced; it is kept."; return 1; }
			ca_allow "$ct_store-remove" || return 1
			ca_priv rm -f -- "$ct_store_file" || return 1
		fi
	else
		if [ -e "$ct_store_file" ]; then
			[ "$(ca_hash "$ct_store_file")" = "$ct_fp" ] || { warn "The system CA file holds another certificate; it is kept."; return 1; }
			if [ ! -f "$ct_receipt/$ct_store" ]; then ca_headed; say "This system CA file already exists; it is kept as it was."; return 0; fi
		else
			ca_allow "$ct_store-install" || return 1
			ca_mark "$ct_store" || return 1
			ca_priv install -m 0644 "$ct_cert" "$ct_store_file" || return 1
		fi
	fi
	ca_allow "$ct_store-refresh" || return 1
	case $ct_store in
	debian) ca_priv update-ca-certificates || return 1 ;;
	fedora) ca_priv update-ca-trust extract || return 1 ;;
	esac
	[ "$ct_action" != remove ] || ca_clear "$ct_store"
}

ca_mac() {
	ct_keychain=/Library/Keychains/System.keychain
	ct_mac_rc=0
	ct_mac_listing=$(security find-certificate -a -Z "$ct_keychain" 2>/dev/null) || ct_mac_rc=$?
	case $ct_mac_rc in
	0 | 44) ;; # errSecItemNotFound: an empty keychain has no pre-existing certificate to preserve
	*) warn "Cannot inspect the system keychain; use the manual certificate commands."; return 1 ;;
	esac
	ct_mac_exists=0
	if printf '%s\n' "$ct_mac_listing" | grep -Eq "^SHA-256 hash: $ct_fp$"; then ct_mac_exists=1; fi
	if [ "$ct_action" = remove ]; then
		[ -f "$ct_receipt/mac" ] || return 0
		if [ "$ct_mac_exists" = 0 ]; then ca_clear mac; return 0; fi
		ca_allow mac-remove || return 1
		ct_mac_rc=0
		ca_priv security remove-trusted-cert -d "$ct_cert" || ct_mac_rc=$?
		case $ct_mac_rc in 0 | 44) ;; *) return 1 ;; esac
		ca_priv security delete-certificate -Z "$ct_fp" "$ct_keychain" || return 1
		ca_clear mac
	elif [ "$ct_mac_exists" = 1 ]; then
		say "This CA already exists in the keychain; its trust settings are kept."
	else
		ca_allow mac-add || return 1
		ca_mark mac || return 1
		ca_priv security add-trusted-cert -d -r trustRoot -p ssl -k "$ct_keychain" "$ct_cert"
	fi
}

ca_apply() {
	if [ "$CT_EXEC" = 1 ] && [ "$(ca_hash "$ct_cert")" != "$ct_fp" ]; then
		warn "The certificate changed after the preview; review it again."
		return 1
	fi
	ct_failed=0
	ct_heading=
	case $OS in
	darwin) ca_mac || ct_failed=1 ;;
	linux)
		ca_nss || { [ "$CT_EXEC" != 1 ] || return 1; ct_failed=1; }
		ca_heading "For the whole computer (curl and most other programs):"
		if [ "$ct_action" = remove ]; then
			for ct_backend in debian fedora; do ca_linux_store "$ct_backend" || ct_failed=1; done
		elif command -v update-ca-certificates >/dev/null 2>&1 && [ -d "$(ca_store_dir debian)" ]; then
			ca_linux_store debian || ct_failed=1
		elif command -v update-ca-trust >/dev/null 2>&1 && [ -d "$(ca_store_dir fedora)" ]; then
			ca_linux_store fedora || ct_failed=1
		else
			warn "No supported system CA tool was found; use the manual system-store instructions."
			ct_failed=1
		fi
		;;
	esac
	return "$ct_failed"
}

# Keep one private certificate copy for the whole review. Retain it when manual commands may still need it.
ca_prepare() {
	ct_action=$1
	if [ "${3:-}" = frozen ]; then
		case $2 in
		"$ct_review_dir"/cert.*) ct_cert=$2 ;;
		*) die "invalid reviewed certificate path" ;;
		esac
	else
		if [ -z "${ct_review_dir:-}" ]; then
			mkdir -p "$DIR/ca"
			ct_review_dir=$(mktemp -d "$DIR/ca/review.XXXXXXXX")
		fi
		ct_cert=$(mktemp "$ct_review_dir/cert.XXXXXXXX")
		cat <"$2" >"$ct_cert" || die "cannot copy the public CA certificate"
	fi
	ct_fp=$(ca_hash "$ct_cert")
	matches '^[A-F0-9]{64}$' "$ct_fp" || die "cannot identify the public CA certificate"
	ct_receipt=$DIR/ca/trusted/$ct_fp
	ct_plan_dir=$TMP/ca-plan/$ct_fp
	section "Certificate trust: $ct_action"
	say "CA SHA-256: $ct_fp"
}

ca_consent() {
	ct_yes=
	if [ "$ct_action" = add ] && [ "$TRUST_CA" = 1 ]; then
		ct_yes=yes
	elif at_terminal; then
		ask ct_yes "Allow these certificate-trust commands? (yes or no)" no
	fi
	case $ct_yes in
	y | Y | yes | Yes | YES) return 0 ;;
	*)
		say "No certificate trust changed. Run the commands above manually when you choose."
		case $OS:$ct_action:${ct_nss_missing:-0} in
		linux:add:0) say "For Chrome and Chromium those for you alone are enough." ;;
		linux:add:1) say "For Chrome and Chromium the one that installs certutil and then those for you alone are enough." ;;
		esac
		return 1
		;;
	esac
}

ca_operation() {
	ct_review_dir=
	ca_prepare "$1" "$2"
	say "Yes runs the commands below. Programs on this computer then accept certificates of this CA, which can sign only"
	ct_host=${HOST#[}
	say "for ${ct_host%]}. Your system may ask for your password. No changes nothing."
	CT_EXEC=0
	ca_plan_reset
	if ! ca_apply; then
		say "Automatic trust is unavailable; use the manual commands and import guide."
		ca_public_clear
		return 0
	fi
	if ca_consent; then
		CT_EXEC=1
		if ca_apply; then
			rm -rf "$ct_review_dir"
		else
			warn "Certificate trust did not finish. Use the commands above manually; completed changes are recorded for removal."
		fi
	fi
	ca_public_clear
}

untrust_ca() {
	ct_review_dir=
	ct_any=0
	ct_preview_failed=0
	CT_EXEC=0
	for ct_saved in "$DIR"/ca/trusted/*/cert.pem; do
		[ -f "$ct_saved" ] || continue
		ct_has_receipt=0
		for ct_kind in nss debian fedora mac; do [ ! -f "${ct_saved%/cert.pem}/$ct_kind" ] || ct_has_receipt=1; done
		[ "$ct_has_receipt" = 1 ] || continue
		ca_prepare remove "$ct_saved"
		[ "$ct_saved" = "$DIR/ca/trusted/$ct_fp/cert.pem" ] || die "recorded CA fingerprint differs; nothing removed"
		ct_any=1
		ca_plan_reset
		ca_apply || ct_preview_failed=1
	done
	if [ "$ct_any" = 0 ]; then
		say "No certificate trust is recorded for removal. Manually imported certificates need manual removal."
		return 0
	fi
	if [ "$ct_preview_failed" = 1 ]; then
		say "Automatic removal is unavailable; use the manual commands and import guide."
		return 1
	fi
	ca_consent || return 0
	CT_EXEC=1
	ct_remove_failed=0
	for ct_saved in "$ct_review_dir"/cert.*; do
		[ -f "$ct_saved" ] || continue
		ca_prepare remove "$ct_saved" frozen
		if ! ca_apply; then
			warn "CA removal did not finish; its receipt is kept. Use the commands above, or retry."
			ct_remove_failed=1
		fi
	done
	[ "$ct_remove_failed" = 0 ] || return 1
	rm -rf "$ct_review_dir"
	say "Certificate trust removed."
}

# trust_ca says what to do with the local CA, before the enrol code: a browser that doesn't trust it refuses passkeys.
trust_ca() {
	section "Trust this gateway's certificate"
	ct_host=${HOST#[}
	say "The certificate is signed by a CA made on this computer, for ${ct_host%]} alone. Browsers warn about it and refuse passkeys"
	say "until they trust that CA. Import it as an authority on each computer whose browser opens kelso, this one first:"
	copy_block "How, for each system: https://github.com/viakelso/kelso/blob/main/deploy/README.md#trusting-the-local-ca" "$DIR/ca/kelso-ca.pem"
	ca_operation add "$DIR/ca/kelso-ca.pem"
}

# choose_changes keeps an interactive host choice when requested, or for an address other computers open.
# A new local broker permits the connection form's choices and verifies the owner's exact connection record itself.

choose_changes() {
	ALLOW_CHANGES=
	CONFIRM_NEW_CONNECTIONS=0
	if [ "${INTERACTIVE:-0}" != 1 ] && [ "${CONFIRM:-passkey}" = passkey ]; then
		case $HOST in
		localhost | *.localhost | 127.* | \[::1\])
			ALLOW_CHANGES=--allow-changes
			CONFIRM_NEW_CONNECTIONS=1
			note "Choose what each connection may do on its first page, before connecting the account."
			return 0
			;;
		esac
	fi
	section "Connections you add in the browser"
	_c=
	if at_terminal; then
		say "A connection links kelso to a service such as GitHub or Slack. May connections you add in the browser also change"
		say "things there, for example send a message or close an issue?"
		say "No: they can only read. You can allow more later, on this host."
		say "Yes: your permission settings decide what runs and what asks you first. That includes requests kelso doesn't"
		say "recognise and the services' own tools. But somebody who breaks into the gateway could then change things too."
		ask _c "yes or no" no
	fi
	case $_c in
	y | Y | yes | Yes | YES)
		ALLOW_CHANGES=--allow-changes
		note "They may also change things."
		;;
	*) note "They can only read. You can allow more on this host: per connection with kelso-broker ceiling apply, for new ones with kelso-broker settings apply." ;;
	esac
}

# A pending marker survives a stop after join: the broker must enforce the owner's confirmation before it starts.
complete_local_defaults() {
	[ "$(state_get new_connections)" = pending ] || return 0
	_out=$(broker_host manage set confirmed </dev/null 2>&1) || {
		printf '%s\n' "$_out" >&2
		die "broker confirmation setup did not finish; rerun the installer before starting this broker"
	}
	state_set new_connections confirmed
	note "This broker takes a new connection only after you confirmed it with your passkey."
}

# join_with TOKENFILE FLAGS...: kelso-broker join against this gateway.
join_with() {
	_jt=$1
	shift
	# shellcheck disable=SC2046 # join_flags prints one flag per line
	(IFS='
' && broker_join "$_jt" --gateway "$ORIGIN" --gateway-identity "$GID" --trust-bundle-hash "$tbh" $(join_flags) "$@")
}

# approve_own_broker approves the broker that just registered from this host: that id with that SAS, both from the
# broker itself, never another one that waits. It waits for the owner's way in first: the broker pins the owners'
# passkeys when it joins (docs/design/26-owner-confirmed-connections.md), and before the enrolment there are none.
approve_own_broker() {
	_bid=$(json_str broker "$TMP/registered.json") _sas=$(json_str sas "$TMP/registered.json")
	{ matches '^brk_[a-z0-9]+$' "$_bid" && matches '^[0-9A-Z-]+$' "$_sas"; } || {
		warn "kelso-broker join gave no broker id and SAS"
		return 1
	}
	note "Broker $_bid, SAS $_sas."
	if ! gw_admin enrol-code --check >/dev/null 2>&1; then
		say "Now it waits for you: go to your browser and use the enrol code there. Then it approves this broker and goes on by itself."
		copy_block "If the code runs out, get a new one in another terminal:" "$(gw_host_command) admin enrol-code"
	fi
	until gw_admin enrol-code --check >/dev/null 2>&1; do sleep 3; done
	gw_admin approve-broker --broker "$_bid" --sas "$_sas"
}

broker_status() { broker status </dev/null; }

# broker_running: the running broker itself answered on its control socket, and is the release just installed. Status
# alone also succeeds without a broker, and a broker not restarted yet (--systemd none) answers with its old release.
broker_running() {
	_st=$(broker_status 2>/dev/null | tr -d ' \n')
	case $_st in *'"running":true'*) ;; *) return 1 ;; esac
	case $_st in *"\"version\":\"$VERSION\""*) ;; *) return 1 ;; esac
}

# --- main ----------------------------------------------------------------------------------------------------------

main() {
	protect_output
	while [ $# -gt 0 ]; do
		case $1 in
		--mode) MODE=${2:?--mode needs a value}; shift ;;
		--origin) ORIGIN=${2:?--origin needs a value}; shift ;;
		--dir) DIR=${2:?--dir needs a value}; shift ;;
		--prefix) PREFIX=${2:?--prefix needs a value}; shift ;;
		--tls-cert) TLS_CERT=${2:?--tls-cert needs a value}; shift ;;
		--tls-key) TLS_KEY=${2:?--tls-key needs a value}; shift ;;
		--ca-file) CA_FILE=${2:?--ca-file needs a value}; shift ;;
		--listen) LISTEN=${2:?--listen needs a value}; shift ;;
		--systemd) SYSTEMD=${2:?--systemd needs a value}; shift ;;
		--version) WANT_VERSION=${2:?--version needs a value}; shift ;;
		--release-url) RELEASE_URL=${2:?--release-url needs a value}; shift ;;
		--allow-downgrade) ALLOW_DOWNGRADE=1 ;;
		--min-version) MIN_VERSION=${2:?--min-version needs a value}; shift ;;
		--answers-from-stdin) ANSWERS_STDIN=1 ;;
		--interactive) INTERACTIVE=1 ;;
		--no-prompts) NO_PROMPTS=1 ;;
		--trust-ca) TRUST_CA=1 ;;
		--untrust-ca) UNTRUST_CA=1 ;;
		--insecure-skip-verify) SKIP_VERIFY=1 ;;
		--verify-only) VERIFY_ONLY=1 ;;
		--allowed-signers) ALLOWED_SIGNERS=${2:?--allowed-signers needs a value}; shift ;;
		--signer-fingerprint) SIGNER_FINGERPRINT=${2:?--signer-fingerprint needs a value}; shift ;;
		--trusted-root) TRUSTED_ROOT=${2:?--trusted-root needs a value}; shift ;;
		--verifier-url) VERIFIER_URL=${2:?--verifier-url needs a value}; shift ;;
		--sign-in) SIGN_IN=${2:?--sign-in needs a value}; shift ;;
		--confirm) CONFIRM=${2:?--confirm needs a value}; shift ;;
		--floor-passkey) FLOOR=${2:?--floor-passkey needs a value}; shift ;;
		--upstream-issuer) UP_ISSUER=${2:?--upstream-issuer needs a value}; UP_GIVEN=1; shift ;;
		--upstream-client-id) UP_CLIENT_ID=${2:?--upstream-client-id needs a value}; UP_GIVEN=1; shift ;;
		--upstream-client-secret-file) UP_SECRET_FILE=${2:?--upstream-client-secret-file needs a value}; UP_GIVEN=1; shift ;;
		--upstream-ca-file) UP_CA_FILE=${2:?--upstream-ca-file needs a value}; UP_GIVEN=1; shift ;;
		--upstream-allow-private-network) UP_PRIVATE=1; UP_GIVEN=1 ;;
		--upstream-amr-any) UP_AMR=${2?--upstream-amr-any needs a value}; UP_AMR_SET=1; shift ;;
		--upstream-acr-any) UP_ACR=${2?--upstream-acr-any needs a value}; UP_ACR_SET=1; shift ;;
		--invite) INVITES="$INVITES ${2:?--invite needs a role}"; shift ;;
		--database-url | --migrate-database-url)
			die "$1 is gone: a database URL holds a password, and ps shows command lines; set KELSO_DATABASE_URL or KELSO_MIGRATE_DATABASE_URL, or answer the prompt" ;;
		-h | --help) usage; exit 0 ;;
		*) usage >&2; die "unknown option $1" ;;
		esac
		shift
	done

	if [ "$NO_PROMPTS" = 1 ] && { [ "$INTERACTIVE" = 1 ] || [ "$TRUST_CA" = 1 ]; }; then
		die "--no-prompts cannot be combined with --interactive or --trust-ca"
	fi
	case $MODE in compose | binary) ;; *) die "--mode is compose or binary" ;; esac
	if [ "$UNTRUST_CA" = 1 ]; then
		[ "$TRUST_CA" = 0 ] || die "--trust-ca and --untrust-ca contradict each other"
		case $(uname -s) in Linux) OS=linux ;; Darwin) OS=darwin ;; *) die "unsupported OS for certificate trust" ;; esac
		ROOT=0
		if [ "$(id -u)" = 0 ]; then ROOT=1; fi
		default_dir
		umask 077
		TMP=$(mktemp -d)
		trap cleanup EXIT
		trap 'exit 130' INT
		trap 'exit 143' TERM
		trap 'exit 129' HUP
		untrust_ca
		return 0
	fi
	check_signin_options
	if [ -n "$WANT_VERSION" ]; then
		valid_version "$WANT_VERSION" || die "--version is a release like v1.2.3"
	fi
	[ -z "$MIN_VERSION" ] || valid_version "$MIN_VERSION" || die "--min-version is a release like v1.2.3"
	# Unsigned code runs as this user (often root): skip the signature only for a release on this machine, never for a
	# download, which whoever controls the site or a mirror could have replaced.
	if [ "$SKIP_VERIFY" = 1 ]; then
		case $RELEASE_URL in
		file:///*) ;;
		'') die "--insecure-skip-verify needs the release named with --release-url file://… (or KELSO_RELEASE_URL), as make dist writes it" ;;
		*) die "--insecure-skip-verify is only for a release on this machine (--release-url file:///…, as make dist writes it), not for $RELEASE_URL: a downloaded release must verify" ;;
		esac
	fi
	if [ "$SKIP_VERIFY" = 1 ] && [ "$VERIFY_ONLY" = 1 ]; then die "--verify-only and --insecure-skip-verify contradict each other"; fi
	[ -z "$SIGNER_FINGERPRINT" ] || matches '^SHA256:[A-Za-z0-9+/]{43}$' "$SIGNER_FINGERPRINT" ||
		die "--signer-fingerprint is SHA256:<43 base64 characters>, as ssh-keygen -l prints it"
	[ -z "$TRUSTED_ROOT" ] || [ -r "$TRUSTED_ROOT" ] || die "cannot read --trusted-root $TRUSTED_ROOT"
	RELEASE_URL=${RELEASE_URL:-$RELEASE_BASE/${WANT_VERSION:-latest}}
	if [ -n "$TLS_CERT" ] || [ -n "$TLS_KEY" ]; then
		if [ -z "$TLS_CERT" ] || [ -z "$TLS_KEY" ]; then die "--tls-cert and --tls-key go together"; fi
		if [ ! -r "$TLS_CERT" ] || [ ! -r "$TLS_KEY" ]; then die "cannot read the TLS certificate or key"; fi
	fi
	[ -z "$CA_FILE" ] || [ -r "$CA_FILE" ] || die "cannot read --ca-file $CA_FILE"
	[ -z "$LISTEN" ] || valid_listen "$LISTEN" || die "--listen is ADDR:PORT, e.g. 100.64.0.7:8443, [fd7a::1]:8443 or :8443"

	# --- 1. platform and release verification ---
	case $(uname -s) in
	Linux) OS=linux ;;
	Darwin) OS=darwin ;;
	*) die "unsupported OS $(uname -s): kelso ships linux and darwin builds" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	*) die "unsupported architecture $(uname -m)" ;;
	esac
	ROOT=0
	if [ "$(id -u)" = 0 ]; then ROOT=1; fi
	default_dir
	choose_origin
	split_origin || die "$ORIGIN_PROBLEM"
	origin_changed
	check_folder

	umask 077
	TMP=$(mktemp -d)
	trap cleanup EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM
	trap 'exit 129' HUP
	verify_release
	if [ "$VERIFY_ONLY" = 1 ]; then
		verify_files
		say "kelso $VERSION at $RELEASE_URL verified for $OS/$ARCH; nothing installed (--verify-only)."
		return 0
	fi

	# --- 2. install ---
	if [ "$MODE" = binary ]; then
		install_binary
	else
		install_compose
	fi
	UPGRADE=0
	if [ "$(state_get broker)" = joined ]; then UPGRADE=1; fi

	# --- 3. kelso-gateway init, then serve ---
	choose_confirm
	# Asked before init makes the enrol code, which is good for ten minutes and sends the person to the browser.
	[ "$UPGRADE" = 1 ] || choose_changes
	say ""
	if [ -n "$(state_get gateway)" ] && [ "$(state_get version)" != "$VERSION" ]; then
		check_upgrade
		stop_old_gateway
	fi
	say "Setting up the gateway (kelso-gateway init)…"
	# Its result is one line of JSON on stdout (read here, then shown in sections); progress such as the migrations
	# goes to stderr, shown as it is.
	if ! gw_init --json --origin "$ORIGIN" >"$TMP/init.json" 2>"$TMP/init.err"; then
		cat "$TMP/init.err" "$TMP/init.json" >&2
		die "kelso-gateway init failed"
	fi
	# How many migrations ran, not the names of them all.
	[ ! -s "$TMP/init.err" ] || awk '/^migrations: applied [0-9]+:$/ { sub(/:$/, ""); print "  " $0; names = 1; next }
		names && /^  / { next } { names = 0; print "  " $0 }' "$TMP/init.err"
	GID=$(json_str gateway_identity "$TMP/init.json")
	matches '^kelso-gw:[a-z2-7]+$' "$GID" || die "kelso-gateway init printed no gateway identity"
	_had=$(state_get gateway)
	[ -z "$_had" ] || [ "$_had" = "$GID" ] || die "the gateway identity changed from $_had to $GID; refusing to continue"
	CODE=$(json_str enrol_code "$TMP/init.json")
	CODE_UNTIL=$(json_str enrol_expires_at "$TMP/init.json" | sed -n 's/^[0-9-]*T\([0-9][0-9]:[0-9][0-9]\).*/\1 UTC/p')
	section "Gateway"
	copy_block "Gateway identity (CLIs and brokers pin it; compare it whenever one asks):" "$GID"
	# --- 4. the identity provider and the confirmations, before the gateway serves anyone ---
	if [ "$SIGN_IN" = upstream ]; then setup_upstream; fi
	setup_confirmations
	if [ "$TLS" = self-signed ]; then
		if [ "$TRUST_CA" = 1 ] || [ -n "$CODE$NEW_CA" ] || ! gw_admin enrol-code --check >/dev/null 2>&1; then trust_ca; fi
	fi
	state_set gateway "$GID"
	state_set tls "$TLS"

	start kelso-gateway || die "the gateway did not start; the lines above say why. Set that right, then run the installer again: it goes on from here"
	say "Waiting for the gateway at ${ORIGIN}…"
	wait_until 300 "the gateway at $ORIGIN" gateway_up
	GW_STOPPED=
	# Only now does the address open.
	if [ -n "$CODE" ]; then
		if [ "$SIGN_IN" = upstream ]; then
			section "Link the owner's sign-in at the identity provider"
			copy_block "Open:" "$ORIGIN/enrol"
			copy_block "Enrol code (single use${CODE_UNTIL:+, valid until $CODE_UNTIL}):" "$CODE"
			case $CONFIRM:$FLOOR in
			upstream:off) note "Continue at the identity provider there and sign in as the owner; no passkey is needed." ;;
			per_person:*) note "Continue at the identity provider there and sign in as the owner. You confirm there; if the provider can't take confirmations (no amr or acr asked for), the web admin asks you to add a passkey with an enrol code." ;;
			upstream:on) note "Continue at the identity provider there and sign in as the owner. Floor actions also need a passkey: add one in the web admin (Account, Passkeys)." ;;
			*) note "Continue at the identity provider there and sign in as the owner. Step-ups and approvals need a passkey: add one in the web admin (Account, Passkeys)." ;;
			esac
		else
			section "Enrol the owner's passkey"
			copy_block "Open:" "$ORIGIN/enrol"
			copy_block "Enrol code (single use${CODE_UNTIL:+, valid until $CODE_UNTIL}):" "$CODE"
		fi
		note "Account always offers the recovery key. The browser reminds you once a connection works; without it a lost gateway host cannot be restored from backup."
	fi

	if [ "$UPGRADE" = 1 ]; then
		# A previous run may have joined but stopped before configuring the local broker's confirmation requirement.
		complete_local_defaults
		start kelso-broker
		say "Waiting for the broker…"
		wait_until 300 "the broker to run kelso $VERSION" broker_running
		_to="Upgraded to"
		[ "$(state_get version)" != "$VERSION" ] || _to="Already on"
		state_set version "$VERSION"
		section "$_to kelso $VERSION"
		say "Gateway identity: $GID"
		finish
		return 0
	fi

	# --- 4. enrol the owner's passkey (its code is above) ---
	if [ -z "$CODE" ]; then
		section "Enrol the owner"
		copy_block "The gateway was set up before. An owner who has no way in (a passkey or a link at the identity provider) gets a new code with:" "$(gw_host_command) admin enrol-code"
	fi

	# --- 5. join the broker on this host ---
	if [ "${CONFIRM_NEW_CONNECTIONS:-0}" = 1 ]; then state_set new_connections pending; fi
	join_broker
	complete_local_defaults
	start kelso-broker
	say "Waiting for the broker…"
	wait_until 300 "the broker to run kelso $VERSION" broker_running
	state_set version "$VERSION"

	# --- 6. what comes next ---
	finish
	# The owner may have linked or enrolled while the install ran.
	if [ -n "$CODE" ] && ! gw_admin enrol-code --check >/dev/null 2>&1; then
		if [ "$SIGN_IN" = upstream ]; then
			note "Not done yet in the browser: link the owner's sign-in ($ORIGIN/enrol), then connect an account there."
		else
			note "Not done yet in the browser: enrol the owner's passkey ($ORIGIN/enrol), then connect an account there."
		fi
	fi
	print_invites
}

# finish ends every run: what is for later, and last the address and the next step, which stay in view.
finish() {
	# A certificate from the local CA or a private one (--ca-file) isn't in the system roots the CLI checks: the CLI
	# then trusts the gateway's TLS key through its identity's binding, as the broker here does. A re-run may not name
	# the private CA again: the broker's copy of it says so.
	_gateway=$ORIGIN
	case $ORIGIN in *[!a-zA-Z0-9._:/-]*) _gateway=$(quoted "$ORIGIN") ;; esac
	_cli=$(cli_command)
	_cli_file=$(cli_file)
	_login="--gateway $_gateway --gateway-identity $GID"
	_roots=$DIR/secrets/ca.pem
	[ "$MODE" = compose ] || _roots=$BR_ETC/ca.pem
	if [ "$TLS" = self-signed ] || [ -s "$_roots" ]; then _login="$_login --tls-binding-only"; fi
	section "For later"
	if [ "$_cli" != kelso ] && [ -z "$(pages_cli)" ]; then
		copy_block "The pages' commands call the CLI kelso. To use that name in this terminal:" "export PATH=$(quoted "${_cli_file%/*}"):\"\$PATH\""
	fi
	copy_block "Sign in with the CLI:" "$_cli login $_login"
	copy_block "Website accounts (optional, on Linux with Docker):" "$_cli browser setup $_login"
	[ "$(state_get new_connections)" != confirmed ] || note "Choose each connection's access on its first page; this broker checks your passkey confirmation of its exact record."
	case $HOST in localhost | *.localhost | 127.* | \[::1\]) note "Only this computer can open this address. Others need kelso at an address of its own, chosen when it is installed." ;; esac
	[ "$MODE" != compose ] || note "Where a page or a message names kelso-gateway or kelso-broker, run $DIR/kelso-gateway or $DIR/kelso-broker."
	note "Settings of this host, backup and removal: https://github.com/viakelso/kelso/blob/main/deploy/README.md"
	half_made
	cut_off
	section "Done"
	copy_block "Open kelso:" "$ORIGIN"
	[ "$UPGRADE" = 1 ] ||
		copy_block "Next, on Home: Connect an account for my agent. The page then shows how to pair the agent. Directly:" "$ORIGIN/connections/new?for_agent=1"
}

# half_made names the connections on this host without an account, which an installer that stopped halfway leaves
# (one from before could make a connection), and how to go on.
half_made() {
	broker connection list </dev/null 2>/dev/null | tr -d ' \n' |
		awk '{ gsub(/\{"id":/, "\n&"); print }' |
		sed -n '/"account":"/d; /"status":"disabled"/d; s/^{"id":"\(con_[a-z0-9]*\)","connector":"\([a-z0-9_-]*\)".*/\1 \2/p' |
		while read -r _id _con; do
			say "The $_con connection $_id has no account yet. Go on at $ORIGIN/connections/$_id: adopt it if the page says so, then connect the account."
			say "To drop it instead: $(br_host_command) connection delete --connection $_id"
		done
}

# cut_off names the services that somebody added to this Compose project and that live in the network of a container which
# is gone, as a broker pool from when the broker shared the gateway's network does once the gateway's container was made anew.
# Docker can't start such a container again. They aren't the installer's, so it only says how to make them anew. Compose
# notes on each container which files it was made from.
cut_off() {
	[ "$MODE" = compose ] || return 0
	_there=$(docker ps -a -q --no-trunc </dev/null 2>/dev/null) || return 0
	_ids=$(docker ps -a -q --no-trunc --filter "label=com.docker.compose.project=$PROJECT" --filter label=com.docker.compose.oneoff=False </dev/null 2>/dev/null) || return 0
	[ -n "$_ids" ] || return 0
	# shellcheck disable=SC2086 # container ids, one argument each
	docker inspect --format '{{.HostConfig.NetworkMode}}{{"\t"}}{{index .Config.Labels "com.docker.compose.service"}}{{"\t"}}{{index .Config.Labels "com.docker.compose.project.config_files"}}' $_ids </dev/null 2>/dev/null |
		sort -u | while IFS='	' read -r _net _service _files; do
		case $_net in container:*) ;; *) continue ;; esac
		case $_service in '' | postgres | gateway | broker) continue ;; esac
		case "
$_there
" in *"
${_net#container:}
"*) continue ;; esac
		printf '%s\t%s\n' "$_service" "$_files"
	done >"$TMP/cut_off"
	[ -s "$TMP/cut_off" ] || return 0
	section "Needs your hand"
	while IFS='	' read -r _service _files; do
		say "The service $_service, which you added to this Compose project, has lost its network: it shared that of a container"
		say "which is gone. Restarting it doesn't help, it has to be made anew. Its volumes stay. If you stopped it on purpose, leave it."
		if _with=$(compose_files "$_files"); then
			copy_block "Make it anew:" "env -u COMPOSE_PROJECT_NAME docker compose --project-directory $(quoted "$DIR")$_with up -d $_service"
		else
			say "Make it anew with the docker compose command you started it with: … up -d $_service"
			say ""
		fi
	done <"$TMP/cut_off"
}

# compose_files LIST: the -f arguments for a container's list of Compose files, which has commas between them. Fails when
# one isn't there, as after a move of the folder, or when the list is empty.
compose_files() {
	[ -n "$1" ] || return 1
	printf '%s\n' "$1" | tr ',' '\n' | while read -r _f; do
		[ -f "$_f" ] || exit 1
		printf ' -f %s' "$(quoted "$_f")"
	done
}

# print_invites prints the command that invites someone for each --invite: an owner or admin runs it once signed in
# (a step-up); it prints the invite link once, a bearer link to pass on (kelso sends no mail).
print_invites() {
	[ -n "$INVITES" ] || return 0
	section "Invite your team"
	say "Once the CLI is signed in, each command prints an invite link (single use; pass it on yourself, kelso sends no"
	say "mail). Creating an invite is a step-up."
	for _r in $INVITES; do
		copy_block "As $_r:" "kelso team invite --role $_r"
	done
	case " $INVITES " in
	*" admin "*) note "An admin manages the workspace; to approve too, give them the approver role once they have joined: kelso team role add <user> approver" ;;
	esac
}

main "$@"
