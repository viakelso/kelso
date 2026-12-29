#!/usr/bin/env bash
# live-uploads.sh: staged uploads against real services on test accounts (docs/design/25-files.md).
#
# Runs, per service, one larger PDF (about 10 MB by default) and a batch of images through the kelso CLI as an
# agent: each call is held, you approve it (web admin or phone), and the script checks the result. A service is
# skipped unless its variables are set. Nothing here creates or deletes anything but the uploads themselves: use
# test accounts, a test repository, project, issue, chat and channel.
#
#   scripts/live-uploads.sh [service…]          services: github gitlab linear gmail telegram slack (default: all set)
#
# The kelso CLI must be signed in as an agent with ops:write and approvals:wait on the connections, and their
# ceilings must allow files (25 Uploads). Variables:
#
#   KELSO                     the kelso binary (default: kelso on PATH)
#   LIVE_PDF_MB               size of the PDF (default 10)
#   LIVE_IMAGES               images in a batch (default 5; Telegram takes 2 to 10 in one album and refuses others)
#   LIVE_<SERVICE>_ACCOUNT    the account (connection) to use when there are several, as for kelso call --account
#
#   GitHub:   LIVE_GITHUB_REPO=owner/name  LIVE_GITHUB_RELEASE=<release id>  [LIVE_GITHUB_BRANCH=<branch>]
#             (the PDF becomes a release asset; each image is committed under kelso-live/<run>/)
#   GitLab:   LIVE_GITLAB_PROJECT=<numeric id>  LIVE_GITLAB_ISSUE=<iid>  LIVE_GITLAB_BRANCH=<existing branch>
#             (the PDF and each image are posted in comments on the issue; the PDF is committed to the branch)
#   Linear:   LIVE_LINEAR_ISSUE=<ENG-123>
#             (the PDF is attached to the issue; each image goes in a comment)
#   Gmail:    LIVE_GMAIL_TO=<address>
#             (one mail and one draft with the PDF and every image; then a mail over Gmail's 35 MB limit, which
#             Gmail must refuse: the call fails with file_too_large and no mail is sent)
#   Telegram: LIVE_TELEGRAM_CHAT=<chat id>
#             (the PDF as a document; the images as one album)
#   Slack:    LIVE_SLACK_CHANNEL=<C…>
#             (the PDF and every image shared in one message)
#
# Linear: the bytes go to the signed URL Linear's fileUpload answers. The manifest expects storage.googleapis.com
# and the headers Linear signs; if the Linear step fails with a fence or header error, report the URL's host and
# the header names from the error, which are what the manifest must list.
set -euo pipefail

KELSO=${KELSO:-kelso}
PDF_MB=${LIVE_PDF_MB:-10}
IMAGES=${LIVE_IMAGES:-5}
RUN=$(date -u +%Y%m%dT%H%M%SZ)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/kelso-live-uploads.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

command -v python3 >/dev/null || { echo "python3 is needed to make the test files" >&2; exit 2; }
command -v "$KELSO" >/dev/null || { echo "kelso not found (set KELSO)" >&2; exit 2; }

# The test files: a valid PDF of about PDF_MB MB (one page, an incompressible stream) and IMAGES real PNGs of
# 640x480 (Telegram decodes photos, so they must be real images), each different.
python3 -I - "$WORK" "$PDF_MB" "$IMAGES" <<'PY'
import os, struct, sys, zlib
work, mb, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])

def pdf(path, size):
    data = os.urandom(size)
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            b"<< /Length " + str(len(data)).encode() + b" >>\nstream\n" + data + b"\nendstream"]
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offs:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
    open(path, "wb").write(out)

def png(path, seed, w=640, h=480):
    rows = bytearray()
    for y in range(h):
        rows.append(0)
        for x in range(w):
            rows += bytes(((x * 3 + seed * 40) % 256, (y * 2 + seed * 70) % 256, ((x ^ y) + seed * 25) % 256))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(rows), 6)) + chunk(b"IEND", b""))

pdf(os.path.join(work, "report.pdf"), mb << 20)
for i in range(3):  # Gmail's over-the-limit mail: three PDFs of 12 MB pass its 35 MB before base64
    pdf(os.path.join(work, "big-%d.pdf" % i), 12 << 20)
for i in range(n):
    png(os.path.join(work, "image-%02d.png" % (i + 1)), i)
PY
PDF=$WORK/report.pdf
mapfile -t IMGS < <(ls "$WORK"/image-*.png)
echo "files: $(du -h "$PDF" | cut -f1) PDF, ${#IMGS[@]} images in $WORK; run $RUN"

pass=0 fail=0 skipped=()
ok() { pass=$((pass + 1)); echo "  PASS $*"; }
bad() { fail=$((fail + 1)); echo "  FAIL $*"; }

# call <service> <op> [field…]: kelso call with --wait; prints the result and returns kelso's status.
call() {
	local svc=$1 op=$2
	shift 2
	local acct_var="LIVE_${svc^^}_ACCOUNT" args=()
	[[ -n ${!acct_var:-} ]] && args+=(--account "${!acct_var}")
	echo "  > kelso call $op $*"
	"$KELSO" call "$op" "$@" "${args[@]}" --wait --json >"$WORK/out" 2>"$WORK/err"
}

# expect <what> <service> <op> [field…]: the call must succeed.
expect() {
	local what=$1
	shift
	if call "$@"; then ok "$what"; else bad "$what: $(cat "$WORK/err" "$WORK/out" | head -c 2000)"; fi
}

# refuse <code> <what> <service> <op> [field…]: the call must fail with this problem code.
refuse() {
	local code=$1 what=$2
	shift 2
	if call "$@"; then
		bad "$what: succeeded, want $code"
	elif grep -q "\"$code\"" "$WORK/err" "$WORK/out"; then
		ok "$what (refused: $code)"
	else
		bad "$what: want $code, got $(cat "$WORK/err" "$WORK/out" | head -c 2000)"
	fi
}

images_as() { local f=$1 i; for i in "${IMGS[@]}"; do printf '%s@=%s\n' "$f" "$i"; done; }

run_github() {
	[[ -n ${LIVE_GITHUB_REPO:-} && -n ${LIVE_GITHUB_RELEASE:-} ]] || return 1
	local owner=${LIVE_GITHUB_REPO%%/*} name=${LIVE_GITHUB_REPO#*/} branch=() i=0
	[[ -n ${LIVE_GITHUB_BRANCH:-} ]] && branch=("branch=$LIVE_GITHUB_BRANCH")
	expect "GitHub: the PDF as a release asset" github github.release.asset.upload owner="$owner" name="$name" \
		release="$LIVE_GITHUB_RELEASE" asset_name="kelso-live-$RUN.pdf" file@="$PDF"
	for img in "${IMGS[@]}"; do
		i=$((i + 1))
		expect "GitHub: image $i committed" github github.file.put owner="$owner" name="$name" "${branch[@]}" \
			path="kelso-live/$RUN/$(basename "$img")" message="kelso live upload $RUN ($i)" file@="$img"
	done
}

run_gitlab() {
	[[ -n ${LIVE_GITLAB_PROJECT:-} && -n ${LIVE_GITLAB_ISSUE:-} && -n ${LIVE_GITLAB_BRANCH:-} ]] || return 1
	local p=$LIVE_GITLAB_PROJECT i=0
	expect "GitLab: the PDF in a comment on the issue" gitlab gitlab.upload.create project="$p" on=issue \
		iid="$LIVE_GITLAB_ISSUE" comment="kelso live upload $RUN: the PDF" file@="$PDF"
	for img in "${IMGS[@]}"; do
		i=$((i + 1))
		expect "GitLab: image $i in a comment" gitlab gitlab.upload.create project="$p" on=issue \
			iid="$LIVE_GITLAB_ISSUE" comment="kelso live upload $RUN: image $i" file@="$img"
	done
	expect "GitLab: the PDF committed" gitlab gitlab.file.put project="$p" branch="$LIVE_GITLAB_BRANCH" \
		path="kelso-live/$RUN/report.pdf" message="kelso live upload $RUN" file@="$PDF"
}

run_linear() {
	[[ -n ${LIVE_LINEAR_ISSUE:-} ]] || return 1
	local i=0
	expect "Linear: the PDF attached to the issue" linear linear.file.upload issue="$LIVE_LINEAR_ISSUE" \
		title="kelso live upload $RUN" file@="$PDF"
	for img in "${IMGS[@]}"; do
		i=$((i + 1))
		expect "Linear: image $i in a comment" linear linear.file.upload issue="$LIVE_LINEAR_ISSUE" \
			comment="kelso live upload $RUN: image $i" file@="$img"
	done
}

run_gmail() {
	[[ -n ${LIVE_GMAIL_TO:-} ]] || return 1
	local files=() big=()
	files=("files@=$PDF")
	mapfile -t -O 1 files < <(images_as files)
	expect "Gmail: a mail with the PDF and ${#IMGS[@]} images" gmail google.message.attach.send to="$LIVE_GMAIL_TO" \
		subject="kelso live upload $RUN" body="The PDF and ${#IMGS[@]} images, staged and approved." "${files[@]}"
	expect "Gmail: a draft with the same files" gmail google.draft.attach.create to="$LIVE_GMAIL_TO" \
		subject="kelso live upload $RUN (draft)" body="Draft with attachments." "${files[@]}"
	for f in "$WORK"/big-*.pdf; do big+=("files@=$f"); done
	refuse file_too_large "Gmail: a mail over the 35 MB limit fails clearly" gmail google.message.attach.send \
		to="$LIVE_GMAIL_TO" subject="kelso live upload $RUN (too large)" body="Must not be sent." "${big[@]}"
}

run_telegram() {
	[[ -n ${LIVE_TELEGRAM_CHAT:-} ]] || return 1
	local files=()
	mapfile -t files < <(images_as files)
	expect "Telegram: the PDF as a document" telegram telegram.document.send chat_id="$LIVE_TELEGRAM_CHAT" \
		caption="kelso live upload $RUN" file@="$PDF"
	expect "Telegram: ${#IMGS[@]} images as one album" telegram telegram.media.group.send \
		chat_id="$LIVE_TELEGRAM_CHAT" caption="kelso live upload $RUN" "${files[@]}"
}

run_slack() {
	[[ -n ${LIVE_SLACK_CHANNEL:-} ]] || return 1
	local files=()
	files=("files@=$PDF")
	mapfile -t -O 1 files < <(images_as files)
	expect "Slack: the PDF and ${#IMGS[@]} images in one message" slack slack.files.upload \
		channel="$LIVE_SLACK_CHANNEL" comment="kelso live upload $RUN" "${files[@]}"
}

services=("$@")
[[ ${#services[@]} -gt 0 ]] || services=(github gitlab linear gmail telegram slack)
for s in "${services[@]}"; do
	case $s in
	github | gitlab | linear | gmail | telegram | slack) ;;
	*) echo "unknown service $s" >&2; exit 2 ;;
	esac
	echo "== $s"
	if ! "run_$s"; then
		skipped+=("$s")
		echo "  skipped: its LIVE_ variables are not set (see the top of this script)"
	fi
done
echo "== $pass passed, $fail failed${skipped:+, skipped: ${skipped[*]}}"
[[ $fail -eq 0 ]]
