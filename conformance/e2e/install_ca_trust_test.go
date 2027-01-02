package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var caFunctions = []string{"quoted", "matches", "ca_hash", "ca_plan_reset", "ca_allow", "ca_heading", "ca_headed", "ca_print", "ca_cmd", "ca_priv", "ca_mark", "ca_clear", "ca_nss_context", "ca_nss_read", "ca_nss_cmd", "ca_public_clear", "ca_pem_contains", "ca_nss_contains", "ca_nss", "ca_store_dir", "ca_linux_store", "ca_mac", "ca_apply", "ca_prepare", "ca_consent", "ca_operation", "untrust_ca"}

type caFixture struct {
	home, dir, cert, fp, store, calls, bins string
}

func newCAFixture(t *testing.T) caFixture {
	t.Helper()
	home := t.TempDir()
	f := caFixture{home: home, dir: filepath.Join(home, "kelso's $(touch SHOULD_NOT_EXIST)"), store: filepath.Join(home, "stores"), calls: filepath.Join(home, "calls")}
	f.cert = filepath.Join(f.dir, "ca", "kelso-ca.pem")
	writeFile(t, f.cert, nil)
	writeExpiringCert(t, f.cert, time.Hour)
	hash := sha256.Sum256(readCert(t, f.cert).Raw)
	f.fp = strings.ToUpper(hex.EncodeToString(hash[:]))
	for _, backend := range []string{"debian", "fedora", "mac"} {
		if err := os.MkdirAll(filepath.Join(f.store, backend), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.bins = fakeBins(t, map[string]string{
		"certutil": `#!/bin/sh
set -eu
mode= db= name= input=
while [ $# -gt 0 ]; do
 case $1 in -N|-A|-D|-L) mode=$1 ;; -d) db=${2#sql:}; shift ;; -n) name=$2; shift ;; -i) input=$2; shift ;; -t) shift ;; esac
 shift
done
case $mode in
-N) printf 'NSS init\n' >> "$CA_CALLS"; mkdir -p "$db"; : > "$db/cert9.db"; : > "$db/key4.db" ;;
-A) printf 'NSS add\n' >> "$CA_CALLS"; cp "$input" "$db/added.pem"; printf '%s' "$name" > "$db/added.name"
 if [ -n "${CA_REPLACEMENT:-}" ]; then cp "$CA_REPLACEMENT" "$CA_CERT"; fi ;;
-L)
 if [ -n "$name" ]; then
  if [ -f "$db/preexisting.pem" ] && [ "$name" = "old nickname" ]; then cat "$db/preexisting.pem"
  elif [ -f "$db/added.name" ] && [ "$name" = "$(cat "$db/added.name")" ]; then
   # As certutil does: every certificate with this one's subject, the newest first.
   if [ -f "$db/newer.pem" ]; then cat "$db/newer.pem"; fi
   cat "$db/added.pem"
  elif [ -f "$db/newer.pem" ]; then
   cat "$db/newer.pem"
   if [ -f "$db/added.pem" ]; then cat "$db/added.pem"; fi
  else exit 1; fi
 else
  printf '\nCertificate Nickname                                         Trust Attributes\n                                                             SSL,S/MIME,JAR/XPI\n\n'
  if [ -f "$db/preexisting.pem" ]; then printf 'old nickname                                               C,,\n'; fi
  if [ -f "$db/added.name" ]; then printf '%s    C,,\n' "$(cat "$db/added.name")"; fi
  if [ -f "$db/newer.pem" ]; then printf 'kelso local CA of another installation    C,,\n'; fi
 fi ;;
-D) printf 'NSS remove\n' >> "$CA_CALLS"; [ -z "${CA_NSS_KEEPS:-}" ] || exit 0; rm -f "$db/added.pem" "$db/added.name" ;;
*) exit 95 ;;
esac
`,
		"sudo": `#!/bin/sh
set -eu
if [ "$1" = -u ]; then
 user=$2; shift 2; [ "$1" = -- ]; shift
 printf 'USER %s %s\n' "$user" "$*" >> "$CA_CALLS"
 case $1 in certutil|mkdir) exec "$@" ;; *) exit 98 ;; esac
fi
[ "$1" = -- ]; shift
printf 'SYSTEM %s\n' "$*" >> "$CA_CALLS"
case $1 in
install) case $5 in "$CA_STORE"/*) ;; *) exit 98 ;; esac ;;
rm) case $4 in "$CA_STORE"/*) ;; *) exit 98 ;; esac ;;
update-ca-certificates|update-ca-trust|security|apt-get|dnf) ;;
*) exit 98 ;;
esac
exec "$@"
`,
		"update-ca-certificates": "#!/bin/sh\n[ \"${CA_FAIL_REFRESH:-0}\" = 0 ]\n",
		"update-ca-trust":        "#!/bin/sh\n[ \"${CA_FAIL_REFRESH:-0}\" = 0 ]\n",
		"apt-get": `#!/bin/sh
set -eu
printf 'PACKAGE install\n' >> "$CA_CALLS"
[ "${CA_FAIL_PACKAGE:-0}" = 0 ] || exit 1
: > "$CA_INSTALLED"
[ -z "${CA_FAKE_CERTUTIL:-}" ] || cp "$CA_FAKE_CERTUTIL" "$CA_BIN/certutil"
`,
		"security": `#!/bin/sh
set -eu
case $1 in
find-certificate)
 if [ -f "$CA_STORE/mac/cert.pem" ]; then printf 'SHA-256 hash: %s\n' "$CA_FP"; else exit 44; fi ;;
add-trusted-cert)
 [ "$#" = 9 ] && [ "$1 $2 $3 $4 $5 $6 $7 $8" = "add-trusted-cert -d -r trustRoot -p ssl -k /Library/Keychains/System.keychain" ] || exit 98
 cmp "$9" "$CA_CERT" || exit 98
 cp "$9" "$CA_STORE/mac/cert.pem" ;;
remove-trusted-cert) [ "${CA_FAIL_MAC_DELETE:-0}" != 2 ] || exit 44 ;;

delete-certificate)
 [ "${CA_FAIL_MAC_DELETE:-0}" = 0 ] || exit 1
 [ "$*" = "delete-certificate -Z $CA_FP /Library/Keychains/System.keychain" ] || exit 98
 rm -f "$CA_STORE/mac/cert.pem" ;;
*) exit 98 ;;
esac
`,
	})
	return f
}

func (f caFixture) run(t *testing.T, setup, body string) (string, error) {
	t.Helper()
	script := "set -eu\n" + installerFunc(t, caFunctions...) + `
say() { printf '%s\n' "$*"; }
section() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
die() { printf '%s\n' "$*" >&2; exit 1; }
ca_store_dir() { printf '%s/%s' "$CA_STORE" "$1"; }
at_terminal() { [ "$NO_PROMPTS" = 0 ] && [ "$CA_HAS_TTY" = 1 ] && [ "${CT_EXEC:-0}" = 0 ]; }
ask() { printf 'QUESTION\n' >> "$CA_CALLS"; ct_yes=$CA_ANSWER; }
ROOT=0 OS=linux HOST=localhost NO_PROMPTS=0 TRUST_CA=0 CA_HAS_TTY=0 CA_ANSWER=no CA_PUBLIC_TEMP=
TMP=$HOME/installer-tmp
mkdir -p "$TMP"
` + setup + "\n" + body
	cmd := exec.Command("sh", "-c", script) //nolint:gosec // G204: this repository's installer functions with fixed test inputs
	cmd.Dir = f.home
	cmd.Env = append(os.Environ(), "HOME="+f.home, "DIR="+f.dir, "PATH="+f.bins+string(os.PathListSeparator)+os.Getenv("PATH"),
		"CA_BIN="+f.bins, "CA_STORE="+f.store, "CA_CALLS="+f.calls, "CA_FP="+f.fp, "CA_CERT="+f.cert, "CA_INSTALLED="+filepath.Join(f.home, "package-installed"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (f caFixture) log() string { b, _ := os.ReadFile(f.calls); return string(b) }
func (f caFixture) receipt(kind string) string {
	return filepath.Join(f.dir, "ca", "trusted", f.fp, kind)
}

// TestInstallerCATrustNeedsConsent: neither a refusal, --no-prompts nor an absent terminal creates a database,
// installs a package, adds system trust or leaves a mutation receipt.
func TestInstallerCATrustNeedsConsent(t *testing.T) {
	for _, setup := range []string{"", "CA_HAS_TTY=1 CA_ANSWER=no", "CA_HAS_TTY=1 CA_ANSWER=yes NO_PROMPTS=1"} {
		t.Run(setup, func(t *testing.T) {
			f := newCAFixture(t)
			out, err := f.run(t, setup, `ca_operation add "$CA_CERT"`)
			if err != nil || !strings.Contains(out, "No certificate trust changed") || !strings.Contains(out, "certutil") ||
				!regexp.MustCompile(`(?s)Yes runs the commands below.*for you alone:.*certutil.*For the whole computer.*those for you alone are enough`).MatchString(out) || strings.Contains(f.log(), "SYSTEM") || strings.Contains(f.log(), "NSS") {
				t.Fatalf("unapproved trust changed: %v\n%s\n%s", err, out, f.log())
			}
			for _, path := range []string{filepath.Join(f.home, ".pki", "nssdb"), f.receipt("cert.pem"), filepath.Join(f.home, "SHOULD_NOT_EXIST")} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("unapproved operation wrote %s: %v", path, err)
				}
			}
		})
	}
}

// TestInstallerCATrustRecordsOnlyItsChanges: one confirmation covers NSS and system trust; repeated adds do not
// reset the database, and removal leaves another certificate and its trust files intact.
func TestInstallerCATrustRecordsOnlyItsChanges(t *testing.T) {
	f := newCAFixture(t)
	other := filepath.Join(f.store, "debian", "other.crt")
	writeFile(t, other, []byte("unrelated certificate\n"))
	out, err := f.run(t, "CA_HAS_TTY=1 CA_ANSWER=yes", `ca_operation add "$CA_CERT"; TRUST_CA=1; ca_operation add "$CA_CERT"; TRUST_CA=0; untrust_ca`)
	if err != nil || strings.Count(f.log(), "QUESTION") != 2 || strings.Count(f.log(), "NSS init") != 1 || strings.Count(f.log(), "NSS add") != 1 || strings.Count(f.log(), "NSS remove") != 1 {
		t.Fatalf("add/repeat/remove: %v\n%s\n%s", err, out, f.log())
	}
	if b, _ := os.ReadFile(other); string(b) != "unrelated certificate\n" {
		t.Fatalf("unrelated trust file changed: %q", b)
	}
	for _, path := range []string{f.receipt("nss"), f.receipt("debian"), filepath.Join(f.store, "debian", "kelso-"+f.fp+".crt"), filepath.Join(f.home, "SHOULD_NOT_EXIST")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("owned trust or injected command remains at %s: %v", path, err)
		}
	}
}

// TestInstallerCAPreexistingTrustStays: importing and then removing this install does not adopt an earlier NSS
// certificate with another nickname or an existing system trust file as this install's property.
func TestInstallerCAPreexistingTrustStays(t *testing.T) {
	f := newCAFixture(t)
	public, _ := os.ReadFile(f.cert)
	db := filepath.Join(f.home, ".pki", "nssdb")
	writeFile(t, filepath.Join(db, "cert9.db"), []byte("existing database\n"))
	writeFile(t, filepath.Join(db, "preexisting.pem"), public)
	file := filepath.Join(f.store, "debian", "kelso-"+f.fp+".crt")
	writeFile(t, file, public)
	out, err := f.run(t, "TRUST_CA=1", `ca_operation add "$CA_CERT"; untrust_ca`)
	if err != nil || strings.Contains(f.log(), "NSS") || strings.Contains(f.log(), "SYSTEM") {
		t.Fatalf("pre-existing trust was changed: %v\n%s\n%s", err, out, f.log())
	}
	if b, _ := os.ReadFile(file); string(b) != string(public) {
		t.Fatal("pre-existing system certificate changed")
	}
	if b, _ := os.ReadFile(filepath.Join(db, "cert9.db")); string(b) != "existing database\n" {
		t.Fatal("pre-existing database reset")
	}
}

// TestInstallerCAFailedRefreshCanBeRemoved: a copied CA remains recorded when rebuilding the system store fails,
// and its removal refreshes the store before clearing the receipt.
func TestInstallerCAFailedRefreshCanBeRemoved(t *testing.T) {
	f := newCAFixture(t)
	out, err := f.run(t, "TRUST_CA=1 CA_FAIL_REFRESH=1; export CA_FAIL_REFRESH", `ca_operation add "$CA_CERT"`)
	if err != nil || !strings.Contains(out, "did not finish") {
		t.Fatalf("failed refresh: %v\n%s", err, out)
	}
	if _, err := os.Stat(f.receipt("debian")); err != nil {
		t.Fatalf("failed refresh lost receipt: %v", err)
	}
	out, err = f.run(t, "CA_HAS_TTY=1 CA_ANSWER=yes", `untrust_ca`)
	if err != nil {
		t.Fatalf("remove failed add: %v\n%s", err, out)
	}
	if _, err := os.Stat(f.receipt("debian")); !os.IsNotExist(err) {
		t.Fatalf("removal kept completed receipt: %v", err)
	}
}

// TestInstallerCAMacTrustAndRemoval: the empty keychain case can be trusted, only SSL is enabled, and deletion
// names the exact certificate fingerprint; pre-existing keychain certificates remain outside the receipt.
func TestInstallerCAMacTrustAndRemoval(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(map[bool]string{false: "new", true: "existing"}[existing], func(t *testing.T) {
			f := newCAFixture(t)
			if existing {
				b, _ := os.ReadFile(f.cert)
				writeFile(t, filepath.Join(f.store, "mac", "cert.pem"), b)
			}
			out, err := f.run(t, "OS=darwin TRUST_CA=1", `ca_operation add "$CA_CERT"; TRUST_CA=0 CA_HAS_TTY=1 CA_ANSWER=yes; untrust_ca`)
			if err != nil {
				t.Fatalf("keychain trust: %v\n%s\n%s", err, out, f.log())
			}
			_, statErr := os.Stat(filepath.Join(f.store, "mac", "cert.pem"))
			if existing && statErr != nil || !existing && !os.IsNotExist(statErr) {
				t.Fatalf("keychain removal touched wrong ownership: %v", statErr)
			}
			if existing && f.log() != "" {
				t.Fatalf("pre-existing keychain changed: %s", f.log())
			}
		})
	}
}

// TestInstallerCANSSRunsAsItsOwner: a sudo install reads and writes NSS as its user; a redirected root database
// is left alone rather than opened with root's privileges.
func TestInstallerCANSSRunsAsItsOwner(t *testing.T) {
	t.Run("sudo user", func(t *testing.T) {
		f := newCAFixture(t)
		out, err := f.run(t, `ROOT=1 SUDO_USER=owner
id() { printf '1234\n'; }
getent() { printf 'owner:x:1234:1234:Owner:%s:/bin/sh\n' "$HOME"; }
`, `ca_prepare add "$CA_CERT"; CT_EXEC=0; ca_plan_reset; ca_nss; CT_EXEC=1; ca_nss
[ -r "$CA_PUBLIC_TEMP" ]; ca_public_clear
ca_prepare add "$CA_CERT"; CT_EXEC=0; ca_plan_reset; ca_nss; ca_public_clear`)
		if err != nil || strings.Count(f.log(), "NSS add") != 1 || !strings.Contains(f.log(), "USER owner certutil -N") || !strings.Contains(f.log(), "USER owner certutil -d") {
			t.Fatalf("NSS owner context: %v\n%s\n%s", err, out, f.log())
		}
	})
	t.Run("root redirected directory", func(t *testing.T) {
		f := newCAFixture(t)
		if err := os.Symlink(t.TempDir(), filepath.Join(f.home, ".pki")); err != nil {
			t.Fatal(err)
		}
		out, err := f.run(t, `ROOT=1 SUDO_USER=
stat() { printf '0\n'; }
`, `ca_prepare add "$CA_CERT"; CT_EXEC=0; ca_plan_reset; ca_nss`)
		if err == nil || !strings.Contains(out, "run its import as that user") || f.log() != "" {
			t.Fatalf("redirected NSS changed: %v\n%s\n%s", err, out, f.log())
		}
	})
}

// TestInstallerCALegacyDatabaseIsNotReset: each existing legacy or partial database prevents initialization.
func TestInstallerCALegacyDatabaseIsNotReset(t *testing.T) {
	for _, name := range []string{"key4.db", "cert8.db", "key3.db"} {
		t.Run(name, func(t *testing.T) {
			f := newCAFixture(t)
			path := filepath.Join(f.home, ".pki", "nssdb", name)
			writeFile(t, path, []byte("existing database\n"))
			out, err := f.run(t, "TRUST_CA=1", `ca_operation add "$CA_CERT"`)
			if err != nil || !strings.Contains(out, "will not be reset or migrated") || f.log() != "" {
				t.Fatalf("existing database changed: %v\n%s\n%s", err, out, f.log())
			}
			if b, _ := os.ReadFile(path); string(b) != "existing database\n" {
				t.Fatal("existing NSS database overwritten")
			}
		})
	}
}

// TestInstallerCATrustChangesNeedAnotherPreview: a mutation absent from the preview cannot be added while the
// person is answering the question.
func TestInstallerCATrustChangesNeedAnotherPreview(t *testing.T) {
	for _, target := range []string{"nss", "debian"} {
		t.Run(target, func(t *testing.T) {
			f := newCAFixture(t)
			public, _ := os.ReadFile(f.cert)
			fn, path, shellPath := "ca_nss", filepath.Join(f.home, ".pki", "nssdb", "preexisting.pem"), `"$HOME/.pki/nssdb/preexisting.pem"`
			if target == "nss" {
				writeFile(t, filepath.Join(f.home, ".pki", "nssdb", "cert9.db"), []byte("database\n"))
			} else {
				fn, path, shellPath = "ca_linux_store debian", filepath.Join(f.store, target, "kelso-"+f.fp+".crt"), `"$CA_STORE/debian/kelso-$CA_FP.crt"`
			}
			writeFile(t, path, public)
			out, err := f.run(t, "", `ca_prepare add "$CA_CERT"; CT_EXEC=0; ca_plan_reset; `+fn+`;
rm -f -- `+shellPath+`; CT_EXEC=1; `+fn)
			if err == nil || !strings.Contains(out, "changed after the preview") || f.log() != "" {
				t.Fatalf("unreviewed trust command executed: %v\n%s\n%s", err, out, f.log())
			}
		})
	}
}

// TestInstallerCAMacRemovalCanBeRetried: deleting a certificate after removing its trust settings may fail;
// the receipt survives, and a retry accepts an already-absent trust setting.
func TestInstallerCAMacRemovalCanBeRetried(t *testing.T) {
	f := newCAFixture(t)
	out, err := f.run(t, "OS=darwin TRUST_CA=1", `ca_operation add "$CA_CERT"`)
	if err != nil {
		t.Fatalf("add: %v\n%s", err, out)
	}
	out, err = f.run(t, "OS=darwin CA_HAS_TTY=1 CA_ANSWER=yes CA_FAIL_MAC_DELETE=1; export CA_FAIL_MAC_DELETE", `untrust_ca`)
	if err == nil {
		t.Fatalf("failed removal accepted: %s", out)
	}
	if _, err := os.Stat(f.receipt("mac")); err != nil {
		t.Fatalf("failed deletion lost receipt: %v", err)
	}
	out, err = f.run(t, "OS=darwin CA_HAS_TTY=1 CA_ANSWER=yes", `security() { if [ "$1" = remove-trusted-cert ]; then return 44; fi; command security "$@"; }; untrust_ca`)
	if err != nil {
		t.Fatalf("retry removal: %v\n%s", err, out)
	}
	if _, err := os.Stat(f.receipt("mac")); !os.IsNotExist(err) {
		t.Fatalf("retry left receipt: %v", err)
	}
}

// TestInstallerCANicknameCollisionKeepsTheCertificate: an existing certificate may use the installer's chosen
// nickname; import must not replace it even though its actual fingerprint differs.
func TestInstallerCANicknameCollisionKeepsTheCertificate(t *testing.T) {
	f := newCAFixture(t)
	db := filepath.Join(f.home, ".pki", "nssdb")
	writeFile(t, filepath.Join(db, "cert9.db"), []byte("existing database\n"))
	writeFile(t, filepath.Join(db, "added.name"), []byte("kelso local CA "+f.fp))
	writeExpiringCert(t, filepath.Join(db, "added.pem"), time.Hour)
	before, _ := os.ReadFile(filepath.Join(db, "added.pem"))
	out, err := f.run(t, "TRUST_CA=1", `ca_operation add "$CA_CERT"`)
	after, _ := os.ReadFile(filepath.Join(db, "added.pem"))
	if err != nil || !strings.Contains(out, "nickname already holds another certificate") || string(before) != string(after) || f.log() != "" {
		t.Fatalf("existing NSS nickname replaced: %v\n%s\n%s", err, out, f.log())
	}
}

// TestInstallerCASharedSubject: two installations may have CAs of one subject, and certutil then prints both for either
// nickname, the newer first. The older one is still found by its fingerprint, neither added twice nor kept at its removal.
func TestInstallerCASharedSubject(t *testing.T) {
	f := newCAFixture(t)
	db := filepath.Join(f.home, ".pki", "nssdb")
	if out, err := f.run(t, "TRUST_CA=1", `ca_operation add "$CA_CERT"`); err != nil {
		t.Fatalf("add: %v\n%s", err, out)
	}
	newer := filepath.Join(db, "newer.pem")
	writeExpiringCert(t, newer, 2*time.Hour)
	out, err := f.run(t, "TRUST_CA=1", `ca_operation add "$CA_CERT"`)
	if err != nil || !strings.Contains(out, "This CA is already in NSS") || strings.Count(f.log(), "NSS add") != 1 {
		t.Fatalf("trusted again: %v\n%s\n%s", err, out, f.log())
	}
	out, err = f.run(t, "CA_HAS_TTY=1 CA_ANSWER=yes", "untrust_ca")
	if err != nil || !strings.Contains(out, "Certificate trust removed.") || strings.Count(f.log(), "NSS remove") != 1 {
		t.Fatalf("removal beside a newer CA of the same subject: %v\n%s\n%s", err, out, f.log())
	}
	if _, err := os.Stat(filepath.Join(db, "added.pem")); !os.IsNotExist(err) {
		t.Fatalf("the certificate stayed: %v", err)
	}
	if _, err := os.Stat(newer); err != nil {
		t.Fatalf("the other installation's certificate: %v", err)
	}
}

// TestInstallerCANSSRemovalIsChecked: certutil says that it removed the certificate while the store still has it. The
// removal isn't reported as done, and the record stays, so that it can be tried again.
func TestInstallerCANSSRemovalIsChecked(t *testing.T) {
	f := newCAFixture(t)
	if out, err := f.run(t, "TRUST_CA=1", `ca_operation add "$CA_CERT"`); err != nil {
		t.Fatalf("add: %v\n%s", err, out)
	}
	out, err := f.run(t, "CA_HAS_TTY=1 CA_ANSWER=yes CA_NSS_KEEPS=1; export CA_NSS_KEEPS", "untrust_ca")
	if strings.Contains(out, "Certificate trust removed.") || !strings.Contains(out, "NSS still holds this CA") {
		t.Fatalf("a removal that removed nothing: %v\n%s", err, out)
	}
	out, err = f.run(t, "CA_HAS_TTY=1 CA_ANSWER=yes", "untrust_ca")
	if err != nil || !strings.Contains(out, "Certificate trust removed.") || strings.Count(f.log(), "NSS remove") != 2 {
		t.Fatalf("tried again: %v\n%s\n%s", err, out, f.log())
	}
}

// TestInstallerCANSSPackageNeedsConsent: missing NSS tools are installed only after the same preview's consent;
// a package-manager failure changes neither trust store.
func TestInstallerCANSSPackageNeedsConsent(t *testing.T) {
	for _, tc := range []struct{ name, consent, fail string }{{"refused", "0", "0"}, {"accepted", "1", "0"}, {"package failed", "1", "1"}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCAFixture(t)
			if err := os.Rename(filepath.Join(f.bins, "certutil"), filepath.Join(f.home, "certutil-available")); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"openssl", "sed", "grep", "awk", "mkdir", "mktemp", "rm", "cat", "cp", "install"} {
				path, err := exec.LookPath(name)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path, filepath.Join(f.bins, name)); err != nil {
					t.Fatal(err)
				}
			}
			out, err := f.run(t, `PATH=$CA_BIN; export PATH
CA_FAKE_CERTUTIL=$HOME/certutil-available; export CA_FAKE_CERTUTIL
TRUST_CA=`+tc.consent+` CA_FAIL_PACKAGE=`+tc.fail+`; export CA_FAIL_PACKAGE`, `ca_operation add "$CA_CERT"`)
			log := f.log()
			if err != nil || !strings.Contains(out, "libnss3-tools") {
				t.Fatalf("package preview: %v\n%s\n%s", err, out, log)
			}
			if tc.consent == "0" && log != "" {
				t.Fatalf("package installed without consent: %s", log)
			}
			if tc.fail == "1" && (strings.Contains(log, "NSS") || strings.Contains(log, "SYSTEM install")) {
				t.Fatalf("trust changed after package failure: %s", log)
			}
			if tc.consent == "1" && tc.fail == "0" && (!strings.Contains(log, "PACKAGE install") || !strings.Contains(log, "NSS add")) {
				t.Fatalf("consented package did not enable import: %s\n%s", out, log)
			}
		})
	}
}

// TestInstallerCAPreviewNamesWhatItChanges: the preview says that installing certutil is for the whole computer, and
// no heading stands over nothing, as on a removal that concerns one store alone.
func TestInstallerCAPreviewNamesWhatItChanges(t *testing.T) {
	headings := func(out string) []string {
		var got []string
		lines := strings.Split(out, "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, "For ") && strings.HasSuffix(l, ":") {
				if i+1 == len(lines) || !strings.HasPrefix(lines[i+1], "    ") {
					t.Errorf("nothing stands under %q:\n%s", l, out)
				}
				got = append(got, l)
			}
		}
		return got
	}
	const mine, all = "For Chrome and Chromium, for you alone:", "For the whole computer (curl and most other programs):"
	const tool = "For the whole computer: install certutil, the tool that changes the certificates of Chrome and Chromium:"

	t.Run("certutil is missing", func(t *testing.T) {
		f := newCAFixture(t)
		out, err := f.run(t, `command() { if [ "$*" = "-v certutil" ]; then return 1; fi; builtin_command "$@"; }
builtin_command() { case $2 in apt-get|update-ca-certificates) return 0 ;; *) return 1 ;; esac; }`, `ca_operation add "$CA_CERT"`)
		if got := headings(out); err != nil || !slices.Equal(got, []string{tool, mine, all}) || !strings.Contains(out, "the one that installs certutil and then those for you alone are enough") {
			t.Fatalf("headings %q: %v\n%s", got, err, out)
		}
	})
	t.Run("removal", func(t *testing.T) {
		f := newCAFixture(t)
		out, err := f.run(t, "", `ca_prepare add "$CA_CERT"; CT_EXEC=0; ca_plan_reset; ca_linux_store debian; CT_EXEC=1; ca_linux_store debian; echo REMOVAL; untrust_ca`)
		_, removal, _ := strings.Cut(out, "REMOVAL")
		if got := headings(removal); err != nil || !slices.Equal(got, []string{all}) || strings.Contains(removal, "Certificate trust removed.") {
			t.Fatalf("headings %q: %v\n%s", got, err, out)
		}
	})
}

// TestInstallerUntrustSaysWhatHappened: a no leaves the trust and exits without an error, so the words tell it from a
// removal: deploy/README.md sends the reader on to delete the folder only after these.
func TestInstallerUntrustSaysWhatHappened(t *testing.T) {
	for answer, removed := range map[string]bool{"no": false, "yes": true} {
		f := newCAFixture(t)
		out, err := f.run(t, "TRUST_CA=1", `ca_operation add "$CA_CERT"; echo REMOVAL; TRUST_CA=0 CA_HAS_TTY=1 CA_ANSWER=`+answer+`; untrust_ca`)
		_, removal, _ := strings.Cut(out, "REMOVAL")
		if err != nil || strings.Contains(removal, "Certificate trust removed.") != removed || strings.Contains(removal, "No certificate trust changed") == removed {
			t.Errorf("answer %s: %v\n%s", answer, err, removal)
		}
	}
}

// TestInstallerCANamesAnIPv6AddressWhole: the address a certificate is for is shown without half of its brackets.
func TestInstallerCANamesAnIPv6AddressWhole(t *testing.T) {
	f := newCAFixture(t)
	out, err := f.run(t, "HOST='[::1]'\ncopy_block() { :; }\n"+installerFunc(t, "trust_ca"), `cp "$CA_CERT" "$DIR/ca/kelso-ca.pem" 2>/dev/null || :; trust_ca`)
	if err != nil || !strings.Contains(out, "for ::1 alone.") || !strings.Contains(out, "for ::1. Your system") {
		t.Fatalf("trust text: %v\n%s", err, out)
	}
}

// TestInstallerCAFedoraTrustAndRemoval: the Fedora backend uses its own anchor directory and refreshes it after
// adding and removing exactly this install's file.
func TestInstallerCAFedoraTrustAndRemoval(t *testing.T) {
	f := newCAFixture(t)
	out, err := f.run(t, "", `ca_prepare add "$CA_CERT"; CT_EXEC=0; ca_plan_reset; ca_linux_store fedora
CT_EXEC=1; ca_linux_store fedora
ca_prepare remove "$CA_CERT"; CT_EXEC=0; ca_plan_reset; ca_linux_store fedora
CT_EXEC=1; ca_linux_store fedora`)
	if err != nil || strings.Count(f.log(), "SYSTEM update-ca-trust extract") != 2 {
		t.Fatalf("Fedora trust: %v\n%s\n%s", err, out, f.log())
	}
	if _, err := os.Stat(filepath.Join(f.store, "fedora", "kelso-"+f.fp+".crt")); !os.IsNotExist(err) {
		t.Fatalf("Fedora anchor remains: %v", err)
	}
}

// TestInstallerCARemovesSeveralRootsWithOneConsent: CA renewal may leave more than one recorded root; removal
// previews all of them before asking, and removes only those recorded files.
func TestInstallerCARemovesSeveralRootsWithOneConsent(t *testing.T) {
	f := newCAFixture(t)
	for range 2 {
		cert := filepath.Join(t.TempDir(), "ca.pem")
		writeExpiringCert(t, cert, time.Hour)
		public, _ := os.ReadFile(cert)
		hash := sha256.Sum256(readCert(t, cert).Raw)
		fp := strings.ToUpper(hex.EncodeToString(hash[:]))
		receipt := filepath.Join(f.dir, "ca", "trusted", fp)
		writeFile(t, filepath.Join(receipt, "cert.pem"), public)
		writeFile(t, filepath.Join(receipt, "debian"), nil)
		writeFile(t, filepath.Join(f.store, "debian", "kelso-"+fp+".crt"), public)
	}
	out, err := f.run(t, "CA_HAS_TTY=1 CA_ANSWER=yes", `ca_nss() { :; }; untrust_ca`)
	if err != nil || strings.Count(f.log(), "QUESTION") != 1 || strings.Count(f.log(), "SYSTEM rm") != 2 || strings.Count(f.log(), "SYSTEM update-ca-certificates") != 2 {
		t.Fatalf("multi-root removal: %v\n%s\n%s", err, out, f.log())
	}
}

// TestInstallerUntrustNeedsNoRelease: trust removal remains usable without downloading or installing kelso.
func TestInstallerUntrustNeedsNoRelease(t *testing.T) {
	f := newCAFixture(t)
	guard := fakeBins(t, map[string]string{"curl": "#!/bin/sh\nexit 91\n", "docker": "#!/bin/sh\nexit 92\n"})
	cmd := exec.Command("sh", installScript, "--mode", "compose", "--dir", f.dir, "--untrust-ca", "--no-prompts") //nolint:gosec // G204: this repository's installer
	cmd.Env = append(os.Environ(), "HOME="+f.home, "PATH="+guard+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "No certificate trust is recorded") {
		t.Fatalf("removal needs a release or Docker: %v\n%s", err, out)
	}
}

// TestInstallerNoPromptsRejectsConflictingConsent: contradictory instructions fail before an install folder is made.
func TestInstallerNoPromptsRejectsConflictingConsent(t *testing.T) {
	for _, flag := range []string{"--interactive", "--trust-ca"} {
		t.Run(flag, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "not-created")
			cmd := exec.Command("sh", installScript, "--mode", "compose", "--dir", dir, "--no-prompts", flag) //nolint:gosec // G204: this repository's installer
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "--no-prompts cannot be combined") {
				t.Fatalf("conflicting consent accepted: %v\n%s", err, out)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("conflicting flags wrote an install folder: %v", err)
			}
		})
	}
}

// TestInstallerCACommandArgumentsStayWithinThePreview: even the same command with a changed destination must be
// reviewed again; the person did not authorize writes to that new path.
func TestInstallerCACommandArgumentsStayWithinThePreview(t *testing.T) {
	f := newCAFixture(t)
	out, err := f.run(t, "", `ca_prepare add "$CA_CERT"; CT_EXEC=0; ca_plan_reset
ca_cmd mkdir -p "$HOME/previewed"
CT_EXEC=1; ca_cmd mkdir -p "$HOME/changed"`)
	if err == nil || !strings.Contains(out, "command changed after the preview") {
		t.Fatalf("unreviewed destination accepted: %v\n%s", err, out)
	}
	for _, name := range []string{"previewed", "changed"} {
		if _, err := os.Stat(filepath.Join(f.home, name)); !os.IsNotExist(err) {
			t.Fatalf("unapproved path %s written: %v", name, err)
		}
	}
}

// TestInstallerCAWithoutHomeCanPreview: systemd-run may omit HOME. Trust assistance resolves the effective user's
// home and still leaves trust unchanged without a terminal, instead of ending setup before the enrol code.
func TestInstallerCAWithoutHomeCanPreview(t *testing.T) {
	for _, setup := range []string{"unset HOME", "HOME="} {
		t.Run(setup, func(t *testing.T) {
			f := newCAFixture(t)
			out, err := f.run(t, setup+`
id() { printf '1234\n'; }
getent() { printf 'owner:x:1234:1234:Owner:%s:/bin/sh\n' "${CA_STORE%/stores}"; }
`, `ca_operation add "$CA_CERT"`)
			if err != nil || !strings.Contains(out, filepath.Join(f.home, ".pki", "nssdb")) || !strings.Contains(out, "No certificate trust changed") || f.log() != "" {
				t.Fatalf("missing HOME interrupted setup or changed trust: %v\n%s\n%s", err, out, f.log())
			}
		})
	}
}

// TestInstallerCAImportUsesTheReviewedCopy: renewing the original CA between NSS and system-store imports must
// not change the certificate that a person confirmed, or the certificate retained for removal.
func TestInstallerCAImportUsesTheReviewedCopy(t *testing.T) {
	f := newCAFixture(t)
	before, _ := os.ReadFile(f.cert)
	writeExpiringCert(t, filepath.Join(f.home, "replacement.pem"), time.Hour)
	out, err := f.run(t, `TRUST_CA=1 CA_REPLACEMENT=$HOME/replacement.pem; export CA_REPLACEMENT`, `ca_operation add "$CA_CERT"`)
	if err != nil {
		t.Fatalf("import: %v\n%s", err, out)
	}
	changed, _ := os.ReadFile(f.cert)
	if string(changed) == string(before) {
		t.Fatal("the fixture did not renew the original between imports")
	}
	for _, path := range []string{filepath.Join(f.home, ".pki", "nssdb", "added.pem"), filepath.Join(f.store, "debian", "kelso-"+f.fp+".crt"), f.receipt("cert.pem")} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != string(before) {
			t.Fatalf("reviewed certificate differs at %s: %v", path, err)
		}
	}
}

// TestInstallerCAManualCommandsKeepTheirCopy: refusing assistance must leave the reviewed certificate available
// after installer temporary files are removed, since the printed commands still name it.
func TestInstallerCAManualCommandsKeepTheirCopy(t *testing.T) {
	f := newCAFixture(t)
	out, err := f.run(t, "", `ca_operation add "$CA_CERT"; rm -rf "$TMP"`)
	if err != nil {
		t.Fatalf("manual preview: %v\n%s", err, out)
	}
	copies, err := filepath.Glob(filepath.Join(f.dir, "ca", "review.*", "cert.*"))
	if err != nil || len(copies) != 1 {
		t.Fatalf("manual commands lost their copy: %v, %d copies", err, len(copies))
	}
	public, _ := os.ReadFile(f.cert)
	retained, err := os.ReadFile(copies[0])
	if err != nil || string(retained) != string(public) {
		t.Fatalf("manual certificate changed: %v", err)
	}
	info, err := os.Stat(copies[0])
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("reviewed copy is not private: %v", err)
	}
}
