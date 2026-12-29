package releaseverify

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testKey is a throwaway maintainer key.
type testKey struct {
	priv ed25519.PrivateKey
	wire []byte
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{priv: priv, wire: appendString(appendString(nil, []byte(keyEd25519)), pub)}
}

func (k testKey) line(principal, opts string) string {
	l := principal + " "
	if opts != "" {
		l += opts + " "
	}
	return l + keyEd25519 + " " + base64.StdEncoding.EncodeToString(k.wire) + " comment"
}

// sign makes an SSHSIG as ssh-keygen -Y sign does.
func (k testKey) sign(namespace string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	signed := []byte("SSHSIG")
	for _, f := range [][]byte{[]byte(namespace), nil, []byte("sha512"), h[:]} {
		signed = appendString(signed, f)
	}
	sig := appendString(appendString(nil, []byte(keyEd25519)), ed25519.Sign(k.priv, signed))
	blob := []byte("SSHSIG")
	blob = binary.BigEndian.AppendUint32(blob, 1)
	for _, f := range [][]byte{k.wire, []byte(namespace), nil, []byte("sha512"), sig} {
		blob = appendString(blob, f)
	}
	return []byte("-----BEGIN SSH SIGNATURE-----\n" + base64.StdEncoding.EncodeToString(blob) + "\n-----END SSH SIGNATURE-----\n")
}

func signers(t *testing.T, lines ...string) []AllowedSigner {
	t.Helper()
	s, err := ParseAllowedSigners([]byte(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerifySSH(t *testing.T) {
	k, other := newTestKey(t), newTestKey(t)
	msg := []byte("kelso-release 1\nversion v1.2.3\n")
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	window := `namespaces="kelso-release",valid-after="20261201Z",valid-before="20261231235959Z"`
	good := signers(t, "# maintainers", "", k.line("alice@example.org", window), other.line("bob@example.org", ""))
	sig := k.sign(SSHNamespace, msg)

	v, err := VerifySSH(sig, msg, good, SSHNamespace, at, "")
	if err != nil {
		t.Fatal(err)
	}
	if v.Principal != "alice@example.org" || v.Fingerprint != Fingerprint(k.wire) {
		t.Fatalf("verified %+v", v)
	}
	if _, err := VerifySSH(sig, msg, good, SSHNamespace, at, Fingerprint(k.wire)); err != nil {
		t.Fatalf("pinned to its own key: %v", err)
	}

	for _, tc := range []struct {
		name string
		sig  []byte
		msg  string
		set  []AllowedSigner
		at   time.Time
		pin  string
		want string
	}{
		{name: "changed manifest", msg: "kelso-release 1\nversion v6.6.6\n", want: "does not verify"},
		{name: "another namespace", sig: k.sign("git", msg), want: "namespace"},
		{name: "a key not listed (removed)", set: signers(t, other.line("bob@example.org", "")), want: "not an allowed signer"},
		{name: "before the window", at: time.Date(2026, 11, 30, 23, 59, 59, 0, time.UTC), want: "was not valid"},
		{name: "after the window", at: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), want: "was not valid"},
		{name: "a namespace the line doesn't allow", set: signers(t, k.line("alice@example.org", `namespaces="git"`)), want: "was not valid"},
		{name: "another pinned key", pin: Fingerprint(other.wire), want: "not the pinned"},
		{name: "signed by an unlisted key", sig: newTestKey(t).sign(SSHNamespace, msg), want: "not an allowed signer"},
		{name: "not armored", sig: []byte("garbage"), want: "not armored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.sig == nil {
				tc.sig = sig
			}
			m := msg
			if tc.msg != "" {
				m = []byte(tc.msg)
			}
			if tc.set == nil {
				tc.set = good
			}
			if tc.at.IsZero() {
				tc.at = at
			}
			_, err := VerifySSH(tc.sig, m, tc.set, SSHNamespace, tc.at, tc.pin)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// TestSecurityKeySignature: an sk-ssh-ed25519 signature (a hardware token) verifies, and one without user
// presence doesn't.
func TestSecurityKeySignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	app := "ssh:"
	wire := appendString(appendString(appendString(nil, []byte(keySKEd25519)), pub), []byte(app))
	msg := []byte("manifest")
	mk := func(flags byte) []byte {
		h := sha512.Sum512(msg)
		signed := []byte("SSHSIG")
		for _, f := range [][]byte{[]byte(SSHNamespace), nil, []byte("sha512"), h[:]} {
			signed = appendString(signed, f)
		}
		appSum, dataSum := sha256.Sum256([]byte(app)), sha256.Sum256(signed)
		counter := []byte{0, 0, 0, 7}
		raw := append(append(append(appSum[:], flags), counter...), dataSum[:]...)
		sig := appendString(appendString(nil, []byte(keySKEd25519)), ed25519.Sign(priv, raw))
		sig = append(append(sig, flags), counter...)
		blob := binary.BigEndian.AppendUint32([]byte("SSHSIG"), 1)
		for _, f := range [][]byte{wire, []byte(SSHNamespace), nil, []byte("sha512"), sig} {
			blob = appendString(blob, f)
		}
		return []byte("-----BEGIN SSH SIGNATURE-----\n" + base64.StdEncoding.EncodeToString(blob) + "\n-----END SSH SIGNATURE-----\n")
	}
	set := signers(t, "carol@example.org "+keySKEd25519+" "+base64.StdEncoding.EncodeToString(wire))
	if _, err := VerifySSH(mk(0x01), msg, set, SSHNamespace, time.Now(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySSH(mk(0x00), msg, set, SSHNamespace, time.Now(), ""); err == nil || !strings.Contains(err.Error(), "user presence") {
		t.Fatalf("no user presence: %v", err)
	}
}

func TestParseAllowedSignersRefusals(t *testing.T) {
	k := newTestKey(t)
	key := base64.StdEncoding.EncodeToString(k.wire)
	for name, line := range map[string]string{
		"local time":     `a valid-after="20261201" ssh-ed25519 ` + key,
		"cert-authority": `a cert-authority ssh-ed25519 ` + key,
		"an RSA key":     `a ssh-rsa ` + key,
		"no key":         `a valid-after="20261201Z"`,
		"pattern":        `* ssh-ed25519 ` + key,
		"bad time":       `a valid-before="2026120Z" ssh-ed25519 ` + key,
		"type mismatch":  `a sk-ssh-ed25519@openssh.com ` + key,
	} {
		if _, err := ParseAllowedSigners([]byte(line)); err == nil {
			t.Errorf("%s: %q accepted", name, line)
		}
	}
}

// TestSSHKeygenInterop: signatures ssh-keygen makes verify here, ours verify with ssh-keygen, and both agree on the
// window at -O verify-time.
func TestSSHKeygenInterop(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	run := func(stdin []byte, args ...string) (string, error) {
		cmd := exec.Command(keygen, args...) //nolint:gosec // G204: ssh-keygen with test arguments
		cmd.Stdin = strings.NewReader(string(stdin))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run(nil, "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", keyFile); err != nil {
		t.Fatalf("keygen: %v\n%s", err, out)
	}
	pubLine, err := os.ReadFile(keyFile + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("kelso-release 1\n")
	msgFile := filepath.Join(dir, "m")
	if err := os.WriteFile(msgFile, msg, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(nil, "-Y", "sign", "-q", "-f", keyFile, "-n", SSHNamespace, msgFile); err != nil {
		t.Fatalf("sign: %v\n%s", err, out)
	}
	sig, err := os.ReadFile(msgFile + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	line := `m@example.org namespaces="kelso-release",valid-after="20261201Z",valid-before="20261231Z" ` + strings.TrimSpace(string(pubLine))
	allowed := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(allowed, []byte(line+"\n"), 0o600); err != nil { //nolint:gosec // G703: dir is t.TempDir()
		t.Fatal(err)
	}
	set := signers(t, line)
	inside, outside := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	if _, err := VerifySSH(sig, msg, set, SSHNamespace, inside, ""); err != nil {
		t.Fatalf("ssh-keygen's signature: %v", err)
	}
	// Ours, checked by ssh-keygen.
	k := newTestKey(t)
	ourLine := k.line("o@example.org", `namespaces="kelso-release",valid-after="20261201Z",valid-before="20261231Z"`)
	if err := os.WriteFile(allowed, []byte(line+"\n"+ourLine+"\n"), 0o600); err != nil { //nolint:gosec // G703: dir is t.TempDir()
		t.Fatal(err)
	}
	ourSig := filepath.Join(dir, "ours.sig")
	if err := os.WriteFile(ourSig, k.sign(SSHNamespace, msg), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		principal, sig string
		at             time.Time
		ok             bool
	}{
		{"m@example.org", msgFile + ".sig", inside, true},
		{"m@example.org", msgFile + ".sig", outside, false},
		{"o@example.org", ourSig, inside, true},
		{"o@example.org", ourSig, outside, false},
	} {
		out, err := run(msg, "-Y", "verify", "-f", allowed, "-I", c.principal, "-n", SSHNamespace, "-s", c.sig,
			"-O", "verify-time="+FormatSSHTime(c.at))
		if (err == nil) != c.ok {
			t.Errorf("ssh-keygen -Y verify %s at %s: %v, want ok=%v\n%s", c.principal, c.at, err, c.ok, out)
		}
		data, _ := os.ReadFile(c.sig)
		_, ourErr := VerifySSH(data, msg, signers(t, line, ourLine), SSHNamespace, c.at, "")
		if (ourErr == nil) != c.ok {
			t.Errorf("VerifySSH %s at %s: %v, want ok=%v", c.principal, c.at, ourErr, c.ok)
		}
	}
}
