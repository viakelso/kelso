package releaseverify

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// SSHNamespace is the namespace of the maintainers' SSH signatures over the manifest (ssh-keygen -Y sign -n).
const SSHNamespace = "kelso-release"

// SSH key types accepted for maintainer keys (ADR-0029 §4: Ed25519, on a hardware token where possible).
const (
	keyEd25519   = "ssh-ed25519"
	keySKEd25519 = "sk-ssh-ed25519@openssh.com"
)

// MaxAllowedSignersSize bounds an allowed_signers file.
const MaxAllowedSignersSize = 64 << 10

// AllowedSigner is one line of an allowed_signers file (ssh-keygen(1), ALLOWED SIGNERS), in the subset accepted
// here: principals, the namespaces, valid-after and valid-before options, and an Ed25519 key. Times must be in UTC
// (with a Z suffix): without it ssh-keygen reads the system time zone, so two machines would disagree.
type AllowedSigner struct {
	Principals []string
	Namespaces []string // empty: any namespace
	ValidAfter time.Time
	// ValidBefore is zero when the key has no end.
	ValidBefore time.Time
	KeyType     string
	Key         []byte // the SSH wire encoding of the public key
}

// Fingerprint is the key's SHA256 fingerprint as ssh-keygen -l prints it (SHA256:<unpadded base64>).
func (a AllowedSigner) Fingerprint() string { return Fingerprint(a.Key) }

// Fingerprint returns the SHA256 fingerprint of an SSH public key in its wire encoding.
func Fingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// ParseAllowedSigners reads an allowed_signers file. Comments and empty lines are skipped; any other line this
// verifier can't read is an error, so a key is never silently dropped (nor an option silently ignored).
func ParseAllowedSigners(data []byte) ([]AllowedSigner, error) {
	if len(data) > MaxAllowedSignersSize {
		return nil, errors.New("allowed signers: too large")
	}
	var out []AllowedSigner
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, err := parseAllowedSigner(line)
		if err != nil {
			return nil, fmt.Errorf("allowed signers: line %d: %w", n, err)
		}
		out = append(out, s)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("allowed signers: %w", err)
	}
	return out, nil
}

func parseAllowedSigner(line string) (AllowedSigner, error) {
	var s AllowedSigner
	principals, rest, _ := strings.Cut(line, " ")
	if principals == "" || strings.ContainsAny(principals, "\"*?!") {
		return s, errors.New("principals must be plain names")
	}
	s.Principals = strings.Split(principals, ",")
	rest = strings.TrimLeft(rest, " \t")
	if !strings.HasPrefix(rest, keyEd25519+" ") && !strings.HasPrefix(rest, keySKEd25519+" ") {
		opts, after, err := splitOptions(rest)
		if err != nil {
			return s, err
		}
		if err := s.applyOptions(opts); err != nil {
			return s, err
		}
		rest = strings.TrimLeft(after, " \t")
	}
	fields := strings.Fields(rest)
	if len(fields) < 2 {
		return s, errors.New("no key")
	}
	s.KeyType = fields[0]
	if s.KeyType != keyEd25519 && s.KeyType != keySKEd25519 {
		return s, fmt.Errorf("key type %q: only Ed25519 keys are accepted", s.KeyType)
	}
	key, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return s, errors.New("malformed key")
	}
	if typ, _, err := parsePublicKey(key); err != nil || typ != s.KeyType {
		return s, errors.New("malformed key")
	}
	s.Key = key
	return s, nil
}

// splitOptions splits "opt[=value],opt…" (values may be quoted and hold commas or spaces) from the rest of a line.
func splitOptions(s string) ([]string, string, error) {
	var opts []string
	var cur strings.Builder
	quoted := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			quoted = !quoted
		case quoted:
			cur.WriteByte(c)
		case c == ',':
			opts = append(opts, cur.String())
			cur.Reset()
		case c == ' ' || c == '\t':
			return append(opts, cur.String()), s[i:], nil
		default:
			cur.WriteByte(c)
		}
	}
	return nil, "", errors.New("options without a key")
}

func (a *AllowedSigner) applyOptions(opts []string) error {
	for _, o := range opts {
		name, value, _ := strings.Cut(o, "=")
		var err error
		switch strings.ToLower(name) {
		case "namespaces":
			a.Namespaces = strings.Split(value, ",")
		case "valid-after":
			a.ValidAfter, err = parseSSHTime(value)
		case "valid-before":
			a.ValidBefore, err = parseSSHTime(value)
		default:
			// cert-authority among them: certificates aren't accepted.
			return fmt.Errorf("option %q is not accepted", name)
		}
		if err != nil {
			return fmt.Errorf("option %s: %w", name, err)
		}
	}
	return nil
}

// parseSSHTime reads YYYYMMDD[HHMM[SS]]Z.
func parseSSHTime(v string) (time.Time, error) {
	s, ok := strings.CutSuffix(v, "Z")
	if !ok {
		return time.Time{}, errors.New("time without a Z (UTC) suffix")
	}
	for _, layout := range []string{"20060102", "200601021504", "20060102150405"} {
		if len(s) == len(layout) {
			return time.Parse(layout, s)
		}
	}
	return time.Time{}, fmt.Errorf("malformed time %q", v)
}

// FormatSSHTime writes t as ssh-keygen reads a UTC time (-O verify-time=, valid-after=, valid-before=).
func FormatSSHTime(t time.Time) string { return t.UTC().Format("20060102150405") + "Z" }

// covers reports whether the key may be relied on for namespace at t (inclusive at both ends, as ssh-keygen).
func (a AllowedSigner) covers(namespace string, t time.Time) bool {
	if t.Before(a.ValidAfter) || (!a.ValidBefore.IsZero() && t.After(a.ValidBefore)) {
		return false
	}
	if len(a.Namespaces) == 0 {
		return true
	}
	for _, p := range a.Namespaces {
		if ok, _ := path.Match(p, namespace); ok {
			return true
		}
	}
	return false
}

// SSHSignature is a parsed SSHSIG (ssh-keygen -Y sign).
type SSHSignature struct {
	Key       []byte // public key, wire encoding
	Namespace string
	HashAlg   string
	sig       []byte
}

// MaxSSHSignatureSize bounds an armored SSH signature.
const MaxSSHSignatureSize = 16 << 10

// ParseSSHSignature reads an armored SSH signature.
func ParseSSHSignature(armored []byte) (*SSHSignature, error) {
	if len(armored) > MaxSSHSignatureSize {
		return nil, errors.New("ssh signature: too large")
	}
	const begin, end = "-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"
	text := strings.TrimSpace(string(armored))
	body, ok := strings.CutPrefix(text, begin)
	if !ok {
		return nil, errors.New("ssh signature: not armored")
	}
	body, ok = strings.CutSuffix(body, end)
	if !ok {
		return nil, errors.New("ssh signature: not armored")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return nil, errors.New("ssh signature: malformed base64")
	}
	r := wire(raw)
	magic := r.bytes(6)
	version := r.uint32()
	s := &SSHSignature{Key: r.string()}
	s.Namespace = string(r.string())
	reserved := r.string()
	s.HashAlg = string(r.string())
	s.sig = r.string()
	if r.err || len(r.rest) != 0 || string(magic) != "SSHSIG" || version != 1 || len(reserved) != 0 {
		return nil, errors.New("ssh signature: malformed")
	}
	if s.HashAlg != "sha512" && s.HashAlg != "sha256" {
		return nil, fmt.Errorf("ssh signature: hash %q", s.HashAlg)
	}
	return s, nil
}

// Fingerprint is the signing key's fingerprint.
func (s *SSHSignature) Fingerprint() string { return Fingerprint(s.Key) }

// verify checks the signature over message with its own key.
func (s *SSHSignature) verify(message []byte) error {
	var h []byte
	if s.HashAlg == "sha512" {
		sum := sha512.Sum512(message)
		h = sum[:]
	} else {
		sum := sha256.Sum256(message)
		h = sum[:]
	}
	signed := []byte("SSHSIG")
	for _, f := range [][]byte{[]byte(s.Namespace), nil, []byte(s.HashAlg), h} {
		signed = appendString(signed, f)
	}
	typ, pub, err := parsePublicKey(s.Key)
	if err != nil {
		return err
	}
	r := wire(s.sig)
	sigType := string(r.string())
	sig := r.string()
	if sigType != typ || len(sig) != ed25519.SignatureSize {
		return errors.New("ssh signature: malformed signature blob")
	}
	switch typ {
	case keyEd25519:
		if r.err || len(r.rest) != 0 || !ed25519.Verify(pub.key, signed, sig) {
			return errors.New("ssh signature: does not verify")
		}
	case keySKEd25519:
		flags := r.bytes(1)
		counter := r.bytes(4)
		if r.err || len(r.rest) != 0 {
			return errors.New("ssh signature: malformed signature blob")
		}
		if flags[0]&0x01 == 0 {
			return errors.New("ssh signature: the security key saw no user presence")
		}
		app := sha256.Sum256([]byte(pub.application))
		data := sha256.Sum256(signed)
		msg := append(append(append(app[:], flags...), counter...), data[:]...)
		if !ed25519.Verify(pub.key, msg, sig) {
			return errors.New("ssh signature: does not verify")
		}
	}
	return nil
}

// SSHVerified is the result of a verified SSH signature.
type SSHVerified struct {
	Principal   string
	Fingerprint string
}

// VerifySSH checks an SSH signature over message in namespace, by a key of signers whose window covers at (the
// Sigstore bundle's verified time, not the clock). pin, when set, is the one key fingerprint accepted.
func VerifySSH(armored, message []byte, signers []AllowedSigner, namespace string, at time.Time, pin string) (*SSHVerified, error) {
	s, err := ParseSSHSignature(armored)
	if err != nil {
		return nil, err
	}
	if s.Namespace != namespace {
		return nil, fmt.Errorf("ssh signature: namespace %q, want %q", s.Namespace, namespace)
	}
	fp := s.Fingerprint()
	if pin != "" && fp != pin {
		return nil, fmt.Errorf("ssh signature: by key %s, not the pinned %s", fp, pin)
	}
	if err := s.verify(message); err != nil {
		return nil, err
	}
	listed := false
	for _, a := range signers {
		if !bytes.Equal(a.Key, s.Key) {
			continue
		}
		listed = true
		if a.covers(namespace, at) {
			return &SSHVerified{Principal: a.Principals[0], Fingerprint: fp}, nil
		}
	}
	if listed {
		return nil, fmt.Errorf("ssh signature: key %s was not valid for %s at %s", fp, namespace, at.UTC().Format(time.RFC3339))
	}
	return nil, fmt.Errorf("ssh signature: key %s is not an allowed signer", fp)
}

type sshPublicKey struct {
	key         ed25519.PublicKey
	application string
}

func parsePublicKey(b []byte) (string, sshPublicKey, error) {
	r := wire(b)
	typ := string(r.string())
	pk := sshPublicKey{key: r.string()}
	if typ == keySKEd25519 {
		pk.application = string(r.string())
	}
	if r.err || len(r.rest) != 0 || len(pk.key) != ed25519.PublicKeySize || (typ != keyEd25519 && typ != keySKEd25519) {
		return "", pk, errors.New("ssh: malformed or unsupported public key")
	}
	return typ, pk, nil
}

// wireReader reads SSH wire encoding; a short read sets err and returns zero values from then on.
type wireReader struct {
	rest []byte
	err  bool
}

func wire(b []byte) *wireReader { return &wireReader{rest: b} }

func (r *wireReader) bytes(n int) []byte {
	if r.err || len(r.rest) < n {
		r.err = true
		return make([]byte, n)
	}
	out := r.rest[:n]
	r.rest = r.rest[n:]
	return out
}

func (r *wireReader) uint32() uint32 { return binary.BigEndian.Uint32(r.bytes(4)) }

func (r *wireReader) string() []byte {
	n := r.uint32()
	if r.err || uint64(n) > uint64(len(r.rest)) {
		r.err = true
		return nil
	}
	return r.bytes(int(n))
}

func appendString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // G115: lengths here are small
	return append(b, s...)
}
