package tlog

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/mod/sumdb/note"
)

// MaxNoteBytes caps a signed checkpoint note (the body, signatures and cosignatures).
const MaxNoteBytes = 64 << 10

// Checkpoint errors.
var (
	ErrMalformedCheckpoint = errors.New("tlog: malformed checkpoint")
	ErrCheckpointOrigin    = errors.New("tlog: checkpoint is for another log origin")
	ErrCheckpointSignature = errors.New("tlog: checkpoint is not signed by a known log key")
)

// Checkpoint is a C2SP tlog-checkpoint body: the log origin, the tree size and the RFC 6962 root.
type Checkpoint struct {
	Origin     string
	Size       uint64
	Root       Hash
	Extensions []string // optional extension lines; kelso writes none
}

// Origin returns the log origin of a workspace: "<host>/t/<workspace>" (12 Structure).
func Origin(host, workspace string) string { return host + "/t/" + workspace }

// ValidOrigin reports whether s can be a log origin and a note key name: non-empty printable UTF-8 without spaces
// or '+'.
func ValidOrigin(s string) bool {
	if s == "" || len(s) > 512 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == '+' || r == 0x7f || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// Text returns the note text of the checkpoint (each line ending in a newline).
func (c Checkpoint) Text() (string, error) {
	if !ValidOrigin(c.Origin) || c.Size > MaxTreeSize {
		return "", ErrMalformedCheckpoint
	}
	var b strings.Builder
	b.WriteString(c.Origin)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatUint(c.Size, 10))
	b.WriteByte('\n')
	b.WriteString(base64.StdEncoding.EncodeToString(c.Root[:]))
	b.WriteByte('\n')
	for _, e := range c.Extensions {
		if e == "" || !utf8.ValidString(e) || strings.ContainsFunc(e, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return "", ErrMalformedCheckpoint
		}
		b.WriteString(e)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// ParseCheckpoint parses checkpoint note text (without signatures). It is strict: canonical decimal size, a
// 32-byte standard-base64 root, no empty lines.
func ParseCheckpoint(text string) (Checkpoint, error) {
	var c Checkpoint
	if len(text) > MaxNoteBytes || !strings.HasSuffix(text, "\n") || !utf8.ValidString(text) {
		return c, ErrMalformedCheckpoint
	}
	for _, r := range text {
		if (r < 0x20 && r != '\n') || r == 0x7f {
			return c, ErrMalformedCheckpoint
		}
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) < 3 {
		return c, ErrMalformedCheckpoint
	}
	if !ValidOrigin(lines[0]) {
		return c, ErrMalformedCheckpoint
	}
	c.Origin = lines[0]
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || strconv.FormatUint(size, 10) != lines[1] || size > MaxTreeSize {
		return Checkpoint{}, ErrMalformedCheckpoint
	}
	c.Size = size
	root, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(root) != HashSize || base64.StdEncoding.EncodeToString(root) != lines[2] {
		return Checkpoint{}, ErrMalformedCheckpoint
	}
	copy(c.Root[:], root)
	for _, e := range lines[3:] {
		if e == "" {
			return Checkpoint{}, ErrMalformedCheckpoint
		}
		c.Extensions = append(c.Extensions, e)
	}
	return c, nil
}

// SignFunc signs a message with pure Ed25519 (KeyWrapper.Sign of a log-sign key).
type SignFunc func(message []byte) ([]byte, error)

type signer struct {
	name string
	hash uint32
	sign SignFunc
}

func (s signer) Name() string                    { return s.name }
func (s signer) KeyHash() uint32                 { return s.hash }
func (s signer) Sign(msg []byte) ([]byte, error) { return s.sign(msg) }

// NewSigner returns a note signer for the log origin name whose Ed25519 public key is pub and whose signatures
// come from sign. The key never passes through this package.
func NewSigner(name string, pub ed25519.PublicKey, sign SignFunc) (note.Signer, error) {
	v, err := KeyVerifier(name, pub)
	if err != nil {
		return nil, err
	}
	if sign == nil {
		return nil, errors.New("tlog: nil sign function")
	}
	return signer{name: name, hash: v.KeyHash(), sign: sign}, nil
}

// VerifierKey returns the C2SP vkey "<name>+<key hash>+<base64(0x01 ‖ pub)>" of an Ed25519 log key.
func VerifierKey(name string, pub ed25519.PublicKey) (string, error) {
	if !ValidOrigin(name) || len(pub) != ed25519.PublicKeySize {
		return "", errors.New("tlog: invalid log key name or public key")
	}
	return note.NewEd25519VerifierKey(name, pub)
}

// KeyVerifier returns the note verifier of an Ed25519 log key.
func KeyVerifier(name string, pub ed25519.PublicKey) (note.Verifier, error) {
	vkey, err := VerifierKey(name, pub)
	if err != nil {
		return nil, err
	}
	return note.NewVerifier(vkey)
}

// KeyVerifiers returns the verifiers of a log's keys (every version, including retired ones: old checkpoints stay
// verifiable). Duplicate keys are dropped.
func KeyVerifiers(name string, pubs ...ed25519.PublicKey) (note.Verifiers, error) {
	var list []note.Verifier
	seen := map[string]bool{}
	for _, p := range pubs {
		if seen[string(p)] {
			continue
		}
		seen[string(p)] = true
		v, err := KeyVerifier(name, p)
		if err != nil {
			return nil, err
		}
		list = append(list, v)
	}
	return note.VerifierList(list...), nil
}

// Sign returns the signed note of a checkpoint, signed by every signer (two during a log key rotation: the active
// and the staged key).
func Sign(c Checkpoint, signers ...note.Signer) (string, error) {
	if len(signers) == 0 {
		return "", errors.New("tlog: no signer")
	}
	for _, s := range signers {
		if s.Name() != c.Origin {
			return "", ErrCheckpointOrigin
		}
	}
	text, err := c.Text()
	if err != nil {
		return "", err
	}
	b, err := note.Sign(&note.Note{Text: text}, signers...)
	if err != nil {
		return "", fmt.Errorf("tlog: sign checkpoint: %w", err)
	}
	return string(b), nil
}

// Opened is a checkpoint whose note verified.
type Opened struct {
	Checkpoint
	// Signers are the key hashes of the known log keys that signed it.
	Signers []uint32
	// Other are the signature lines of keys the verifier doesn't know (cosignatures, unknown keys), verbatim.
	Other []string
}

// Open verifies a signed checkpoint note for origin against the log's keys. At least one known key must have
// signed; a signature by a known key that doesn't verify fails the whole note.
func Open(signed, origin string, keys note.Verifiers) (Opened, error) {
	var o Opened
	if len(signed) > MaxNoteBytes {
		return o, ErrMalformedCheckpoint
	}
	n, err := note.Open([]byte(signed), keys)
	if err != nil {
		var unverified *note.UnverifiedNoteError
		if errors.As(err, &unverified) {
			return o, ErrCheckpointSignature
		}
		var invalid *note.InvalidSignatureError
		if errors.As(err, &invalid) {
			return o, fmt.Errorf("%w: a log key signature is invalid", ErrCheckpointSignature)
		}
		return o, ErrMalformedCheckpoint
	}
	c, err := ParseCheckpoint(n.Text)
	if err != nil {
		return o, err
	}
	if c.Origin != origin {
		return o, ErrCheckpointOrigin
	}
	for _, s := range n.Sigs {
		if s.Name != origin {
			return o, ErrCheckpointOrigin
		}
		o.Signers = append(o.Signers, s.Hash)
	}
	for _, s := range n.UnverifiedSigs {
		o.Other = append(o.Other, "— "+s.Name+" "+s.Base64)
	}
	o.Checkpoint = c
	return o, nil
}
