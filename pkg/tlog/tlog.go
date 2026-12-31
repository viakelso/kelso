// Package tlog holds the open, offline-verifiable parts of kelso's per-workspace audit log (12 Audit log, ADR-0013):
// salted entry commitments, the hash chain, the RFC 6962 Merkle tree, C2SP tlog-checkpoint signed notes, inclusion
// and consistency proofs, the export format and its verifier, and reconciliation with broker receipts.
//
// The gateway writes the log (gateway/internal/audit); this package is what anyone verifies it with — the gateway's
// own Verify, `kelso audit verify` over an export, witnesses and auditors. It has no database, network or key
// material: signing goes through a [note.Signer] the caller provides (the gateway's adapts KeyWrapper.Sign).
//
// The hashes, for an entry with sequence number seq (1-based; leaf index seq-1):
//
//	commit(seq) = SHA-256(salt ‖ JCS(entry))                      salt: 16 random bytes per entry
//	chain(seq)  = SHA-256("kelso-chain-v1" ‖ chain(seq-1) ‖ commit(seq)),   chain(0) = 32 zero bytes
//	leaf(seq)   = SHA-256(0x00 ‖ commit(seq))                     an RFC 6962 leaf over the commitment
//
// A checkpoint of size n signs the RFC 6962 root over leaf(1)…leaf(n). Erasure and pruning drop an entry's body
// and salt but keep commit, leaf and chain, so the chain and every checkpoint still verify.
//
// Nothing in this package panics on untrusted input, and its errors never quote entry bodies.
package tlog

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"

	"viakelso.com/kelso/pkg/grant/jcs"
)

// HashSize is the size of every hash in the log.
const HashSize = sha256.Size

// SaltSize is the size of an entry's random salt.
const SaltSize = 16

// ChainTag separates the chain hash from every other SHA-256 use.
const ChainTag = "kelso-chain-v1"

// MaxEntryBytes caps the canonical JSON of one entry. Entries hold ids, summaries and hashes, never content
// bodies (12 What is logged). The largest is an approval's decision, whose evidence holds every statement of a batch.
// The content of an entry of version 2 has a limit of its own (MaxContentBytes).
const MaxEntryBytes = 64 << 10

// Hash is a SHA-256 value.
type Hash = [HashSize]byte

// Genesis is chain(0), the chain value before the first entry.
var Genesis Hash

// Errors.
var (
	ErrEntryTooLarge = errors.New("tlog: entry is larger than MaxEntryBytes")
	ErrBadSalt       = errors.New("tlog: salt must be 16 bytes")
	ErrBadHash       = errors.New("tlog: hash must be 32 bytes")
)

// Canonical returns the JCS (RFC 8785) form of an entry. It fails for invalid JSON, duplicate keys, numbers JCS
// can't represent, and entries over MaxEntryBytes. The error doesn't quote the entry.
func Canonical(entry []byte) ([]byte, error) { return canonical(entry, MaxEntryBytes) }

func canonical(entry []byte, limit int) ([]byte, error) {
	if len(entry) > 4*limit {
		return nil, ErrEntryTooLarge
	}
	c, err := jcs.Canonicalize(entry)
	if err != nil {
		return nil, fmt.Errorf("tlog: entry is not canonicalisable JSON: %w", err)
	}
	if len(c) > limit {
		return nil, ErrEntryTooLarge
	}
	return c, nil
}

// Commit returns SHA-256(salt ‖ JCS(entry)).
func Commit(salt, entry []byte) (Hash, error) {
	if len(salt) != SaltSize {
		return Hash{}, ErrBadSalt
	}
	c, err := Canonical(entry)
	if err != nil {
		return Hash{}, err
	}
	h := sha256.New()
	h.Write(salt)
	h.Write(c)
	var out Hash
	h.Sum(out[:0])
	return out, nil
}

// Leaf returns the RFC 6962 leaf hash SHA-256(0x00 ‖ commit).
func Leaf(commit Hash) Hash {
	var b [1 + HashSize]byte
	copy(b[1:], commit[:])
	return sha256.Sum256(b[:])
}

// Chain returns chain(seq) from chain(seq-1) and commit(seq).
func Chain(prev, commit Hash) Hash {
	h := sha256.New()
	h.Write([]byte(ChainTag))
	h.Write(prev[:])
	h.Write(commit[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

// HashFrom converts a 32-byte slice to a Hash.
func HashFrom(b []byte) (Hash, error) {
	var h Hash
	if len(b) != HashSize {
		return h, ErrBadHash
	}
	copy(h[:], b)
	return h, nil
}

// Equal compares two hashes in constant time.
func Equal(a, b Hash) bool { return subtle.ConstantTimeCompare(a[:], b[:]) == 1 }

// EntryField reads one top-level string member of an entry (for example "kind", or "tenant", the member that holds
// the workspace's id until the entry format is versioned); "" when absent or not a string. It is for checks, not for
// display.
func EntryField(entry []byte, name string) string {
	var m map[string]json.RawMessage
	d := json.NewDecoder(bytes.NewReader(entry))
	if d.Decode(&m) != nil {
		return ""
	}
	var s string
	if raw, ok := m[name]; !ok || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}
