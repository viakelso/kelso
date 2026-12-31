package brokerlocal

import (
	"crypto/sha256"
	"strings"

	"viakelso.com/kelso/pkg/grant"
)

// This file is a public contract (docs/design/36-contracts.md): the source record of
// api/cddl/source.cddl and its shape checks. What the broker checks beyond the shape (the connection exists, its
// ceiling allows the kind's read op for the root, the kind is in the connection's manifest, the cadence and cap fit
// the poll spec and the latency classes) is the watch executor's (broker/internal/watch), which has the manifest and
// the ceiling at hand.

// KindSource is the ObjectDigest and change-log kind of a source record.
const KindSource = "source"

// Code returned for a SOURCE proposal by a broker that doesn't speak the watch protocol (the default hook).
const CodeUnsupported = "unsupported"

// Bounds of a source record (23 Source records, Latency classes and caps).
const (
	MaxSourceArgsBytes = 4 << 10 // canonical arguments, dCBOR
	MinSourceCapS      = 30      // the tightest latency class (chat)
	MaxSourceCapS      = 900     // the loosest (document)
	MinSourceCadenceS  = 1       // a poll spec's own min_s is the real floor; this only refuses zero
	// MaxSourceLifetime is the longest a source lives without renewal: the broker clamps exp (from a proposal or a
	// SourceRenew) to at most this many seconds after it receives it.
	MaxSourceLifetime = 24 * 60 * 60
)

// SourceRecord is a source: what the broker polls for watches (api/cddl/source.cddl, 23 Source records). One per
// (connection, kind, canonical arguments, root, consumer, use).
type SourceRecord struct {
	V       uint    `cbor:"v"`
	ID      string  `cbor:"id"`   // "src_…", chosen by the gateway
	Con     string  `cbor:"con"`  // "con_…"
	Kind    string  `cbor:"kind"` // a watch kind of the connection's manifest, "gitlab.issue.changed"
	Args    []byte  `cbor:"args"` // dCBOR of the canonical arguments (a map)
	Cadence Cadence `cbor:"cadence"`
	CapS    uint32  `cbor:"cap_s"` // latency cap in seconds: no poll interval is longer
	Root    string  `cbor:"root"`  // the one chain root, "usr_…", "agt_…" or "app_…"
	Exp     uint64  `cbor:"exp"`   // unix seconds; 0 in a SOURCE proposal removes the source
	// Consumer is the id of the app whose watches it feeds, "" for those of the workspace's people and their programs (40 The
	// consumer). Sent only to brokers whose Hello.consumer_protocol is grant.ConsumerProtocol.
	Consumer string `cbor:"csm,omitempty"`
	// WithoutAgent says that no AI agent or model is behind the watches it feeds (05 The use of a caller). Without it its reads
	// count as an agent's. Sent only to brokers whose Hello.consumer_protocol is grant.SourceUseProtocol.
	WithoutAgent bool `cbor:"wag,omitempty"`
}

// Use is what the source's requests are for, as a grant says it (grant.Action.Use).
func (s SourceRecord) Use() string {
	if s.WithoutAgent {
		return grant.UseWithoutAgent
	}
	return grant.UseAgent
}

// For is whom the source's requests and events are for, as a grant names them (grant.Action.Consumer).
func (s SourceRecord) For() string {
	if s.Consumer == "" {
		return grant.ConsumerPrograms
	}
	return s.Consumer
}

// Cadence bounds a source's poll interval: MinS ≤ interval ≤ MaxS ≤ CapS.
type Cadence struct {
	MinS uint32 `cbor:"min_s"`
	MaxS uint32 `cbor:"max_s"`
}

// Removal reports whether the record is a removal (exp 0) rather than a creation.
func (s SourceRecord) Removal() bool { return s.Exp == 0 }

// SourceKey is the identity of a source apart from its id: equal keys must not get two sources at one broker. The
// arguments are compared by their SHA-256 (their encoding is deterministic).
type SourceKey struct {
	Con, Kind, Root, Consumer string
	WithoutAgent              bool
	ArgsHash                  [32]byte
}

// Key returns the source's key.
func (s SourceRecord) Key() SourceKey {
	return SourceKey{Con: s.Con, Kind: s.Kind, Root: s.Root, Consumer: s.Consumer, WithoutAgent: s.WithoutAgent, ArgsHash: sha256.Sum256(s.Args)}
}

// ValidWatchKind reports whether s has the shape of a watch kind: an op-id-like name of at least three segments
// whose first is the connector ("gitlab.issue.changed").
func ValidWatchKind(s string) bool {
	return ValidOpID(s) && strings.Count(s, ".") >= 2
}

// ValidateSource checks a source record's shape. A removal (exp 0) needs only v, id and con; the broker matches it
// to the stored record by id.
func ValidateSource(s SourceRecord) error {
	switch {
	case s.V != Version:
		return invalid("v", "must be %d", Version)
	case !validID(s.ID, "src_"):
		return invalid("id", "not a source id")
	case !validID(s.Con, "con_"):
		return invalid("con", "not a connection id")
	}
	if s.Removal() {
		return nil
	}
	switch {
	case !ValidWatchKind(s.Kind):
		return invalid("kind", "not a watch kind")
	case len(s.Args) == 0 || len(s.Args) > MaxSourceArgsBytes:
		return invalid("args", "must be 1..%d bytes", MaxSourceArgsBytes)
	case s.Args[0]&0xe0 != 0xa0: // CBOR major type 5: a map
		return invalid("args", "must be a CBOR map")
	case s.CapS < MinSourceCapS || s.CapS > MaxSourceCapS:
		return invalid("cap_s", "must be %d..%d", MinSourceCapS, MaxSourceCapS)
	case s.Cadence.MinS < MinSourceCadenceS || s.Cadence.MinS > s.Cadence.MaxS:
		return invalid("cadence", "min_s must be at least %d and at most max_s", MinSourceCadenceS)
	case s.Cadence.MaxS > s.CapS:
		return invalid("cadence.max_s", "must not exceed cap_s")
	case !validRoot(s.Root):
		return invalid("root", "must be the id of a user, an agent or an app")
	case s.Consumer != "" && !validID(s.Consumer, "app_"):
		return invalid("csm", "must be an app id")
	}
	return nil
}

// DecodeSource decodes and validates a source record from ChangeProposal.object or the broker's store. It refuses
// anything but the one deterministic encoding, as DecodeRecord does.
func DecodeSource(b []byte) (SourceRecord, error) {
	var s SourceRecord
	if err := decodeStrict(b, &s); err != nil {
		return SourceRecord{}, err
	}
	if err := ValidateSource(s); err != nil {
		return SourceRecord{}, err
	}
	return s, nil
}

// SourceDigest returns the digest of a source record for the state digest (kind "source"). It hashes the record
// with exp set to 0: exp changes on every hourly SourceRenew and the broker clamps it against its own clock, so the
// gateway could not predict it. The digest covers what the gateway proposed; renewals change no digest and log no
// change (the broker persists them with SourceStore.RenewSource).
func SourceDigest(s SourceRecord) (ObjectDigest, error) {
	s.Exp = 0
	b, err := Marshal(s)
	if err != nil {
		return ObjectDigest{}, err
	}
	return ObjectDigest{Kind: KindSource, ID: s.ID, SHA256: sha256.Sum256(b)}, nil
}

// ClampSourceExp returns exp clamped to at most MaxSourceLifetime seconds after now (unix seconds). Brokers apply
// it to a SOURCE proposal's exp and to every SourceRenew.
func ClampSourceExp(exp, now uint64) uint64 {
	return min(exp, now+MaxSourceLifetime)
}
