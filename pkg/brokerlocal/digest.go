package brokerlocal

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"slices"
)

// Object kinds of ObjectDigest and ChangeLogEntry.
const (
	KindConnection = "connection"
	KindSettings   = "settings"
	KindCredential = "credential"
)

// SettingsID is the id of the broker settings object in digests and the change log.
const SettingsID = "settings"

// ObjectDigest is the digest of one broker-local object (tunnel.proto ObjectDigest): SHA-256 of its deterministic
// CBOR encoding.
type ObjectDigest struct {
	Kind   string // KindConnection or KindSettings
	ID     string // connection id, or SettingsID
	SHA256 [32]byte
}

// RecordDigest returns the digest of a connection record.
func RecordDigest(r ConnectionRecord) (ObjectDigest, error) {
	b, err := Marshal(r)
	if err != nil {
		return ObjectDigest{}, err
	}
	return ObjectDigest{Kind: KindConnection, ID: r.ID, SHA256: sha256.Sum256(b)}, nil
}

// SettingsDigest returns the digest of the broker settings.
func SettingsDigest(s BrokerSettings) (ObjectDigest, error) {
	b, err := Marshal(s)
	if err != nil {
		return ObjectDigest{}, err
	}
	return ObjectDigest{Kind: KindSettings, ID: SettingsID, SHA256: sha256.Sum256(b)}, nil
}

// ManifestDigest is one manifest the broker enforces (tunnel.proto ManifestRef).
type ManifestDigest struct {
	ID      string // connector id
	Version string // manifest semver
	Digest  [32]byte
}

// ErrDuplicateObject is returned by StateDigest when two objects share kind and id.
var ErrDuplicateObject = errors.New("brokerlocal: duplicate object in state digest")

// StateDigest computes the broker's state_digest (06 Change proposals):
//
//	SHA-256( dCBOR([* [kind, id, sha256]])  ‖  manifest digests  ‖  trust-bundle hash )
//
// Objects are sorted by (kind, id); duplicates are an error. Manifest digests are the raw 32-byte digests sorted
// by (id, version, digest), each appended as is. The inputs are not modified.
func StateDigest(objects []ObjectDigest, manifests []ManifestDigest, trustBundle [32]byte) ([32]byte, error) {
	objs := slices.Clone(objects)
	slices.SortFunc(objs, func(a, b ObjectDigest) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID))
	})
	arr := make([][]any, 0, len(objs))
	for i, o := range objs {
		if i > 0 && objs[i-1].Kind == o.Kind && objs[i-1].ID == o.ID {
			return [32]byte{}, ErrDuplicateObject
		}
		arr = append(arr, []any{o.Kind, o.ID, o.SHA256[:]})
	}
	head, err := Marshal(arr)
	if err != nil {
		return [32]byte{}, err
	}
	ms := slices.Clone(manifests)
	slices.SortFunc(ms, func(a, b ManifestDigest) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Version, b.Version), slices.Compare(a.Digest[:], b.Digest[:]))
	})
	h := sha256.New()
	h.Write(head)
	for _, m := range ms {
		h.Write(m.Digest[:])
	}
	h.Write(trustBundle[:])
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}
