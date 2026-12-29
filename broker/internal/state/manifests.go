package state

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"slices"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// Manifest is one connector manifest the broker enforces, compiled.
type Manifest struct {
	Manifest manifest.Manifest
	Router   *manifest.Router
	Major    uint
	Digest   [32]byte // SHA-256 of the canonical JSON (ManifestRef.digest)
}

// Ref returns the manifest's entry for Hello.manifests and the state digest.
func (m *Manifest) Ref() brokerlocal.ManifestDigest {
	return brokerlocal.ManifestDigest{ID: m.Manifest.ID, Version: m.Manifest.Version, Digest: m.Digest}
}

// ManifestSource is a manifest in canonical JSON, as embedded in the binary (api/manifests) or installed locally.
type ManifestSource struct {
	JSON []byte
}

// Manifests is the set of manifests a broker enforces, by connector id and major. Connection records pin the
// connector and major, never the minor: the broker checks routes against its newest manifest of that major (06
// Manifest versions). It is immutable and safe for concurrent use.
type Manifests struct {
	byKey map[manifestKey]*Manifest
}

type manifestKey struct {
	id    string
	major uint
}

// NewManifests decodes and compiles manifests. Two manifests of one connector and major are an error: a broker
// carries the newest of each major only.
func NewManifests(src []ManifestSource) (*Manifests, error) {
	ms := &Manifests{byKey: make(map[manifestKey]*Manifest, len(src))}
	for i, s := range src {
		m, err := manifest.Decode(s.JSON)
		if err != nil {
			return nil, fmt.Errorf("state: manifest %d: %w", i, err)
		}
		v, err := manifest.ParseSemver(m.Version)
		if err != nil {
			return nil, fmt.Errorf("state: manifest %q: %w", m.ID, err)
		}
		r, err := manifest.NewRouter(m)
		if err != nil {
			return nil, fmt.Errorf("state: manifest %q: %w", m.ID, err)
		}
		k := manifestKey{id: m.ID, major: uint(max(v.Major, 0))}
		if _, dup := ms.byKey[k]; dup {
			return nil, fmt.Errorf("state: two manifests for %q major %d", m.ID, k.major)
		}
		ms.byKey[k] = &Manifest{Manifest: m, Router: r, Major: k.major, Digest: sha256.Sum256(s.JSON)}
	}
	return ms, nil
}

// EmbeddedManifests returns the first-party manifests compiled into the broker binary (api/manifests). Placeholder
// manifests without ops are skipped: a connector with nothing to call is not one the broker can enforce.
func EmbeddedManifests() (*Manifests, error) {
	var src []ManifestSource
	for _, m := range manifests.All() {
		dm, err := manifest.Decode(m.JSON)
		if err != nil {
			return nil, fmt.Errorf("state: embedded manifest %q: %w", m.ID, err)
		}
		if len(dm.Ops) == 0 {
			continue
		}
		src = append(src, ManifestSource{JSON: m.JSON})
	}
	return NewManifests(src)
}

// Get returns the manifest for a connector and major.
func (ms *Manifests) Get(connector string, major uint) (*Manifest, bool) {
	if ms == nil {
		return nil, false
	}
	m, ok := ms.byKey[manifestKey{id: connector, major: major}]
	return m, ok
}

// All returns every manifest, sorted by connector id and major.
func (ms *Manifests) All() []*Manifest {
	if ms == nil {
		return nil
	}
	out := make([]*Manifest, 0, len(ms.byKey))
	for _, m := range ms.byKey {
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b *Manifest) int {
		return cmp.Or(cmp.Compare(a.Manifest.ID, b.Manifest.ID), cmp.Compare(a.Major, b.Major))
	})
	return out
}

// Digests returns the manifest digests for the state digest and Hello.
func (ms *Manifests) Digests() []brokerlocal.ManifestDigest {
	all := ms.All()
	out := make([]brokerlocal.ManifestDigest, 0, len(all))
	for _, m := range all {
		out = append(out, m.Ref())
	}
	return out
}
