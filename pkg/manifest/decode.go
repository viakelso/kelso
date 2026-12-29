package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxManifestBytes bounds the size of a manifest document.
const MaxManifestBytes = 1 << 20

// ErrInvalidManifest is wrapped by Decode refusals.
var ErrInvalidManifest = errors.New("manifest: invalid manifest")

// Decode decodes a manifest from its canonical JSON (api/manifests/<id>/v<major>.json, or a manifest installed at
// the broker). Unknown fields, trailing data and documents over MaxManifestBytes are refused. Decode checks the
// shape only; Lint checks the content, and NewRouter refuses route templates it can't compile.
func Decode(b []byte) (Manifest, error) {
	if len(b) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("%w: larger than %d bytes", ErrInvalidManifest, MaxManifestBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %w", ErrInvalidManifest, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Manifest{}, fmt.Errorf("%w: trailing data", ErrInvalidManifest)
	}
	return m, nil
}
