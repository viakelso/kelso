// Package manifests embeds the first-party connector manifests (09 Manifest, 06 Manifest versions).
//
// Sources are api/manifests/<id>/v<major>.yaml, owned per file by the connector blocks. `make generate` writes the
// canonical JSON next to each (v<major>.json), and only the JSON is embedded, so this package imports nothing but
// the standard library and the broker may import it (17 Module boundaries). Decode with pkg/manifest types.
//
// The package and its API are a public contract (docs/design/36-contracts.md, How a contract may change).
package manifests

import (
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
)

//go:embed */v*.json
var files embed.FS

// Manifest is one embedded manifest in canonical JSON.
type Manifest struct {
	ID     string   // connector id
	Major  int      // major version
	JSON   []byte   // canonical JSON bytes; what the broker enforces
	Digest [32]byte // SHA-256 of JSON (ManifestRef.digest)
}

// All returns every embedded manifest, sorted by id and major.
func All() []Manifest {
	var out []Manifest
	_ = fs.WalkDir(files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Ext(p) != ".json" {
			return err
		}
		id, file := path.Split(p)
		major, convErr := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(file, "v"), ".json"))
		if convErr != nil {
			return nil
		}
		b, readErr := files.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		out = append(out, Manifest{ID: strings.TrimSuffix(id, "/"), Major: major, JSON: b, Digest: sha256.Sum256(b)})
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Major < out[j].Major
	})
	return out
}

// Get returns the manifest for a connector id and major version.
func Get(id string, major int) (Manifest, error) {
	for _, m := range All() {
		if m.ID == id && m.Major == major {
			return m, nil
		}
	}
	return Manifest{}, fmt.Errorf("manifests: %s v%d not found", id, major)
}

// Schema is the JSON Schema (draft 2020-12) every manifest validates against (manifest.schema.json).
//
//go:embed manifest.schema.json
var Schema []byte

//go:embed */messages/*.json
var messageFiles embed.FS

// Messages returns a connector's message catalogs (api/manifests/<id>/messages/<locale>.json: each op's label and
// description for people, 09 Labels for people), keyed by locale, as the bytes of each file. A connector without
// catalogs has none (an empty map). Decode and check them with pkg/manifest (DecodeMessages, LintMessages).
func Messages(id string) (map[string][]byte, error) {
	out := map[string][]byte{}
	entries, err := fs.ReadDir(messageFiles, path.Join(id, "messages"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return out, nil
		}
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".json" {
			continue
		}
		b, err := messageFiles.ReadFile(path.Join(id, "messages", e.Name()))
		if err != nil {
			return nil, err
		}
		out[strings.TrimSuffix(e.Name(), ".json")] = b
	}
	return out, nil
}
