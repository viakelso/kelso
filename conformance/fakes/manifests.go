package fakes

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"

	"viakelso.com/kelso/pkg/manifest"
)

// Test manifests for the fakes. They follow the manifest schema and point every oauth2 variant at
// the generic authorization server (HostOAuth). They are not the first-party manifests in api/manifests.
//
//go:embed manifests/*.json
var manifestFiles embed.FS

// ManifestIDs are the connector ids with a test manifest.
var ManifestIDs = []string{ServiceGitHub, ServiceSlack, ServiceGoogle, ServiceLinear}

// ManifestJSON returns the canonical JSON of a test manifest.
func ManifestJSON(id string) ([]byte, error) {
	return manifestFiles.ReadFile("manifests/" + id + ".json")
}

// Manifest decodes a test manifest (unknown fields are an error).
func Manifest(id string) (manifest.Manifest, error) {
	b, err := ManifestJSON(id)
	if err != nil {
		return manifest.Manifest{}, fmt.Errorf("fakes: no test manifest %q: %w", id, err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m manifest.Manifest
	if err := dec.Decode(&m); err != nil {
		return manifest.Manifest{}, fmt.Errorf("fakes: decode test manifest %q: %w", id, err)
	}
	return m, nil
}

// FieldMap returns the field map of an op in a test manifest, e.g. FieldMap("google", "google.message.get").
func FieldMap(connector, op string) (manifest.ContentMap, error) {
	m, err := Manifest(connector)
	if err != nil {
		return manifest.ContentMap{}, err
	}
	for _, o := range m.Ops {
		if o.ID == op && o.Content != nil {
			return *o.Content, nil
		}
	}
	return manifest.ContentMap{}, fmt.Errorf("fakes: op %q of %q has no field map", op, connector)
}
