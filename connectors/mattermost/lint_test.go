package mattermost_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/pkg/manifest"
)

// loadManifest decodes the first-party manifest the gateway and the broker load (unknown fields are an error).
func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(mattermost.ID, mattermost.Major)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(mf.JSON))
	dec.DisallowUnknownFields()
	var m manifest.Manifest
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestLint runs pkg/manifest's full lint (the broker's and `kelso connector lint`'s rules, streams included), the
// conformance kit's manifest lint and the kit's check of the Go side against the manifest.
func TestLint(t *testing.T) {
	m := loadManifest(t)
	for _, f := range manifest.Lint(m) {
		t.Error(f.String())
	}
	for _, p := range conformance.LintManifest(m) {
		t.Error(p)
	}
	for _, p := range kit.CheckConnector(mattermost.Connector(), m) {
		t.Error(p)
	}
}
