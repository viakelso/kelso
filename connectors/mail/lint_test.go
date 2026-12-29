package mail_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/pkg/manifest"
)

func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(mail.ID, mail.Major)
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

// TestLint runs pkg/manifest's full lint, the conformance kit's manifest lint and the kit's check of the Go side
// against the manifest.
func TestLint(t *testing.T) {
	m := loadManifest(t)
	for _, f := range manifest.Lint(m) {
		t.Error(f.String())
	}
	for _, p := range conformance.LintManifest(m) {
		t.Error(p)
	}
	for _, p := range kit.CheckConnector(mail.Connector(), m) {
		t.Error(p)
	}
}
