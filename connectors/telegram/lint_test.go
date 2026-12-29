package telegram_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/pkg/manifest"
)

// loadManifest decodes the first-party manifest the gateway and the broker load (unknown fields are an error).
func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(telegram.ID, telegram.Major)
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

// TestLint runs pkg/manifest's full lint (the broker's and `kelso connector lint`'s rules), the conformance kit's
// manifest lint and the kit's check of the Go side against the manifest.
func TestLint(t *testing.T) {
	m := loadManifest(t)
	for _, f := range manifest.Lint(m) {
		t.Error(f.String())
	}
	for _, p := range conformance.LintManifest(m) {
		t.Error(p)
	}
	for _, p := range kit.CheckConnector(telegram.Connector(), m) {
		t.Error(p)
	}
}

// TestWatchSection: the manifest's streams and watches are the section the connector's watch kind was written
// against (testdata/watch_section.json), and the kind is registered.
func TestWatchSection(t *testing.T) {
	m := loadManifest(t)
	b, err := os.ReadFile(filepath.Join("testdata", "watch_section.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Streams []manifest.Stream             `json:"streams"`
		Watches map[string]manifest.WatchSpec `json:"watches"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m.Streams, p.Streams) || !reflect.DeepEqual(m.Watches, p.Watches) {
		t.Errorf("manifest section\n%+v\n%+v\nwant\n%+v\n%+v", m.Streams, m.Watches, p.Streams, p.Watches)
	}
	if !telegram.WatchesEnabled || len(telegram.Connector().Watches) != 2 {
		t.Error("the watch kinds are not registered")
	}
}
