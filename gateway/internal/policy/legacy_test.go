package policy

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// oldVersion is a version stored before the permissions section: its canonical JSON and hash, as the parser of then
// wrote them (testdata).
type oldVersion struct{ Name, Document, Hash string }

func oldVersions(t *testing.T) []oldVersion {
	t.Helper()
	b, err := os.ReadFile("testdata/old-versions.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []oldVersion
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	return vs
}

func (v oldVersion) hash(t *testing.T) [32]byte {
	t.Helper()
	var h [32]byte
	b, err := hex.DecodeString(v.Hash)
	if err != nil || len(b) != 32 {
		t.Fatal("bad hash")
	}
	copy(h[:], b)
	return h
}

// A version stored before the permissions section doesn't load (30 No migration): it has no permissions section, so it
// is refused with an error that says the install predates the permission settings, which denies every call until it is
// redeployed.
func TestOldVersionsRefused(t *testing.T) {
	for _, v := range oldVersions(t) {
		_, err := parseStored([]byte(v.Document), v.hash(t), formatCurrent, loading(func(error) {}))
		if !errors.Is(err, errPredatesPermissions) {
			t.Fatalf("%s: %v", v.Name, err)
		}
	}
}

// A stored version that doesn't read with its hash is refused as corrupt.
func TestStoredHashMismatchRefused(t *testing.T) {
	p := mustPolicy(t, "version: 1\nconnections: { gh: {} }\n")
	c, _ := p.Document().Canonical()
	if got, err := parseStored(c, p.Hash(), formatCurrent, loading(func(error) {})); err != nil || got.Hash() != p.Hash() {
		t.Fatalf("a current version doesn't load: %v", err)
	}
	if _, err := parseStored(c, [32]byte{1}, formatCurrent, loading(func(error) {})); !errors.Is(err, errHashMismatch) ||
		errors.Is(err, errPredatesPermissions) {
		t.Fatalf("mismatch: %v", err)
	}
	tampered := strings.Replace(string(c), `"high_risk":"ask"`, `"high_risk":"allow"`, 1)
	if tampered == string(c) {
		t.Fatalf("nothing tampered: %s", c)
	}
	if _, err := parseStored([]byte(tampered), p.Hash(), formatCurrent, loading(func(error) {})); !errors.Is(err, errHashMismatch) {
		t.Fatalf("a tampered document loaded: %v", err)
	}
}
