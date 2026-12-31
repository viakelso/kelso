package mail_test

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// TestCompatWithPrevious: this major's manifest is a compatible successor (manifest.CompatFindings) of version 1.8.0
// (testdata/compat/v1.8.0.json).
// 1.12.0: seven changes to messages and drafts no longer cover the read of what they change, within major 1 (kelso is
// pre-release). Any further incompatible change is a new finding.
func TestCompatWithPrevious(t *testing.T) {
	decode := func(b []byte) manifest.Manifest {
		t.Helper()
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		var m manifest.Manifest
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	b, err := os.ReadFile("testdata/compat/v1.8.0.json")
	if err != nil {
		t.Fatal(err)
	}
	mf, err := manifests.Get("mail", 1)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, f := range manifest.CompatFindings(decode(b), decode(mf.JSON)) {
		codes = append(codes, f.Code)
		t.Log(f)
	}
	if want := slices.Repeat([]string{"compat_op_covers"}, 7); !slices.Equal(codes, want) {
		t.Errorf("compat findings %v, want %v", codes, want)
	}
}
