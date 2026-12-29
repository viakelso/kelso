package stack

import (
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
)

func TestSyncBufferKeepsRecentOutputAndEveryMarker(t *testing.T) {
	b := &SyncBuffer{Cap: 1024}
	p := &Proc{Out: b}
	_, _ = b.Write([]byte("start " + raceMarker[:7]))
	_, _ = b.Write([]byte(raceMarker[7:] + " end\n")) // a marker split across writes
	_, _ = b.Write([]byte(canary.Marker + "\n"))
	for range 100 {
		_, _ = b.Write([]byte(strings.Repeat("x", 63) + "\n"))
	}
	got := b.String()
	if len(got) > 1024+len("…") || !strings.HasPrefix(got, "…") || !strings.HasSuffix(got, "x\n") {
		t.Fatalf("kept %d bytes: %q…", len(got), got[:20])
	}
	if strings.Contains(got, raceMarker) || strings.Contains(got, canary.Marker) {
		t.Fatal("the markers should have been dropped from the kept output")
	}
	if !p.Raced() || !p.Leaked() {
		t.Errorf("Raced %v, Leaked %v: markers seen before the output was dropped are still reported", p.Raced(), p.Leaked())
	}
	var clean SyncBuffer
	_, _ = clean.Write([]byte("WARNING: DATA\n"))
	if (&Proc{Out: &clean}).Raced() {
		t.Error("a partial marker is not a race")
	}
}
