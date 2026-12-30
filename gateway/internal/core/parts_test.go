package core_test

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// Nothing taken is nothing to give back, also before anybody took anything, and a give without its take neither panics nor
// makes room that isn't there.
func TestPartsGiveBackOnlyWhatWasTaken(t *testing.T) {
	var p core.Parts
	if !p.Take("wsp_a", 0, 10) {
		t.Fatal("nothing didn't fit")
	}
	p.Give("wsp_a", 0)
	p.Give("wsp_a", 5)
	if !p.Take("wsp_a", 10, 10) || p.Take("wsp_a", 1, 10) {
		t.Fatal("the limit isn't 10")
	}
	if !p.Take("wsp_a", 0, 10) {
		t.Fatal("nothing didn't fit once the limit was reached")
	}
	p.Give("wsp_a", 0)
	p.Give("wsp_b", 5)
	if n := p.Held(); n != 10 {
		t.Fatalf("%d held", n)
	}
	p.Give("wsp_a", 15)
	if n := p.Held(); n != 0 {
		t.Fatalf("%d held after everything was given back", n)
	}
}
