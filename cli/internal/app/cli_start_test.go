package app

import (
	"strings"
	"testing"
)

func TestHelpStartsWithTheConnectWorkflow(t *testing.T) {
	h := newHarness(t)
	r := h.run("--help")
	start, commands := strings.Index(r.out, "Start:"), strings.Index(r.out, "Commands:")
	if r.code != 0 || start < 0 || commands <= start {
		t.Fatal("help must lead with the first-run path before the command list")
	}
	beginning := r.out[start:commands]
	for _, want := range []string{"Connect a CLI or agent", "installer", "kelso connections list", "kelso agent token --help"} {
		if !strings.Contains(beginning, want) {
			t.Errorf("the first-run path lacks %q", want)
		}
	}
}

func TestFirstLoginSaysWhereItsAddressAndIdentityComeFrom(t *testing.T) {
	h := newHarness(t)
	r := h.run("login")
	if r.code != 2 {
		t.Fatalf("first login without an address: exit %d", r.code)
	}
	for _, want := range []string{"Connect a CLI or agent", "installer", "login line"} {
		if !strings.Contains(r.err, want) {
			t.Errorf("first-login guidance lacks %q", want)
		}
	}
}

func TestCallHelpExplainsReturnedServiceMarkers(t *testing.T) {
	h := newHarness(t)
	r := h.run("call", "--help")
	if r.code != 0 {
		t.Fatalf("call help: exit %d", r.code)
	}
	for _, want := range []string{"⟦untrusted:", "service content", "your own comment"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("call help lacks %q", want)
		}
	}
}
