package github_test

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/connectors/github"
)

// TestTrust: the trust lookup's input names the item's repository and the author in lower case, and refuses what
// isn't a repository or a login; push is true only for a pushing role the op reported as push.
func TestTrust(t *testing.T) {
	in, ok := github.Trust.Input("Acme/API", " Octo ")
	b, _ := json.Marshal(in)
	if !ok || string(b) != `{"owner":"acme","name":"api","username":"octo"}` {
		t.Fatalf("input %s %v", b, ok)
	}
	for _, c := range [][2]string{{"acme", "octo"}, {"acme/api", ""}, {"acme/api", "a b"}, {"/api", "octo"}, {"acme/..", "octo"}} {
		if _, ok := github.Trust.Input(c[0], c[1]); ok {
			t.Errorf("input %q %q accepted", c[0], c[1])
		}
	}
	for out, want := range map[string]bool{
		`{"role":"write","push":true}`:    true,
		`{"role":"maintain","push":true}`: true,
		`{"role":"admin","push":true}`:    true,
		`{"role":"triage","push":true}`:   false, // a role that can't push, whatever push says
		`{"role":"write","push":false}`:   false,
		`{"role":"read","push":false}`:    false,
		`not json`:                        false,
	} {
		if got := github.Trust.Push(json.RawMessage(out)); got != want {
			t.Errorf("push %s: %v", out, got)
		}
	}
	if github.Connector().Trust == nil || github.Trust.ReadOp != github.CollaboratorPermissionGet.ID {
		t.Fatal("the connector names no trust lookup")
	}
}
