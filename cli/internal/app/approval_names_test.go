package app

import (
	"strings"
	"testing"
)

// A person can recognise the requester in both CLI views, and still compare its stable ids.
func TestApprovalRequesterNames(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.tty = true
	const id = "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	a := approval(id, "Comment on an issue")
	a.Requester.Leaf, a.Requester.Root = "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa", "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	leaf, root := `laptop\u{202E}`, "Ann"
	a.Requester.LeafName, a.Requester.RootName = &leaf, &root
	h.g.Approvals[id] = a
	for _, args := range [][]string{{"approvals", "list"}, {"approvals", "show", id}} {
		r := h.run(args...)
		if r.code != 0 || !strings.Contains(r.out, leaf) || !strings.Contains(r.out, root) {
			t.Fatalf("%v: %d %s", args, r.code, r.out)
		}
		if args[1] == "show" && (strings.Index(r.out, leaf) > strings.Index(r.out, a.Requester.Leaf) || !strings.Contains(r.out, a.Requester.Root)) {
			t.Fatalf("names must lead, with ids retained: %s", r.out)
		}
	}
	a.Requester.LeafName, a.Requester.RootName = nil, nil
	if r := h.run("approvals", "list"); r.code != 0 || !strings.Contains(r.out, a.Requester.Leaf) || !strings.Contains(r.out, a.Requester.Root) {
		t.Fatalf("unnamed requester: %d %s", r.code, r.out)
	}
}
