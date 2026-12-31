package pipeline_test

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/policy"
)

// A write on a connection whose broker ceiling is read-only is refused by the hard invariant, whatever the policy
// says, before anything reaches the broker; reads on it still run.
func TestWriteOnAReadConnectionIsRefusedBeforeSending(t *testing.T) {
	w := newWorldWith(t, func(c *catalog.Connection) { c.Ref.Access = "read" })
	doc, err := policy.ParseDocument([]byte("version: 1\nconnections:\n  " + string(w.conn.Ref.ID) + ": { shortcut: trusted-writes }\n" +
		"rules: [{id: everything, match: {}, outcome: allow}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Compile(doc)
	if err != nil {
		t.Fatal(err)
	}
	src := policy.NewStaticSource()
	src.Set(w.wsp, p)
	eng := policy.NewEngine(src)
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		return eng.Decide(context.Background(), d, dc)
	}

	_, err = w.call("github.issue.comment.create", map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "hi"})
	var ke *kelso.Error
	if !errors.As(err, &ke) || (ke.Code != problem.FloorDenied && ke.Code != problem.PolicyDenied) {
		t.Fatalf("write on a read connection: %v", err)
	}
	if ke.Rule != "hard.access_read" {
		t.Fatalf("deciding rule %q", ke.Rule)
	}
	if n := len(w.router.Requests); n != 0 {
		t.Fatalf("%d requests reached the broker", n)
	}
	if _, err := w.call("github.repo.get", repoIn); err != nil {
		t.Fatalf("read on a read connection: %v", err)
	}
}
