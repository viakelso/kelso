package policy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/store"
)

// The activation gate: without one, activation goes ahead; a gate that holds a widening activation returns
// core.HeldError and leaves the active version as it was, and a narrowing one goes ahead.
func TestActivationGate(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	held := &core.Approval{ID: "apr_held"}
	s := NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock, Audit: e.audit, Gate: fakes.ActivationGate{Held: held}})
	for _, src := range []string{srcV1, srcV2, srcV3} {
		if _, err := s.Create(ctx, e.ta, owner, src); err != nil {
			t.Fatal(err)
		}
	}
	var h *core.HeldError
	if _, err := s.Activate(ctx, e.ta, 1, owner, "", true); !errors.As(err, &h) || h.Approval.ID != held.ID {
		t.Fatalf("widening activation: %v", err)
	}
	if _, err := s.Active(ctx, e.ta); err == nil {
		t.Fatal("a held activation changed the active version")
	}
	// Without a gate the same activation goes ahead; then a narrowing one passes the gate.
	if _, err := e.s.Activate(ctx, e.ta, 1, owner, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(ctx, e.ta, 2, owner, "", false); err != nil {
		t.Fatalf("narrowing activation: %v", err)
	}
}

// recordingGate holds every widening activation and records what each Check was asked.
type recordingGate struct {
	held   core.Approval
	checks []core.PolicyChangeClass
	holds  []core.PolicyChangeClass
}

func (g *recordingGate) Check(_ context.Context, q *store.Queries, _ core.Principal, _ core.WorkspaceID, c core.PolicyChangeClass) (bool, error) {
	if q == nil {
		return false, errors.New("no transaction")
	}
	g.checks = append(g.checks, c)
	return c.Widening, nil
}

func (g *recordingGate) Hold(_ context.Context, _ core.Principal, _ core.WorkspaceID, c core.PolicyChangeClass) (core.Approval, error) {
	g.holds = append(g.holds, c)
	return g.held, nil
}

// Every activation asks the gate, a version stored and activated in one step included: a widening permission settings
// change is held like Activate, its version stored but not active, and the gate gets the version and the active
// version's ETag; adding a connection and its default locks pass the gate as they don't widen. A held first activation
// binds NoActiveVersion, which Activate then requires.
func TestEveryActivationAsksTheGate(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	g := &recordingGate{held: core.Approval{ID: "apr_held"}}
	s := NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock, Audit: e.audit, Gate: g})
	if _, err := s.Create(ctx, e.ta, owner, srcV1); err != nil {
		t.Fatal(err)
	}
	var h *core.HeldError
	if _, err := s.Activate(ctx, e.ta, 1, owner, "", true); !errors.As(err, &h) || len(g.holds) != 1 || g.holds[0].ActiveETag != "" {
		t.Fatalf("first activation: %v %+v", err, g.holds)
	}
	if _, err := e.s.Activate(ctx, e.ta, 1, owner, core.NoActiveVersion, true); err != nil {
		t.Fatalf("first activation while none is active: %v", err)
	}
	if _, err := e.s.Activate(ctx, e.ta, 1, owner, core.NoActiveVersion, true); code(err) != problem.Conflict {
		t.Fatalf("NoActiveVersion with an active version: %v", err)
	}

	view, err := s.Permissions(ctx, e.ta, nil, "en")
	if err != nil {
		t.Fatal(err)
	}
	full := json.RawMessage(`{"read":"allow","write":"allow","outward":"allow","high_risk":"allow"}`)
	_, err = s.PutPermissions(ctx, e.ta, owner, full, nil, view.ETag, true, "en")
	if !errors.As(err, &h) || len(g.holds) != 2 {
		t.Fatalf("widening permissions: %v", err)
	}
	c := g.holds[1]
	if !c.Widening || c.Version != 2 || c.ActiveETag != view.ETag {
		t.Fatalf("held permissions change: %+v (active %s)", c, view.ETag)
	}
	if a, _ := s.Active(ctx, e.ta); a.Version != 1 {
		t.Fatalf("a held permissions change activated version %d", a.Version)
	}
	if v, err := s.Get(ctx, e.ta, 2); err != nil || v.Active || !v.Widening {
		t.Fatalf("the held change's version: %+v %v", v, err)
	}
	for _, x := range e.audit.Entries() {
		if x.Event == "permissions.changed" {
			t.Fatalf("a held permissions change was audited as changed: %+v", x.Fields)
		}
	}
	// Approved, the stored version activates against the base it was held on.
	if _, err := e.s.Activate(ctx, e.ta, 2, owner, view.ETag, true); err != nil {
		t.Fatal(err)
	}

	// A new connection under the workspace's settings goes ahead; a looser shortcut is a second version, held, and
	// the connection keeps the workspace's settings meanwhile.
	n, nh := len(g.checks), len(g.holds)
	if _, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("slack-y"), Label: "slack-y", Scope: "shared"}, "", nil, owner); err != nil || len(g.holds) != nh {
		t.Fatalf("new connection under the settings: %v %+v", err, g.holds[nh:])
	}
	if len(g.checks) != n+1 || g.checks[n].Widening {
		t.Fatalf("a new connection didn't pass the gate: %+v", g.checks[n:])
	}
	if _, err := s.Activate(ctx, e.ta, 1, owner, "", true); err != nil {
		t.Fatalf("narrowing back to version 1 (before the settings were loosened): %v", err)
	}
	nh = len(g.holds)
	newest := func() int {
		page, err := s.List(ctx, e.ta, 1, "")
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("list: %+v %v", page, err)
		}
		return page.Items[0].Version
	}
	last := newest()
	v, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("slack-x"), Label: "slack-x", Scope: "shared"}, "approve-writes", nil, owner)
	if err != nil || !v.Active || len(g.holds) != nh || v.Version != last+1 || newest() != v.Version {
		t.Fatalf("a shortcut no looser than the settings: %+v %v %+v", v, err, g.holds[nh:])
	}
	v, err = s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("slack-z"), Label: "slack-z", Scope: "shared"}, "full-access", nil, owner)
	if err != nil || !v.Active || len(g.holds) != nh+1 || g.holds[nh].ActiveETag != v.ETag {
		t.Fatalf("a looser shortcut: %+v %v %+v", v, err, g.holds[nh:])
	}
	for _, r := range g.holds[nh].Reasons {
		if !strings.Contains(byLabel(r), "slack-z") {
			t.Fatalf("the shortcut's reasons: %v", g.holds[nh].Reasons)
		}
	}
	if a, _ := s.Active(ctx, e.ta); a.Version != v.Version {
		t.Fatalf("the held shortcut is active: %d, want %d", a.Version, v.Version)
	}
}
