package admin_test

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	gen "viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// Creating a personal connection asks the policy store first, with the connection's scope and owner: a refusal
// (what an admin wrote ahead for the label widens the creator's shortcut) creates nothing, and the label stays
// free.
func TestCreatePersonalChecksWrittenAhead(t *testing.T) {
	w := newWorld(t)
	personal := gen.ConnectionCreateScopePersonal
	ro := gen.ShortcutReadOnly
	create := func() error {
		_, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
			BrokerGroup: "default", Connector: "github", Label: "gh", Scope: &personal, Shortcut: &ro}})
		return err
	}
	w.policy.CheckErr = kelso.New(problem.PersonalConnection, "written ahead")
	if err := create(); kelso.CodeOf(err) != problem.PersonalConnection {
		t.Fatalf("refused: %v", err)
	}
	if len(w.policy.Checked) != 1 || w.policy.Checked[0].Scope != "personal" || w.policy.Checked[0].Owner != core.UserID(w.owner) ||
		w.policy.Checked[0].Label != "gh" || w.policy.Checked[0].Connector != "github" || w.policy.Checked[0].ID == "" {
		t.Fatalf("asked about %+v", w.policy.Checked)
	}
	if _, ok := w.policy.DefaultLocks["gh"]; ok {
		t.Fatal("the entry was written")
	}
	w.policy.CheckErr = nil
	if err := create(); err != nil {
		t.Fatalf("once removed, the label is free: %v", err)
	}
}
