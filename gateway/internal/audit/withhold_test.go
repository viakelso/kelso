package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/pkg/appuse"
)

// kept is a log with the records in it.
type kept struct {
	core.AuditReader
	records []core.AuditRecord
}

func (k kept) List(context.Context, core.WorkspaceID, core.AuditQuery) (core.AuditPage, error) {
	return core.AuditPage{Items: append([]core.AuditRecord(nil), k.records...)}, nil
}

// withdrawn says that the consumer withdrew from a slot of con_one, and that programs or app_planner, whichever it isn't, agreed.
// It notes each time it is asked for which connections.
func withdrawn(slot, consumer string, asked *[][]core.ConnectionID) consents.Loader {
	return func(_ context.Context, _ core.WorkspaceID, cons ...core.ConnectionID) (consents.Known, error) {
		*asked = append(*asked, cons)
		e := appuse.SlotEntry{Workspace: consumer == "programs", Withdrawn: true}
		if !e.Workspace {
			e.Apps = []string{consumer}
		}
		other := appuse.SlotEntry{Workspace: !e.Workspace}
		if !other.Workspace {
			other.Apps = []string{"app_planner"}
		}
		return consents.Known{"con_one": {slot: {Mode: appuse.Hosted, Caller: appuse.CallerNamed, Entries: []appuse.SlotEntry{e, other}}}}, nil
	}
}

// Who may read the log sees that an entry's content is withheld, why, and what became of the call. Entries of other consumers
// and of none are as logged, and the log still verifies, because it isn't changed.
func TestTheLogSaysWhatItWithholds(t *testing.T) {
	const said = "Comment on the launch plans"
	e := setup(t)
	entry := func(con, consumer string) core.AuditEntry {
		x := e.entry(1)
		x.Fields["connection"], x.Fields["summary"] = con, said
		audit.AddOrigin(x.Fields, core.CameBy(core.ConnectionID(con), consumer, "mcp", "default"))
		return x
	}
	records := e.logged(t, entry("con_one", "programs"), entry("con_one", "app_planner"), entry("con_two", "programs"), entry("con_one", ""))
	old := records[0] // as version 1 had it: one part with everything
	var both, content map[string]any
	if json.Unmarshal(old.Entry, &both) != nil || json.Unmarshal(old.Content, &content) != nil {
		t.Fatal("the entry doesn't parse")
	}
	delete(both, "content_commit")
	for k, v := range content {
		both[k] = v
	}
	old.Entry, _ = json.Marshal(both)
	old.Content, old.ContentSalt = nil, nil

	var asked [][]core.ConnectionID
	view := audit.Withholding(kept{records: append(records, old)}, withdrawn("mcp", "programs", &asked))
	pg, err := view.List(t.Context(), e.wsp, core.AuditQuery{})
	if err != nil || len(pg.Items) != 5 {
		t.Fatalf("%d entries, %v", len(pg.Items), err)
	}
	for i, got := range pg.Items {
		if i != 0 && i != 4 {
			if !reflect.DeepEqual(got, records[i]) {
				t.Errorf("entry %d isn't as logged: %+v", i, got)
			}
			continue
		}
		body := string(got.Entry) + string(got.Content)
		if got.Withheld == nil || got.Withheld.Reason != string(appuse.NotAuthorizedForConsumer) || got.Withheld.Detail == "" || !got.Redacted {
			t.Errorf("entry %d doesn't say that it is withheld: %+v", i, got)
		}
		if strings.Contains(body, said) || got.Salt != nil || got.ContentSalt != nil {
			t.Errorf("entry %d shows %s", i, body)
		}
		if !strings.Contains(body, `"github.issue.comment.create@1"`) || !strings.Contains(body, `"con_one"`) || got.Seq != pg.Items[0].Seq {
			t.Errorf("entry %d doesn't say what was called: %s", i, body)
		}
	}
	if want := [][]core.ConnectionID{{"con_one", "con_two"}}; !reflect.DeepEqual(asked, want) { // once for a page
		t.Errorf("asked for %v, want %v", asked, want)
	}
	// By another slot of the connection none of it came.
	pg, err = audit.Withholding(kept{records: records}, withdrawn("stream", "programs", &asked)).List(t.Context(), e.wsp, core.AuditQuery{})
	if err != nil || !reflect.DeepEqual(pg.Items, records) {
		t.Errorf("withdrawn from another slot: %+v %v", pg.Items, err)
	}
}

// A service can give a product more than its people agreed to. A call within what they agreed to is permitted, so its entry is
// shown as logged. It is withheld once they withdraw, or the credential is only for others.
func TestTheLogShowsWhatWasPermitted(t *testing.T) {
	e := setup(t)
	x := e.entry(1)
	x.Fields["connection"] = "con_one"
	audit.AddOrigin(x.Fields, core.CameBy("con_one", "app_planner"))
	records := e.logged(t, x)
	for name, c := range map[string]struct {
		app                 string
		withdrawn, withheld bool
	}{"permitted": {"app_planner", false, false}, "withdrawn": {"app_planner", true, true}, "for others only": {"app_other", false, true}} {
		known := consents.Known{"con_one": {"default": {Mode: appuse.Hosted, Occupied: true, Caller: appuse.CallerNamed, Scopes: []string{"read", "write"},
			Entries: []appuse.SlotEntry{{Apps: []string{c.app}, Scopes: []string{"read"}, Withdrawn: c.withdrawn}}}}}
		if _, err := known.ToCome(core.SlotUse{Connection: "con_one", Consumer: "app_planner", Scopes: []string{"read"}}); (err != nil) != c.withheld {
			t.Errorf("%s: a call: %v", name, err)
		}
		load := func(context.Context, core.WorkspaceID, ...core.ConnectionID) (consents.Known, error) {
			return known, nil
		}
		pg, err := audit.Withholding(kept{records: records}, load).List(t.Context(), e.wsp, core.AuditQuery{})
		if err != nil || len(pg.Items) != 1 || (pg.Items[0].Withheld != nil) != c.withheld || !c.withheld && !reflect.DeepEqual(pg.Items, records) {
			t.Errorf("%s: %+v, %v", name, pg.Items, err)
		}
	}
}

// A decision's evidence holds what was signed, which names the call's targets.
func TestEvidenceOfAWithheldCall(t *testing.T) {
	e := setup(t)
	decided := func(consumer string) core.ApprovalID {
		apr := ids.ApprovalID(ids.New(ids.PrefixApproval))
		st := statement(t, "github.issue.comment.create@1", apr, nil)
		f := map[string]any{"connection": "con_one", "op": "github.issue.comment.create@1"}
		audit.AddOrigin(f, core.CameBy("con_one", consumer))
		e.append(t, audit.ApprovalDecided(e.wsp, apr, "usr_alice", "approve", st, passkeyEvidence(t, st, []byte{7, 7}), []byte{7, 7}, e.clock.Now(), f))
		return apr
	}
	mine, others := decided("programs"), decided("app_planner")
	e.settle(t)
	var asked [][]core.ConnectionID
	view := audit.Withholding(e.log, withdrawn("default", "programs", &asked))
	for apr, withheld := range map[core.ApprovalID]bool{mine: true, others: false} {
		ev, err := view.ApprovalEvidence(t.Context(), e.wsp, apr)
		if err != nil || len(ev.Decisions) != 1 {
			t.Fatalf("%+v %v", ev, err)
		}
		d := ev.Decisions[0]
		if (d.Entry.Withheld != nil) != withheld || (len(d.Statement) == 0) != withheld || (len(d.Evidence) == 0) != withheld {
			t.Errorf("withheld %v: %+v", withheld, d)
		}
	}
}

// If nobody can say whether content may be shown, the read fails: it is neither shown nor called withdrawn.
func TestTheLogFailsWithoutTheConsents(t *testing.T) {
	e := setup(t)
	x := e.entry(1)
	audit.AddOrigin(x.Fields, core.CameBy("con_one", "programs"))
	e.logged(t, x)
	view := audit.Withholding(e.log, func(context.Context, core.WorkspaceID, ...core.ConnectionID) (consents.Known, error) {
		return nil, errors.New("the database is away")
	})
	if pg, err := view.List(t.Context(), e.wsp, core.AuditQuery{}); err == nil || len(pg.Items) != 0 {
		t.Errorf("%+v %v", pg, err)
	}
}
