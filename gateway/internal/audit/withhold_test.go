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

// refusing refuses the consumer on con_one, whatever its slots and scopes are.
func refusing(consumer string, asked *[]core.Origin) consents.Checker {
	return func(_ context.Context, _ core.WorkspaceID, o core.Origin) error {
		*asked = append(*asked, o)
		if o.Connection == "con_one" && o.Consumer == consumer {
			return consents.Refusal(appuse.NotAuthorizedForConsumer)
		}
		return nil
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
		audit.AddOrigin(x.Fields, core.Origin{Consumer: consumer, Slots: []string{"mcp", "default"}})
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

	var asked []core.Origin
	view := audit.Withholding(kept{records: append(records, old)}, refusing("programs", &asked))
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
	if len(asked) != 3 { // once for each consumer and connection of a page, and not for none
		t.Errorf("asked %d times", len(asked))
	}
	for _, o := range asked {
		if !reflect.DeepEqual(o.Slots, []string{"mcp", "default"}) || o.Scopes == nil || len(o.Scopes) != 0 {
			t.Errorf("asked for %+v", o)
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
		audit.AddOrigin(f, core.Origin{Consumer: consumer})
		e.append(t, audit.ApprovalDecided(e.wsp, apr, "usr_alice", "approve", st, passkeyEvidence(t, st, []byte{7, 7}), []byte{7, 7}, e.clock.Now(), f))
		return apr
	}
	mine, others := decided("programs"), decided("app_planner")
	e.settle(t)
	var asked []core.Origin
	view := audit.Withholding(e.log, refusing("programs", &asked))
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
	audit.AddOrigin(x.Fields, core.Origin{Consumer: "programs"})
	e.logged(t, x)
	view := audit.Withholding(e.log, func(context.Context, core.WorkspaceID, core.Origin) error { return errors.New("the database is away") })
	if pg, err := view.List(t.Context(), e.wsp, core.AuditQuery{}); err == nil || len(pg.Items) != 0 {
		t.Errorf("%+v %v", pg, err)
	}
}
