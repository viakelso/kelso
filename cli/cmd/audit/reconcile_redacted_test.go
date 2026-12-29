package audit_test

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/brokerlog/brokerlogtest"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/tlog"
)

// redacting reconciles w against a gateway that redacts the entries hide names; conns are the connections the user
// can see (nil: they can't be listed).
func (w *v2World) redacting(hide func(e map[string]any) bool, conns map[string]audit.Connection, opts audit.ReconcileOptions) audit.ReconcileResult {
	w.t.Helper()
	w.l.Append(map[string]any{"event": "other"})
	w.l.Checkpoint()
	srv := audittest.NewServer(w.l)
	srv.Edit = redactFor(func(_ uint64, e map[string]any) bool { return hide(e) })
	opts.Broker, opts.PageSize = w.b.id, 7
	if opts.Grace == 0 {
		opts.Grace = -1
	}
	opts.Connections = func(context.Context) (map[string]audit.Connection, error) {
		if conns == nil {
			return nil, errors.New("not allowed")
		}
		return conns, nil
	}
	res, err := audit.Reconcile(context.Background(), srv.Source(), pinned(w.t, w.l), &config.AuditState{}, w.b.bytes(), opts)
	if err != nil {
		w.t.Fatal(err)
	}
	return res
}

func on(cons ...string) func(map[string]any) bool {
	return func(e map[string]any) bool { c, _ := e["connection"].(string); return slices.Contains(cons, c) }
}

// The withheld receipts are listed with the op and connection the broker signed, so the user can ask the owner. One
// on a connection the user may read the entries of is a finding: the gateway redacts what it has no reason to.
func TestReconcileListsWithheldReceipts(t *testing.T) {
	w := newV2World(t)
	call := w.call(grant.ReceiptV2, "github.issue.get@1", "con_theirs", "github.issue.get@1", "con_theirs")
	poll := w.poll("theirs", true, w.now()+1, true)
	w.call(grant.ReceiptV2, "github.issue.get@1", "con_open", "github.issue.get@1", "con_open")
	conns := map[string]audit.Connection{"con_theirs": {Label: "work", Owner: "usr_bob"}, "con_open": {Label: "team", Readable: true}}
	want := []audit.WithheldReceipt{
		{Grant: hex.EncodeToString(call), Call: callOf(call), Op: "github.issue.get@1", Connection: "con_theirs", Label: "work", Owner: "usr_bob"},
		{Grant: hex.EncodeToString(poll), Source: "theirs", Connection: "con_theirs", Label: "work", Owner: "usr_bob"},
	}
	noted := func(res audit.ReconcileResult, s string) bool {
		return slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, s) })
	}
	res := w.redacting(on("con_theirs"), conns, audit.ReconcileOptions{})
	if res.Status != audit.ReconcileIncomplete || res.Withheld != 2 || !slices.Equal(res.WithheldReceipts, want) || len(res.Findings) != 0 ||
		!noted(res, "con_theirs (work, owner usr_bob)") {
		t.Fatalf("%+v", res)
	}
	// The gateway redacts a shared connection's entries, or the user's own, too.
	conns["con_theirs"] = audit.Connection{Label: "work", Readable: true}
	res = w.redacting(on("con_theirs"), conns, audit.ReconcileOptions{})
	if res.Status != audit.ReconcileMismatch || res.Withheld != 2 || len(res.Findings) != 2 {
		t.Fatalf("%+v", res)
	}
	got := map[string]string{}
	for _, f := range res.Findings {
		got[f.Grant] = f.Kind
	}
	if got[hex.EncodeToString(call)] != tlog.FindingRedactedNotPersonal || got[hex.EncodeToString(poll)] != tlog.FindingRedactedNotPersonal {
		t.Fatalf("findings %+v", res.Findings)
	}
	// Without the connections the receipts are still listed, and the result says what wasn't checked.
	res = w.redacting(on("con_theirs"), nil, audit.ReconcileOptions{})
	if res.Status != audit.ReconcileIncomplete || len(res.WithheldReceipts) != 2 || !noted(res, "could not be listed (not allowed)") ||
		!noted(res, "con_theirs") {
		t.Fatalf("%+v", res)
	}
}

// Every admin action at a broker logs its grant's call and connection, so its redacted entry accounts for the receipt:
// the credential actions, an owner's reads and decisions of held mail, and one this version doesn't know.
func TestReconcileRedactedAdminActions(t *testing.T) {
	theirs := map[string]audit.Connection{"con_theirs": {Label: "work", Owner: "usr_bob"}}
	for event, op := range map[string]string{
		"connection.credential_put":     "put",
		"connection.credential_rotate":  "rotate",
		"connection.credential_delete":  "delete",
		"connection.credential_disable": "disable",
		"connection.checked":            "check",
		"connection.oauth_begun":        "oauth.begin",
		"connection.oauth_completed":    "oauth.complete",
		"connection.held_mail_read":     mailwire.OwnerOp,
		"connection.held_mail_release":  mailwire.OwnerOp,
		"connection.held_mail_drop":     mailwire.OwnerOp,
		"connection.a_later_action":     "later",
	} {
		t.Run(event, func(t *testing.T) {
			w := newV2World(t)
			g := brokerlogtest.Grant()
			w.b.sign(grant.Receipt{V: grant.ReceiptV2, Gid: g, Call: callOf(g), Out: "ok", Op: op, Con: "con_theirs"}, w.now()+1)
			w.l.Append(map[string]any{"kind": "admin", "event": event, "op": op, "connection": "con_theirs",
				"call": callOf(g), "grant": hex.EncodeToString(g), "result": map[string]any{"status": "ok"}})
			res := w.redacting(on("con_theirs"), theirs, audit.ReconcileOptions{})
			if res.Status != audit.ReconcileIncomplete || res.Withheld != 1 || len(res.Findings) != 0 {
				t.Fatalf("%+v", res)
			}
		})
	}
}

// Only a redacted entry that can be the receipt's excuses it: not another entry of the call, such as its approval's,
// and not one on another connection than the broker used.
func TestReconcileRedactedEntryMustBeTheReceipts(t *testing.T) {
	theirs := map[string]audit.Connection{"con_theirs": {Label: "work", Owner: "usr_bob"}}
	for name, entry := range map[string]map[string]any{
		"the approval of the call": {"kind": "approval", "event": "approval.decided", "connection": "con_theirs"},
		"content of the call":      {"kind": "content", "event": "content.withheld", "connection": "con_theirs"},
		"on another connection":    {"event": "call.completed", "connection": "con_theirs"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newV2World(t)
			g := brokerlogtest.Grant()
			con := "con_theirs"
			if entry["kind"] == nil {
				con = "con_shared"
			}
			w.b.sign(grant.Receipt{V: grant.ReceiptV2, Gid: g, Call: callOf(g), Out: "ok", Op: "github.issue.get@1", Con: con}, w.now()+1)
			entry["call"] = callOf(g)
			w.l.Append(entry)
			res := w.redacting(on("con_theirs"), theirs, audit.ReconcileOptions{})
			if res.Status != audit.ReconcileMismatch || res.Withheld != 0 || len(res.Findings) != 1 ||
				res.Findings[0].Kind != tlog.FindingReceiptWithoutEntry || res.Findings[0].Grant != hex.EncodeToString(g) {
				t.Fatalf("%+v", res)
			}
		})
	}
}

// The note on stale receipts speaks of the pending ones, so it follows their note, not the withheld ones'.
func TestReconcileNotesOrder(t *testing.T) {
	w := newV2World(t)
	w.call(grant.ReceiptV2, "github.issue.get@1", "con_theirs", "github.issue.get@1", "con_theirs")
	g := brokerlogtest.Grant()
	at := w.now() + uint64(time.Hour/time.Millisecond)
	w.b.sign(grant.Receipt{V: grant.ReceiptV2, Gid: g, Call: callOf(g), Out: "ok", Op: "github.issue.get@1", Con: "con_a"}, at)
	res := w.redacting(on("con_theirs"), map[string]audit.Connection{}, audit.ReconcileOptions{
		Now: func() time.Time { return time.UnixMilli(int64(at)).Add(time.Hour) }})
	i := slices.IndexFunc(res.Notes, func(n string) bool { return strings.Contains(n, "are newer than") })
	if res.Pending != 1 || res.Withheld != 1 || i < 0 || i+2 >= len(res.Notes) || !strings.HasPrefix(res.Notes[i+1], "1 of them are over") ||
		!strings.Contains(res.Notes[i+2], "redacts for you") {
		t.Fatalf("%+v", res)
	}
}
