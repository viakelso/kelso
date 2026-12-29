package watch_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/mail"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

// fakeFolder answers imap.changes for one folder the way the transport does: the folder's state, and with
// SinceUID the UIDs from it on (the newest message even below it, as UID n:* matches it; the poll filters).
type fakeFolder struct {
	mu          sync.Mutex
	uidValidity uint32
	uids        []uint32
	calls       []mailwire.Args
	down        bool // the server can't be reached: every verb is refused endpoint_unreachable
}

func (f *fakeFolder) Exec(_ context.Context, c verify.MailCall) (*verify.MailResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c.Args)
	if f.down {
		return &verify.MailResponse{}, &verify.OutboundError{Code: grant.RefusalEndpointUnreachable,
			Detail: "imap://imap.example.com:993: connection refused"}
	}
	next := uint32(1)
	if n := len(f.uids); n > 0 {
		next = f.uids[n-1] + 1
	}
	res := mailwire.Result{Status: mailwire.StatusOK, Mailbox: &mailwire.Mailbox{Name: c.Args.Folder, UIDValidity: f.uidValidity, UIDNext: next}}
	if c.Args.UIDValidity != 0 && c.Args.UIDValidity != f.uidValidity {
		res.Code = mailwire.CodeUIDValidity
		return &verify.MailResponse{Result: res}, nil
	}
	if c.Args.SinceUID != 0 {
		for _, u := range f.uids {
			if u >= c.Args.SinceUID || u == f.uids[len(f.uids)-1] {
				res.UIDs = append(res.UIDs, u)
			}
		}
	}
	return &verify.MailResponse{Result: res}, nil
}

func (f *fakeFolder) deliver(uid uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uids = append(f.uids, uid)
}

// withMail adds the mail manifest and a fake folder as the mail transport.
func withMail(f *fakeFolder) hopt {
	return func(h *harness) {
		mf, err := manifests.Get("mail", 1)
		if err != nil {
			h.t.Fatal(err)
		}
		if h.ms, err = state.NewManifests([]state.ManifestSource{{JSON: manifestJSON(h.t, nil)}, {JSON: mf.JSON}}); err != nil {
			h.t.Fatal(err)
		}
		h.mail = f
	}
}

// TestMailPoll: a mail.message.received source starts at the folder's UIDNEXT (no history), reports the messages
// that arrive after, one event item each, and a rebuilt folder (another UIDVALIDITY) restarts it with a gap.
func TestMailPoll(t *testing.T) {
	f := &fakeFolder{uidValidity: 7, uids: []uint32{1, 2}}
	h := newHarness(t, withMail(f))
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"mail.*"}, Raw: brokerlocal.TierDeny, MCP: brokerlocal.TierDeny,
		Rate: brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 4}}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "mail", Major: 1, Ceiling: &c, AllowSharedAccount: true,
		Config: map[string]string{"imap_host": "imap.example.com", "login": "me@example.com", "folders": "INBOX"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
		Secret: []byte("app-password")}); err != nil {
		t.Fatal(err)
	}
	src := brokerlocal.SourceRecord{V: 1, ID: srcID(), Con: rec.ID, Kind: "mail.message.received",
		Args: args(t, map[string]any{"folder": "INBOX"}), Cadence: brokerlocal.Cadence{MinS: 30, MaxS: 50},
		CapS: 60, Root: usrA, Exp: uint64(h.clk.Now().Unix()) + brokerlocal.MaxSourceLifetime}
	expectApplied(t, h.source(src))
	h.advance(2*time.Minute, 10*time.Second)
	f.deliver(3)
	f.deliver(4)
	h.advance(2*time.Minute, 10*time.Second)

	batches, _, _ := h.gw.received()
	ids := itemIDs(t, batches, src.ID, "/items", "/id")
	if len(ids) != 2 || ids[0] != "INBOX/7/3" || ids[1] != "INBOX/7/4" {
		t.Fatalf("items %v", ids)
	}
	var page mailwire.PollPage
	for _, b := range batches {
		for _, p := range b.GetPages() {
			if err := json.Unmarshal(p, &page); err != nil {
				t.Fatal(err)
			}
		}
	}
	if page.Token != "7.5" {
		t.Errorf("token %q", page.Token)
	}

	// The folder is rebuilt: the old token is expired, and the source starts again from the new UIDNEXT.
	f.mu.Lock()
	f.uidValidity, f.uids = 8, []uint32{1}
	f.mu.Unlock()
	h.advance(3*time.Minute, 10*time.Second)
	f.deliver(2)
	h.advance(2*time.Minute, 10*time.Second)
	batches, _, _ = h.gw.received()
	ids = itemIDs(t, batches, src.ID, "/items", "/id")
	if ids[len(ids)-1] != "INBOX/8/2" {
		t.Errorf("after the rebuild: %v", ids)
	}
	gap := false
	for _, b := range batches {
		if b.GetSourceId() == src.ID && b.GetGap() {
			gap = true
		}
	}
	if !gap {
		t.Error("no gap after the rebuild")
	}
	// Every poll named only the source's folder.
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.calls {
		if a.Folder != "INBOX" {
			t.Errorf("poll of %q", a.Folder)
		}
	}
}

// TestMailPollUnreachable: a poll whose server the broker can't reach (endpoint_unreachable) is a transport error:
// the source backs off (ok, or degraded for the backoff) rather than failing with the refusal as its reason.
func TestMailPollUnreachable(t *testing.T) {
	f := &fakeFolder{uidValidity: 7, uids: []uint32{1}, down: true}
	h := newHarness(t, withMail(f))
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"mail.*"}, Raw: brokerlocal.TierDeny, MCP: brokerlocal.TierDeny,
		Rate: brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 4}}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "mail", Major: 1, Ceiling: &c, AllowSharedAccount: true,
		Config: map[string]string{"imap_host": "imap.example.com", "login": "me@example.com", "folders": "INBOX"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
		Secret: []byte("app-password")}); err != nil {
		t.Fatal(err)
	}
	src := brokerlocal.SourceRecord{V: 1, ID: srcID(), Con: rec.ID, Kind: "mail.message.received",
		Args: args(t, map[string]any{"folder": "INBOX"}), Cadence: brokerlocal.Cadence{MinS: 30, MaxS: 50},
		CapS: 60, Root: usrA, Exp: uint64(h.clk.Now().Unix()) + brokerlocal.MaxSourceLifetime}
	expectApplied(t, h.source(src))
	h.advance(10*time.Minute, 10*time.Second)
	st, _ := h.sch.Status(src.ID)
	if st.State == watch.StateFailing || st.State != watch.StateOK && st.Reason != "backoff" {
		t.Fatalf("status %+v: an unreachable server fails the source instead of backing off", st)
	}
	f.mu.Lock()
	polls := len(f.calls)
	f.mu.Unlock()
	if polls < 2 {
		t.Fatalf("%d polls in 10 minutes: the source stopped polling", polls)
	}
}

// TestMailIdlePollNow: the idler sees the folder a mail source watches (IdleFolders), and its PollNow makes the
// source poll at once instead of at the cadence; the poll reads from the cursor, so a poke that finds nothing new, or
// two pokes for one message, report nothing twice (32 IDLE).
func TestMailIdlePollNow(t *testing.T) {
	f := &fakeFolder{uidValidity: 7, uids: []uint32{1}}
	h := newHarness(t, withMail(f))
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"mail.*"}, Raw: brokerlocal.TierDeny, MCP: brokerlocal.TierDeny,
		Rate: brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 4}}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "mail", Major: 1, Ceiling: &c, AllowSharedAccount: true,
		Config: map[string]string{"imap_host": "imap.example.com", "login": "me@example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
		Secret: []byte("app-password")}); err != nil {
		t.Fatal(err)
	}
	src := brokerlocal.SourceRecord{V: 1, ID: srcID(), Con: rec.ID, Kind: "mail.message.received",
		Args: args(t, map[string]any{"folder": "Archive"}), Cadence: brokerlocal.Cadence{MinS: 30, MaxS: 50},
		CapS: 60, Root: usrA, Exp: uint64(h.clk.Now().Unix()) + brokerlocal.MaxSourceLifetime}
	expectApplied(t, h.source(src))
	h.advance(10*time.Second, time.Second)
	fs := h.sch.IdleFolders()
	if len(fs) != 1 || fs[0].Con != rec.ID || fs[0].Folder != "Archive" || fs[0].Slot != "default" ||
		len(fs[0].Sources) != 1 || fs[0].Sources[0] != src.ID || fs[0].Cap != time.Minute {
		t.Fatalf("idle folders %+v", fs)
	}
	calls := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.calls)
	}
	n := calls()
	f.deliver(2)
	h.sch.PollNow([]string{src.ID})
	h.sch.PollNow([]string{src.ID}) // a doubled EXISTS
	h.advance(2*time.Second, time.Second)
	if calls() == n {
		t.Fatal("PollNow didn't poll")
	}
	h.sch.PollNow([]string{src.ID}) // a reconnect: nothing new
	h.advance(2*time.Second, time.Second)
	batches, _, _ := h.gw.received()
	if ids := itemIDs(t, batches, src.ID, "/items", "/id"); len(ids) != 1 || ids[0] != "Archive/7/2" {
		t.Fatalf("items %v", ids)
	}
	// A source the idler can't serve is degraded, reason sessions, and cleared again.
	h.sch.IdleStatus([]string{src.ID}, mail.ReasonSessions, time.Minute)
	h.sch.IdleStatus([]string{src.ID}, "", 0)
}
