package outbound_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// TestFileCeiling: an existing connection (no files field) downloads, since a download is a read and absent files is
// read; the gateway can turn files off over the tunnel, and turning them back on is a widening it can't
// make; caps over the ceiling are ceiling_denied.
func TestFileCeiling(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", wide, newSecret("ceiling"))
	w.svc.handle(hostAPI+"/files/42/content", serve([]byte("x"), "text/plain"))
	w.expect(w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL}), brokerv1.ExecResult_OK, "")
	// Over the tunnel: files: deny is a narrowing, files: read after it a widening.
	propose := func(id, files string) *brokerv1.ChangeOutcome {
		t.Helper()
		rec, _, _ := w.state.Record(con)
		rec.Ceiling.Files = files
		obj, err := brokerlocal.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		return w.state.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: id, Kind: state.KindNarrow,
			ConnectionId: con, Object: obj})
	}
	if o := propose("chg_files_0", brokerlocal.TierDeny); o.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("files off over the tunnel: %s/%s", o.GetStatus(), o.GetCode())
	}
	sent := len(w.svc.all())
	w.expect(w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL}), brokerv1.ExecResult_REFUSED,
		grant.RefusalCeilingDenied)
	if o := propose("chg_files_1", brokerlocal.TierRead); o.GetStatus() != brokerlocal.OutcomeRefused ||
		o.GetCode() != brokerlocal.CodeWideningRequiresLocal {
		t.Fatalf("widening over the tunnel: %s/%s", o.GetStatus(), o.GetCode())
	}
	w.expect(w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL}), brokerv1.ExecResult_REFUSED,
		grant.RefusalCeilingDenied)
	if len(w.svc.all()) != sent {
		t.Fatal("a refused download reached the service")
	}
	// The local operator enables files.
	c := filesCeiling(4)
	limit := uint64(1000)
	c.MaxFileBytes = &limit
	if _, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Ceiling: &c}); err != nil {
		t.Fatal(err)
	}
	w.expect(w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, maxb: u64(1000)}), brokerv1.ExecResult_OK, "")
	w.expect(w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, maxb: u64(1001)}), brokerv1.ExecResult_REFUSED,
		grant.RefusalCeilingDenied)
	w.expect(w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, maxb: u64(10), redir: u64(4)}),
		brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied)
	// Narrowing over the tunnel is fine: files back to deny.
	if o := propose("chg_files_2", brokerlocal.TierDeny); o.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("narrowing: %s/%s", o.GetStatus(), o.GetCode())
	}
	w.expect(w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL}), brokerv1.ExecResult_REFUSED,
		grant.RefusalCeilingDenied)
	// A connection with a concurrency of 1 runs no downloads, files read or absent: the only slot would go to the
	// stream.
	one := w.fconn("filesvc", filesCeiling(1), newSecret("one"))
	w.expect(w.run(step{con: one, op: "filesvc.file.download@1", url: fileURL}), brokerv1.ExecResult_REFUSED,
		grant.RefusalCeilingDenied)
	oneAbsent := filesCeiling(1)
	oneAbsent.Files = ""
	one = w.fconn("filesvc", oneAbsent, newSecret("one-absent"))
	w.expect(w.run(step{con: one, op: "filesvc.file.download@1", url: fileURL}), brokerv1.ExecResult_REFUSED,
		grant.RefusalCeilingDenied)
}

// TestFileStep8: xfer exactly on file routes of download ops, of the op's kind, with lim.maxb.
func TestFileStep8(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", filesCeiling(4), newSecret("step8"))
	w.svc.handle(hostAPI+"/", serve([]byte("{}"), "application/json"))
	for _, c := range []struct {
		name string
		s    step
		code string
	}{
		{"xfer on a read route", step{op: "filesvc.item.get@1", url: "https://" + hostAPI + "/items/1"}, grant.RefusalXferMismatch},
		{"wrong xfer kind", step{op: "filesvc.file.download@1", url: fileURL, xfer: grant.XferJSONBase64}, grant.RefusalXferMismatch},
		{"json_base64 op as body", step{op: "filesvc.mail.download@1", url: "https://" + hostAPI + "/files/1/json"}, grant.RefusalXferMismatch},
		{"route of another op", step{op: "filesvc.file.download@1", url: "https://" + hostAPI + "/items/1"}, grant.RefusalRouteMismatch},
		{"inject host path for a fence op", step{op: "filesvc.file.download@1", url: "https://" + hostMedia + "/files/1/content"}, grant.RefusalRouteMismatch},
		{"empty name+ segment", step{op: "filesvc.blob.download@1", url: "https://" + hostMedia + "/blob/a//b"}, ""},
		{"dot name+ segment", step{op: "filesvc.blob.download@1", url: "https://" + hostMedia + "/blob/a/%2E%2E/b"}, ""},
	} {
		c.s.con = con
		o := w.run(c.s)
		st, code := o.status()
		if st != brokerv1.ExecResult_REFUSED || (c.code != "" && code != c.code) ||
			(c.code == "" && code != grant.RefusalRouteMismatch && code != grant.RefusalRequestMismatch) {
			t.Errorf("%s: %s/%s, want %s", c.name, st, code, c.code)
		}
	}
	// A file route without xfer, and one without lim.maxb.
	r := w.exec.Exec(w.ctx, &brokerv1.ExecRequest{ExecId: "x2", Grant: w.grant(step{con: con, op: "filesvc.file.download@1", url: fileURL}),
		Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: http.MethodGet, Url: fileURL}}}, nil)
	if r.Frame.GetRefusal() != grant.RefusalXferMismatch {
		t.Errorf("file route without xfer: %s", r.Frame.GetRefusal())
	}
	r = w.exec.Exec(w.ctx, &brokerv1.ExecRequest{ExecId: "x3",
		Grant:  w.grant(step{con: con, op: "filesvc.file.download@1", url: fileURL, xfer: grant.XferBody, redir: u64(1)}),
		Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: http.MethodGet, Url: fileURL}}}, nil)
	if r.Frame.GetRefusal() != grant.RefusalXferMismatch {
		t.Errorf("file step without lim.maxb: %s", r.Frame.GetRefusal())
	}
	if len(w.svc.all()) != 0 {
		t.Fatal("a refused step reached the service")
	}
	if w.limiter.Streams() != 0 || w.limiter.Inflight() != 0 {
		t.Fatal("refusals left slots held")
	}
}

// TestFileStreamSlotWaits: a third stream of one chain root waits at step 6 and is refused rate_limited after
// lim.tmo, without holding a concurrency slot; it runs once a slot frees.
func TestFileStreamSlotWaits(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", filesCeiling(10), newSecret("slots"))
	w.svc.handle(hostAPI+"/files/", serve([]byte("bytes"), "text/plain"))
	a := w.start(step{con: con, op: "filesvc.file.download@1", url: fileURL})
	b := w.start(step{con: con, op: "filesvc.file.download@1", url: fileURL})
	if a.Stream == nil || b.Stream == nil {
		t.Fatal("no streams")
	}
	t0 := time.Now()
	c := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, tmo: u64(200)})
	w.expect(c, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if time.Since(t0) < 150*time.Millisecond {
		t.Fatal("the third stream did not wait")
	}
	// Another root is not held up, and calls on the connection still run.
	d := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, root: "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"})
	w.expect(d, brokerv1.ExecResult_OK, "")
	done := make(chan outcome, 1)
	go func() { done <- w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, tmo: u64(5000)}) }()
	time.Sleep(50 * time.Millisecond)
	verify.Drain(w.ctx, a.Stream)
	w.expect(<-done, brokerv1.ExecResult_OK, "")
	verify.Drain(w.ctx, b.Stream)
	if w.limiter.Streams() != 0 || w.limiter.Inflight() != 0 {
		t.Fatal("slots held")
	}
}

// TestRawReadOfFilePath: raw: read can't GET what a download op's file route matches, whatever the
// files ceiling says; only a typed file step reaches it. Other raw reads still run.
func TestRawReadOfFilePath(t *testing.T) {
	w := newFWorld(t)
	c := filesCeiling(4)
	c.Raw = brokerlocal.TierRead
	con := w.fconn("filesvc", c, newSecret("raw"))
	w.svc.handle(hostAPI+"/files/", serve([]byte("file bytes"), "application/octet-stream"))
	w.svc.handle(hostAPI+"/items/1", serve([]byte(`{"id":1}`), "application/json"))
	o := w.run(step{con: con, op: "http.raw", url: fileURL, plain: true})
	w.expect(o, brokerv1.ExecResult_REFUSED, grant.RefusalXferMismatch)
	if len(w.svc.all()) != 0 {
		t.Fatal("a raw read of a file path was sent")
	}
	o = w.run(step{con: con, op: "http.raw", url: "https://" + hostAPI + "/items/1", plain: true})
	w.expect(o, brokerv1.ExecResult_OK, "")
}
