package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/tlog"
)

func pinned(t *testing.T, l *audittest.Log) audit.Log {
	t.Helper()
	lg, err := audit.NewLog(l.Origin, l.Pins())
	if err != nil {
		t.Fatal(err)
	}
	return lg
}

func codes(r tlog.Report) []string {
	out := []string{}
	for _, p := range r.Problems {
		out = append(out, p.Code)
	}
	return out
}

func verify(t *testing.T, srv *audittest.Server, lg audit.Log, st *config.AuditState, opts audit.VerifyOptions) (audit.Result, error) {
	t.Helper()
	opts.PageSize = 7 // several pages
	return audit.Verify(context.Background(), srv.Source(), lg, st, opts)
}

func countConsistency(srv *audittest.Server) int {
	n := 0
	for _, r := range srv.Requests() {
		if strings.HasPrefix(r, "/v1/audit/proofs/consistency") {
			n++
		}
	}
	return n
}

func TestVerifyFullThenResume(t *testing.T) {
	l := audittest.New(t)
	l.AppendN(20)
	l.Checkpoint()
	srv := audittest.NewServer(l)
	lg := pinned(t, l)
	st := &config.AuditState{}

	res, err := verify(t, srv, lg, st, audit.VerifyOptions{})
	if err != nil || !res.OK || res.Mode != "full" || res.Report.Entries != 20 || res.Checkpoint != 20 {
		t.Fatalf("%+v %v", res, err)
	}
	if st.Origin != l.Origin || st.Checkpoint != l.Latest() || st.Verified == nil || st.Verified.Size != 20 {
		t.Fatalf("state %+v", st)
	}

	// The log grows; the next run resumes after entry 20 and proves the new checkpoint consistent with the old.
	l.AppendN(13)
	l.Checkpoint()
	res, err = verify(t, srv, lg, st, audit.VerifyOptions{})
	if err != nil || !res.OK || res.Mode != "resumed" || res.Report.From != 21 || res.Report.Entries != 13 || !res.Proven || res.Previous != 20 {
		t.Fatalf("%+v %v", res, err)
	}
	if countConsistency(srv) != 1 || st.Verified.Size != 33 {
		t.Fatalf("consistency requests %d, state %+v", countConsistency(srv), st.Verified)
	}

	// Nothing new: still OK, the frontier is checked against the checkpoint again.
	res, err = verify(t, srv, lg, st, audit.VerifyOptions{})
	if err != nil || !res.OK || res.Report.Entries != 0 {
		t.Fatalf("%+v %v", res, err)
	}

	// --full starts over.
	res, err = verify(t, srv, lg, st, audit.VerifyOptions{Full: true})
	if err != nil || !res.OK || res.Mode != "full" || res.Report.Entries != 33 {
		t.Fatalf("%+v %v", res, err)
	}

	// --since binds the entries from 30 to the checkpoint's root through the inclusion proof of entry 30 (its left
	// siblings are the tree before it); the chain starts from the gateway's value at 29; the state isn't advanced.
	l.AppendN(3)
	l.Checkpoint()
	res, err = verify(t, srv, lg, st, audit.VerifyOptions{Since: 30})
	if err != nil || !res.OK || res.Status != audit.StatusOK || res.Mode != "since" || res.Report.From != 30 || res.Report.Entries != 7 {
		t.Fatalf("%+v %v", res, err)
	}
	if !slices.ContainsFunc(srv.Requests(), func(r string) bool { return strings.HasPrefix(r, "/v1/audit/proofs/inclusion?seq=30&size=36") }) {
		t.Fatalf("no inclusion proof asked for: %v", srv.Requests())
	}
	if st.Verified.Size != 33 || st.Checkpoint != l.Latest() {
		t.Fatalf("since moved the verified state: %+v", st.Verified)
	}
	// --since with the tail withheld: never OK on entries the root doesn't cover.
	srv.Withhold[36] = true
	res, err = verify(t, srv, lg, st, audit.VerifyOptions{Since: 30})
	if err != nil || res.OK || res.Status == audit.StatusOK {
		t.Fatalf("%+v %v", res, err)
	}
	// --since with a wrong inclusion proof: the tree before 30 doesn't give the root.
	srv.Withhold = map[uint64]bool{}
	srv.Inclusion = func(seq, size uint64) []tlog.Hash {
		p := l.Proof(seq, size)
		for i := range p {
			p[i][0] ^= 1
		}
		return p
	}
	res, err = verify(t, srv, lg, st, audit.VerifyOptions{Since: 30})
	if err == nil && (res.OK || res.Status == audit.StatusOK) {
		t.Fatalf("a forged inclusion proof passed: %+v", res)
	}
	srv.Inclusion = nil
	// --since with an edited entry.
	srv.Withhold = map[uint64]bool{}
	srv.Edit = func(seq uint64, w map[string]any) {
		if seq == 31 {
			w["salt"] = "AAAAAAAAAAAAAAAAAAAAAA"
		}
	}
	res, err = verify(t, srv, lg, st, audit.VerifyOptions{Since: 30})
	if err != nil || res.OK || !slices.Contains(codes(res.Report), tlog.ProblemEntryEdited) {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := verify(t, srv, lg, st, audit.VerifyOptions{Since: 99}); err == nil {
		t.Fatal("--since beyond the log")
	}
}

// TestSinceDetectsCoherentRewrite: a gateway that rewrites the entries from --since on coherently (commitments,
// leaves and chain all recomputed, a forged inclusion proof to match) but can't sign a new root is caught: the
// rewritten range doesn't reproduce the signed root.
func TestSinceDetectsCoherentRewrite(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(3, 40).Draw(rt, "n")
		l := audittest.New(t)
		l.AppendN(n)
		l.Checkpoint()
		start := uint64(rapid.IntRange(2, n).Draw(rt, "start"))
		at := rapid.Uint64Range(start-1, uint64(n)-1).Draw(rt, "rewrite from")
		f := l.Fork(at)
		f.AppendN(n - int(at))
		srv := audittest.NewServer(f)
		srv.Latest = l.Latest() // the honest signed root
		lg, err := audit.NewLog(l.Origin, l.Pins())
		if err != nil {
			rt.Fatal(err)
		}
		res, err := verify(t, srv, lg, &config.AuditState{}, audit.VerifyOptions{Since: start})
		if err == nil && (res.OK || res.Status == audit.StatusOK) {
			rt.Fatalf("a rewrite from %d passed --since %d: %+v", at+1, start, res.Report)
		}
	})
}

func TestVerifyDetectsTamperedEntry(t *testing.T) {
	l := audittest.New(t)
	l.AppendN(12)
	l.Checkpoint()
	srv := audittest.NewServer(l)
	srv.Edit = func(seq uint64, w map[string]any) {
		if seq == 5 {
			w["entry"] = json.RawMessage(strings.Replace(string(l.Records()[4].Entry), "entry 4", "entry X", 1))
		}
	}
	st := &config.AuditState{}
	res, err := verify(t, srv, pinned(t, l), st, audit.VerifyOptions{})
	if err != nil || res.OK || !slices.Contains(codes(res.Report), tlog.ProblemEntryEdited) {
		t.Fatalf("%+v %v", res, err)
	}
	if st.Verified != nil {
		t.Fatal("a failed verification saved a verified state")
	}
	// The checkpoint itself was valid: it is the anchor from now on.
	if st.Checkpoint != l.Latest() {
		t.Fatal("checkpoint not stored")
	}
}

func TestVerifyDetectsRemovedEntry(t *testing.T) {
	l := audittest.New(t)
	l.AppendN(10)
	l.Checkpoint()
	srv := audittest.NewServer(l)
	srv.Withhold[4] = true
	res, err := verify(t, srv, pinned(t, l), &config.AuditState{}, audit.VerifyOptions{})
	if err != nil || res.OK || !slices.Contains(codes(res.Report), tlog.ProblemEntryMissing) {
		t.Fatalf("%+v %v", res, err)
	}
	// Withholding the tail: the checkpoint is beyond the entries.
	srv.Withhold = map[uint64]bool{9: true, 10: true}
	res, err = verify(t, srv, pinned(t, l), &config.AuditState{}, audit.VerifyOptions{})
	if err != nil || res.OK || !slices.Contains(codes(res.Report), tlog.ProblemCheckpointBeyondLog) {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestVerifyDetectsForkAndRollback(t *testing.T) {
	l := audittest.New(t)
	l.AppendN(10)
	l.Checkpoint()
	srv := audittest.NewServer(l)
	lg := pinned(t, l)
	st := &config.AuditState{}
	if res, err := verify(t, srv, lg, st, audit.VerifyOptions{}); err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	good := *st

	cases := map[string]struct {
		setup func(s *audittest.Server)
		want  error
	}{
		// History rewritten after entry 6, then grown: signed by the pinned key, but not an extension.
		"fork, larger": {func(s *audittest.Server) {
			f := l.Fork(6)
			f.AppendN(8)
			f.Checkpoint()
			s.SetLog(f)
		}, audit.ErrFork},
		// Another root for the size verified before.
		"fork, same size": {func(s *audittest.Server) {
			f := l.Fork(6)
			f.AppendN(4)
			f.Checkpoint()
			s.SetLog(f)
		}, audit.ErrFork},
		// The gateway's log is shorter than what was verified.
		"rollback": {func(s *audittest.Server) {
			f := l.Fork(8)
			f.Checkpoint()
			s.SetLog(f)
		}, audit.ErrRollback},
		// The log grew but the gateway's consistency proof doesn't verify.
		"bad proof": {func(s *audittest.Server) {
			g := l.Fork(10)
			g.AppendN(5)
			g.Checkpoint()
			s.SetLog(g)
			s.Consistency = func(from, to uint64) ([]tlog.Hash, error) {
				p, err := g.Consistency(from, to)
				if len(p) > 0 {
					p[0][0] ^= 1
				}
				return p, err
			}
		}, audit.ErrFork},
		// A checkpoint signed by a key that isn't pinned.
		"unpinned key": {func(s *audittest.Server) {
			g := l.Fork(10)
			g.SetSigners(audittest.NewKey(t, l.Origin))
			g.AppendN(1)
			g.Checkpoint()
			s.SetLog(g)
		}, audit.ErrCheckpoint},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := audittest.NewServer(l)
			c.setup(s)
			st := good
			_, err := verify(t, s, lg, &st, audit.VerifyOptions{})
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if st.Checkpoint != good.Checkpoint || st.Verified != good.Verified {
				t.Fatal("a refused checkpoint changed the state")
			}
		})
	}
}

func TestVerifyKeyWindow(t *testing.T) {
	l := audittest.New(t)
	l.AppendN(5)
	l.Checkpoint()
	pins := l.Pins()
	pins[0].Until = 4 // the key was disabled after signing size 4
	lg, err := audit.NewLog(l.Origin, pins)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify(t, audittest.NewServer(l), lg, &config.AuditState{}, audit.VerifyOptions{}); !errors.Is(err, audit.ErrCheckpoint) {
		t.Fatal(err)
	}
}

func TestVerifyStateForAnotherOriginIsIgnored(t *testing.T) {
	l := audittest.New(t)
	l.AppendN(3)
	l.Checkpoint()
	other := audittest.New(t)
	other.AppendN(5)
	st := &config.AuditState{Origin: "elsewhere.test/t/wsp_other", Checkpoint: other.Checkpoint(), Verified: &config.AuditVerified{Size: 5}}
	res, err := verify(t, audittest.NewServer(l), pinned(t, l), st, audit.VerifyOptions{})
	if err != nil || !res.OK || res.Mode != "full" || st.Origin != l.Origin {
		t.Fatalf("%+v %v %+v", res, err, st)
	}
}

func TestVerifyFile(t *testing.T) {
	l := audittest.New(t)
	l.AppendN(6)
	l.Checkpoint()
	l.AppendN(6)
	l.Checkpoint()
	lg := pinned(t, l)
	export := func(from uint64) *bytes.Buffer {
		var b bytes.Buffer
		l.Export(&b, from)
		return &b
	}
	res, err := audit.VerifyFile(export(1), lg, nil, audit.FileOptions{Complete: true})
	if err != nil || !res.OK || res.Report.Entries != 12 || res.Report.Checkpoints != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	// A partial export, with the stored checkpoint inside it.
	st := &config.AuditState{Origin: l.Origin, Checkpoint: l.Latest()}
	res, err = audit.VerifyFile(export(4), lg, st, audit.FileOptions{})
	if err != nil || !res.OK || res.Report.Trusted != 1 {
		t.Fatalf("%+v %v", res, err)
	}

	t.Run("tampered entry", func(t *testing.T) {
		b := bytes.Replace(export(1).Bytes(), []byte("entry 3"), []byte("entry Z"), 1)
		res, err := audit.VerifyFile(bytes.NewReader(b), lg, nil, audit.FileOptions{})
		if err != nil || res.OK || !slices.Contains(codes(res.Report), tlog.ProblemEntryEdited) {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("forked checkpoint", func(t *testing.T) {
		// The CLI verified size 6 of another history signed by the same key: the export's size-6 root differs.
		f := l.Fork(3)
		f.AppendN(3)
		st := &config.AuditState{Origin: l.Origin, Checkpoint: f.Checkpoint()}
		res, err := audit.VerifyFile(export(1), lg, st, audit.FileOptions{})
		if err != nil || res.OK || !slices.Contains(codes(res.Report), tlog.ProblemCheckpointFork) {
			t.Fatalf("%+v %v", res, err)
		}
		// And two signed roots for one size inside an export.
		b := export(1)
		ew := tlog.NewExportWriter(b)
		_ = ew.Checkpoint(tlog.CheckpointLine{SignedNote: f.Latest()})
		res, err = audit.VerifyFile(b, lg, nil, audit.FileOptions{})
		if err != nil || res.OK || !slices.Contains(codes(res.Report), tlog.ProblemCheckpointFork) {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("truncated export with Complete", func(t *testing.T) {
		var b bytes.Buffer
		short := l.Fork(6)
		short.Checkpoint()
		short.Export(&b, 1)
		st := &config.AuditState{Origin: l.Origin, Checkpoint: l.Latest()}
		res, err := audit.VerifyFile(&b, lg, st, audit.FileOptions{Complete: true})
		if err != nil || res.OK || !slices.Contains(codes(res.Report), tlog.ProblemCheckpointBeyondLog) {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("stored checkpoint before a partial export", func(t *testing.T) {
		st := &config.AuditState{Origin: l.Origin, Checkpoint: l.Fork(2).Checkpoint()}
		res, err := audit.VerifyFile(export(8), lg, st, audit.FileOptions{})
		if err != nil || res.OK || res.Status != audit.StatusPartial || len(res.Report.Problems) != 0 || len(res.Notes) != 1 {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("garbage", func(t *testing.T) {
		res, err := audit.VerifyFile(strings.NewReader("{\n\x00\xff"), lg, nil, audit.FileOptions{})
		if err != nil || res.OK {
			t.Fatalf("%+v %v", res, err)
		}
	})
}

// redactFor is a gateway that shows the entries hide names as metadata only, as audit.Scoped does.
func redactFor(hide func(seq uint64, entry map[string]any) bool) func(uint64, map[string]any) {
	return func(seq uint64, w map[string]any) {
		raw, _ := json.Marshal(w["entry"])
		var e map[string]any
		_ = json.Unmarshal(raw, &e)
		if e == nil || !hide(seq, e) {
			return
		}
		shown := map[string]any{"redacted": true}
		for _, k := range []string{"v", "kind", "event", "time", "call", "connection", "op"} {
			if v, ok := e[k]; ok {
				shown[k] = v
			}
		}
		w["entry"], w["redacted"] = shown, true
		delete(w, "salt")
	}
}

// An entry whose content the gateway withholds from everybody verifies as any redacted one does: the reason it gives beside it is
// no part of the log, and doesn't make the log unreadable.
func TestVerifyWithheldEntry(t *testing.T) {
	l := audittest.New(t)
	for range 3 {
		l.Append(map[string]any{"event": "other"})
	}
	l.Checkpoint()
	srv := audittest.NewServer(l)
	redact := redactFor(func(seq uint64, _ map[string]any) bool { return seq == 2 })
	srv.Edit = func(seq uint64, w map[string]any) {
		if redact(seq, w); seq == 2 {
			w["withheld"] = map[string]any{"reason": "withdrawn", "detail": "x"}
		}
	}
	res, err := verify(t, srv, pinned(t, l), &config.AuditState{}, audit.VerifyOptions{})
	if err != nil || !res.OK || !slices.Equal(res.Report.Redacted, []uint64{2}) || len(res.Report.Problems) != 0 {
		t.Errorf("verify: %+v %v", res, err)
	}
}

// Entries the gateway redacts for the reader verify and are named as such; one missing its body without the mark, or
// a redacted one that isn't what was signed, still fails.
func TestVerifyRedactedEntries(t *testing.T) {
	l := audittest.New(t)
	l.AppendN(20)
	l.Checkpoint()
	srv := audittest.NewServer(l)
	lg := pinned(t, l)
	redact := redactFor(func(seq uint64, _ map[string]any) bool { return seq == 4 || seq == 15 })
	srv.Edit = redact
	st := &config.AuditState{}
	res, err := verify(t, srv, lg, st, audit.VerifyOptions{})
	if err != nil || !res.OK || res.Report.NRedacted != 2 || !slices.Equal(res.Report.Redacted, []uint64{4, 15}) || res.Report.Entries != 20 {
		t.Fatalf("%+v %v", res, err)
	}
	if !slices.ContainsFunc(res.Notes, func(n string) bool { return strings.HasPrefix(n, "entries redacted for you: 2 ") }) {
		t.Fatalf("notes %q", res.Notes)
	}
	if st.Verified == nil || st.Verified.Size != 20 || st.Verified.Redacted != 2 {
		t.Fatalf("state %+v", st.Verified)
	}
	// A run that resumes keeps saying so, whether or not it reads new entries, and adds its own.
	redact = redactFor(func(seq uint64, _ map[string]any) bool { return seq == 4 || seq == 15 || seq == 23 })
	srv.Edit = redact
	before := func(res audit.Result, n uint64) bool {
		return slices.ContainsFunc(res.Notes, func(s string) bool {
			return strings.Contains(s, fmt.Sprintf("verified before: %d.", n)) && strings.Contains(s, "--full")
		})
	}
	resumed := *st
	for i, want := range []struct{ before, now uint64 }{{2, 0}, {2, 1}, {3, 0}} {
		if i == 1 {
			l.AppendN(5)
			l.Checkpoint()
		}
		res, err := verify(t, srv, lg, &resumed, audit.VerifyOptions{})
		if err != nil || !res.OK || res.Mode != "resumed" || res.RedactedBefore != want.before || res.Report.NRedacted != want.now ||
			!before(res, want.before) || resumed.Verified.Redacted != want.before+want.now {
			t.Fatalf("resumed run %d: %+v %v, state %+v", i+1, res, err, resumed.Verified)
		}
	}
	// A full run counts anew: every entry is in its own report.
	if res, err := verify(t, srv, lg, &resumed, audit.VerifyOptions{Full: true}); err != nil || !res.OK || res.RedactedBefore != 0 ||
		res.Report.NRedacted != 3 || resumed.Verified.Redacted != 3 {
		t.Fatalf("full: %+v %v, state %+v", res, err, resumed.Verified)
	}
	for name, tc := range map[string]struct {
		edit func(seq uint64, w map[string]any)
		want string
	}{
		"no mark": {func(seq uint64, w map[string]any) {
			redact(seq, w)
			delete(w, "redacted")
		}, tlog.ProblemBodyMissing},
		"another commitment": {func(seq uint64, w map[string]any) {
			redact(seq, w)
			if seq == 4 {
				w["commit"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			}
		}, tlog.ProblemLeafMismatch},
	} {
		srv.Edit = tc.edit
		res, err := verify(t, srv, lg, &config.AuditState{}, audit.VerifyOptions{})
		if err != nil || res.OK || !slices.Contains(codes(res.Report), tc.want) {
			t.Fatalf("%s: want %s, got %v %v", name, tc.want, codes(res.Report), err)
		}
	}
}

// An export holds every body: a line marked redacted in one is a missing body.
func TestVerifyFileRefusesRedactedEntries(t *testing.T) {
	l := audittest.New(t)
	l.AppendN(5)
	l.Checkpoint()
	var b bytes.Buffer
	l.Export(&b, 1)
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	for i, ln := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatal(err)
		}
		if m["type"] == "entry" && m["seq"] == float64(3) {
			delete(m, "salt")
			m["redacted"] = true
			out, _ := json.Marshal(m)
			lines[i] = string(out)
		}
	}
	res, err := audit.VerifyFile(strings.NewReader(strings.Join(lines, "\n")+"\n"), pinned(t, l), nil, audit.FileOptions{})
	if err != nil || res.OK || !slices.Equal(codes(res.Report), []string{tlog.ProblemBodyMissing}) {
		t.Fatalf("%+v %v", res, err)
	}
}
