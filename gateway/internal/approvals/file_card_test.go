package approvals_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/grant"
)

// Held downloads (25 Approvals): the statement covers the file step only, with dh, bind on the file route's parameters,
// n = 3 and no rh; the card shows the file block and the file name as the preview.

func (w *world) fileHold(name, fileID string, deliver string) core.HoldRequest {
	w.t.Helper()
	input, _ := json.Marshal(map[string]any{"channel": "C1", "file": fileID, "deliver": deliver})
	dh, err := grant.DescriptorHash(string(w.wsp), string(w.con), "slack.file.download@1", input)
	if err != nil {
		w.t.Fatal(err)
	}
	size := int64(482113)
	by := w.agent
	d := core.Descriptor{
		Workspace: w.wsp, Tier: core.TierOp, Action: core.ActionCall, Principal: by, Now: w.clock.Now(),
		Connection: core.ConnectionRef{ID: w.con, Label: "github", Connector: "github", Scope: "shared"},
		Op: &core.OpRef{ID: "slack.file.download", Version: 1, Kind: "read", Risk: 1, Effects: []string{},
			Wire: "multi", Transfer: "download"},
		Args:    map[string]any{"channel": "C1", "file": fileID, "deliver": deliver},
		Targets: map[string][]string{"channel": {"C1"}},
		Session: core.SessionRef{ID: by.Session, Taint: core.TaintBase},
		File: &core.FileDescriptor{Deliver: deliver, Class: "binary", Size: &size, Type: "application/pdf",
			Name: name, Bind: map[string]string{"file_ref": fileID, "name": "report.pdf"}},
	}
	h := core.HoldRequest{Origin: core.CameBy(d.Connection.ID, d.Principal.Consumer()), Call: core.CallID(ids.New(ids.PrefixCall)), Descriptor: d, DH: [32]byte(dh), N: 1,
		Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"policy.files.binary"}, Taint: core.TaintBase},
		Summary:  "Download a file", Input: input}
	pv, ok := approvals.FileHold(&h)
	if !ok {
		w.t.Fatal("FileHold did not take a download")
	}
	h.Preview = pv
	return h
}

func TestFileHoldStatement(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.fileHold("quarterly-report\u202efdp.exe", "F1", "handle")
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	sts, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	st, err := evidence.DecodeStatement(sts.Statement)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(st.DH, h.DH[:]) || st.RH != nil || st.N != approvals.FileStatementN || len(st.BH) != 0 ||
		st.Bind["file_ref"] != "F1" || st.Bind["name"] != "report.pdf" || len(st.Bind) != 2 {
		t.Fatalf("statement dh/rh/n/bind: n=%d rh=%x bind=%v", st.N, st.RH, st.Bind)
	}
	// Another file of the same item has another bind (and dh): the statement can't cover it.
	other := w.fileHold("quarterly-report.pdf", "F2", "handle")
	b, err := w.svc.Hold(w.ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	sts2, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{b.ID})
	if err != nil {
		t.Fatal(err)
	}
	st2, _ := evidence.DecodeStatement(sts2.Statement)
	if st2.Bind["file_ref"] == st.Bind["file_ref"] || bytes.Equal(st2.DH, st.DH) {
		t.Fatal("two files share a binding")
	}
	// The card: the file block for a decider, the name as the preview's text with its confusable flagged.
	av, err := w.svc.View(w.ctx, w.owner, a.ID)
	v := av.Approval
	if err != nil {
		t.Fatal(err)
	}
	if v.File == nil || v.File.Deliver != "handle" || v.File.Class != "binary" || v.File.Type != "application/pdf" ||
		v.File.Size == nil || *v.File.Size != 482113 {
		t.Fatalf("file block %+v", v.File)
	}
	if !strings.Contains(v.Preview.Text, "quarterly") || len(v.Escapes) == 0 {
		t.Fatalf("preview %q escapes %v", v.Preview.Text, v.Escapes)
	}
	if !strings.Contains(strings.Join(v.Preview.RiskNotes, "\n"), "binary content") {
		t.Fatalf("risk notes %v", v.Preview.RiskNotes)
	}
}

// Only a download that delivers content is shaped: metadata and other ops keep their hold.
func TestFileHoldOnlyContent(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.fileHold("a.pdf", "F1", "handle")
	h.Descriptor.File.Deliver = "metadata"
	h.N, h.Bind = 1, nil
	if _, ok := approvals.FileHold(&h); ok || h.N != 1 {
		t.Fatal("a metadata delivery was shaped")
	}
	c := w.holdRequest(w.comment("x"))
	if _, ok := approvals.FileHold(&c); ok || c.N != 1 || c.RH == nil {
		t.Fatal("a write was shaped")
	}
}

// The sealed descriptor keeps the file's declared type and bind: the re-decision at claim sees the type, so files.types
// applies there, and the claimed descriptor carries both for the execution's comparison.
func TestFileHoldSealsTypeAndBind(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, err := w.svc.Hold(w.ctx, w.fileHold("report.pdf", "F1", "handle"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	var redecided *core.FileDescriptor
	w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
		redecided = d.File
		return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}, Taint: d.Session.Taint}
	}
	cl, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []*core.FileDescriptor{redecided, cl.Descriptor.File} {
		if f == nil || f.Type != "application/pdf" || f.Bind["file_ref"] != "F1" || f.Bind["name"] != "report.pdf" ||
			f.Class != "binary" || f.Size == nil || *f.Size != 482113 {
			t.Fatalf("file part after claim %+v", f)
		}
	}
	if cl.Descriptor.File.Name != "" {
		t.Fatal("the untrusted file name was sealed into the descriptor")
	}
}
