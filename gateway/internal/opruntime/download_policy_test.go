package opruntime_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/policy"
)

// docRules is a files.FileRulesSource over one policy document's files section.
type docRules struct{ p *policy.Policy }

func (d docRules) FileRules(_ context.Context, _ core.WorkspaceID, con core.ConnectionRef) (policy.FileRules, error) {
	return d.p.FileRulesFor(con.Label, con.ID), nil
}

func filesPolicy(t *testing.T, src string) opruntime.FilePolicy {
	t.Helper()
	doc, err := policy.ParseDocument([]byte("version: 1\n" + src + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Compile(doc)
	if err != nil {
		t.Fatal(err)
	}
	return files.RuntimePolicy{Rules: docRules{p}}
}

// files.max_bytes caps the file step when the metadata gives no size: the grant's lim.maxb is the policy's, and a
// longer body is cut with file_too_large.
func TestDownloadMaxBytesUnknownSize(t *testing.T) {
	e := newDLEnv(t, dlOpts{policy: filesPolicy(t, "files: { max_bytes: 3 }")})
	e.info.Size = -1
	fs := &opruntime.FetchState{Handle: "fh_1", Attempt: 1, Bind: map[string]string{"id": "F1"},
		Fingerprint: core.FileFingerprint{Size: -1, Type: "text/plain", Version: "v1"}}
	if _, err := e.fetch(t, fs, ""); kelso.CodeOf(err) != problem.FileTooLarge {
		t.Fatalf("unknown size over max_bytes: %v", err)
	}
	if g := e.fileGrant(t, 0); g.Lim == nil || g.Lim.MaxB == nil || *g.Lim.MaxB != 3 {
		t.Fatalf("grant lim %+v", g.Lim)
	}
	// Under the cap the same file goes out.
	e = newDLEnv(t, dlOpts{policy: filesPolicy(t, "files: { max_bytes: 5 }")})
	e.info.Size = -1
	fs = &opruntime.FetchState{Handle: "fh_1", Attempt: 1, Bind: map[string]string{"id": "F1"},
		Fingerprint: core.FileFingerprint{Size: -1, Type: "text/plain", Version: "v1"}}
	if b, err := e.fetch(t, fs, ""); err != nil || string(b) != "hello" {
		t.Fatalf("within max_bytes: %q %v", b, err)
	}
}

// A declared size over files.max_bytes is refused before the file step, whatever the decision.
func TestDownloadMaxBytesDeclaredSize(t *testing.T) {
	e := newDLEnv(t, dlOpts{policy: filesPolicy(t, "files: { max_bytes: 3 }")})
	fs := &opruntime.FetchState{Handle: "fh_1", Attempt: 1, Bind: map[string]string{"id": "F1"},
		Fingerprint: core.FileFingerprint{Size: 5, Type: "text/plain", Version: "v1"}}
	if _, err := e.fetch(t, fs, ""); kelso.CodeOf(err) != problem.FileTooLarge {
		t.Fatalf("declared size over max_bytes: %v", err)
	}
	if e.streams.sent() != 0 {
		t.Fatal("a file step was sent")
	}
}

// An inline delivery passes the allowlist after the sniff: text declared text/plain that sniffs as HTML is refused with
// file_type_refused, as on the handle path; plain text still goes out.
func TestDownloadInlineSniffedType(t *testing.T) {
	html := "<!DOCTYPE html><html><body><script>alert(1)</script></body></html>"
	e := newDLEnv(t, dlOpts{policy: filesPolicy(t, ""), sniffer: files.Sniffer{}})
	e.info.Size = int64(len(html))
	e.streams.body = []byte(html)
	if _, err := e.call(t, context.Background(), dlInput("inline"), ""); kelso.CodeOf(err) != problem.FileTypeRefused {
		t.Fatalf("html declared text/plain, inline: %v", err)
	}
	e = newDLEnv(t, dlOpts{policy: filesPolicy(t, ""), sniffer: files.Sniffer{}})
	out, err := e.call(t, context.Background(), dlInput("inline"), "")
	if err != nil || out.Content.Text != "hello" {
		t.Fatalf("plain text inline: %+v %v", out.Content, err)
	}
}

// A handle fetch under an approval runs only the approved file: another bind is refused with
// file_changed before any file step, so the approval's grants can't fetch another file of the same item.
func TestDownloadFetchUnderApprovalOtherBind(t *testing.T) {
	fp := core.FileFingerprint{Size: 5, Type: "text/plain", Version: "v1"}
	e := newDLEnv(t, dlOpts{})
	e.appr.a = opruntime.FileApproval{Usable: true, Exp: time.Now().Add(time.Hour), Broker: "brk_1"}
	fs := &opruntime.FetchState{Handle: "fh_1", Attempt: 1, Fingerprint: fp, Bind: map[string]string{"id": "F2"}}
	if _, err := e.fetch(t, fs, "apr_1"); kelso.CodeOf(err) != problem.FileChanged {
		t.Fatalf("another bind under the approval: %v", err)
	}
	if e.streams.sent() != 0 {
		t.Fatal("a file step was sent")
	}
}
