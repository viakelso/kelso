package verify_test

import (
	"net/http"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// telegramShaped adds a download op whose file route is Telegram's shape, "/{file_path+}" on the API fence: its
// path space covers every method of the API (25 Per connector, telegram).
func telegramShaped(id string, m *manifest.Manifest) {
	if id != fakes.ServiceGitHub {
		return
	}
	m.Ops = append(m.Ops, manifest.Op{ID: "github.file.download", Version: 1, Kind: manifest.KindRead, Risk: 1,
		Effects: []string{}, Transfer: &manifest.Transfer{Download: manifest.TransferBody},
		Reads: []string{"github.issue.get"}, Bind: []string{"file_path"},
		File:   &manifest.FileMap{Binding: manifest.BindingConnection},
		Routes: []manifest.Route{{Method: http.MethodGet, Path: "/{file_path+}", File: true}}})
}

// TestFileRouteNeedsAFileStep: a plain read grant for a download op can't reach its file route, so a
// "/{file_path+}" route never runs an arbitrary API method under a read grant; nothing is sent.
func TestFileRouteNeedsAFileStep(t *testing.T) {
	editManifest = telegramShaped
	defer func() { editManifest = nil }()
	h := newHarness(t)
	for _, url := range []string{
		"https://api.github.com/repos/acme/app/issues/1",
		"https://api.github.com/repos/acme/app/issues/1/comments",
		"https://api.github.com/file/document.pdf",
	} {
		r := httpReq{method: http.MethodGet, url: url, header: http.Header{"Accept": {"application/json"}}}
		g := h.baseGrant(h.con, "github.file.download@1", r)
		expectStatus(t, h.execHTTP(h.sign(h.gk, g), r), brokerv1.ExecResult_REFUSED, grant.RefusalXferMismatch)
		if h.out.count() != 0 {
			t.Fatalf("%s: a request was sent", url)
		}
	}
	// The same request under the op that owns it still runs.
	r := issueGet()
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)), r), brokerv1.ExecResult_OK, "")
}

// A raw request doesn't fetch a file around the files ceiling, with a "/" at the end of the file's path neither.
func TestRawRequestOnAFilesPath(t *testing.T) {
	editManifest = func(id string, m *manifest.Manifest) {
		telegramShaped(id, m)
		if id == fakes.ServiceGitHub {
			m.Ops[len(m.Ops)-1].Routes[0].Path = "/repos/{owner}/{repo}/assets/{file_path}"
		}
	}
	defer func() { editManifest = nil }()
	h := newHarness(t)
	for _, path := range []string{"/assets/1", "/assets/1/"} {
		r := httpReq{method: http.MethodGet, url: "https://api.github.com/repos/acme/app" + path, header: http.Header{"Accept": {"application/json"}}}
		expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, ceiling.OpRawHTTP, r)), r), brokerv1.ExecResult_REFUSED, grant.RefusalXferMismatch)
	}
	if h.out.count() != 0 {
		t.Error("a request was sent")
	}
}

// TestRawGrantWithXfer: once the broker speaks the file protocol, step 1 lets a grant with xfer
// through, and step 8 must still refuse one on a raw op: only a typed file route runs as a file step. Nothing is
// sent.
func TestRawGrantWithXfer(t *testing.T) {
	defer verify.SetFileProtocol(grant.FileProtocol)()
	h := newHarness(t)
	maxb := uint64(1 << 20)
	r := issueGet()
	g := h.baseGrant(h.con, ceiling.OpRawHTTP, r)
	g.Act.Xfer, g.Lim = grant.XferBody, &grant.Limits{MaxB: &maxb}
	expectStatus(t, h.execHTTP(h.sign(h.gk, g), r), brokerv1.ExecResult_REFUSED, grant.RefusalXferMismatch)
	if h.out.count() != 0 {
		t.Fatal("a raw request with xfer was sent")
	}
	// The same raw read without xfer runs.
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, ceiling.OpRawHTTP, r)), r), brokerv1.ExecResult_OK, "")
}
