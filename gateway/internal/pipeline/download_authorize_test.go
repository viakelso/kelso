package pipeline_test

import (
	"context"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// TestAuthorizeDownloadReadNeedsDownload: the download pre-decision decides download ops only, and refuses input that
// is not a JSON object before any Describe.
func TestAuthorizeDownloadReadNeedsDownload(t *testing.T) {
	w := newWorld(t)
	for name, tc := range map[string]struct {
		op   string
		in   string
		code problem.Code
	}{
		"not a download": {"github.issue.get", `{"owner":"o","repo":"r","number":1}`, problem.NotFound},
		"array input":    {"github.issue.get", `[1]`, problem.InvalidInput},
		"null input":     {"github.issue.get", `null`, problem.InvalidInput},
		"broken input":   {"github.issue.get", `{`, problem.InvalidInput},
	} {
		t.Run(name, func(t *testing.T) {
			err := w.p.AuthorizeDownloadRead(context.Background(), w.principal(), w.conn.Ref.ID, tc.op, 1,
				json.RawMessage(tc.in))
			if kelso.CodeOf(err) != tc.code {
				t.Fatalf("err %v, want %s", err, tc.code)
			}
		})
	}
}
