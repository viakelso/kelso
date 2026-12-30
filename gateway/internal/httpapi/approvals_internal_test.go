package httpapi

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// An agent or an app sees a file download's approval without the service's hash of the file, unless it may decide the
// approval; a person sees it, and everyone sees the sha of any other approval (the commit a merge is pinned to).
func TestApprovalWithoutBlobHash(t *testing.T) {
	person := core.Principal{Kind: ids.KindUser}
	agent := core.Principal{Kind: ids.KindAgent}
	app := core.Principal{Kind: ids.KindUser, App: "app_x"}
	download, upload := &core.ApprovalFile{Deliver: "handle"}, &core.ApprovalFile{Direction: core.FileUpload}
	for _, c := range []struct {
		name    string
		p       core.Principal
		file    *core.ApprovalFile
		decides bool
		want    bool
	}{
		{"a person", person, download, false, true},
		{"an agent", agent, download, false, false},
		{"an app acting as a person", app, download, false, false},
		{"an app that may decide", app, download, true, true},
		{"an agent, no file", agent, nil, false, true},
		{"an agent, an upload", agent, upload, false, true},
	} {
		bind := map[string]string{"owner": "acme", "sha": "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"}
		out := genApprovalView(c.p, core.ApprovalView{Approval: core.Approval{Bind: bind, File: c.file}, CanDecide: c.decides})
		if _, ok := (*out.Bind)["sha"]; ok != c.want || (*out.Bind)["owner"] != "acme" || len(bind) != 2 {
			t.Errorf("%s: bind %v", c.name, *out.Bind)
		}
	}
}
