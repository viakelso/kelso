package kit_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// A download op's bind lists every path parameter of its file route (25 Approvals); a parameter whose value the
// metadata step finds (a blob sha) is not an input field, and CheckConnector accepts it for download ops only. A
// resolved parameter (manifest resolve) is never an input field.

type blobIn struct {
	Owner string `json:"owner" kelso:"summary,target" doc:"Owner"`
	Path  string `json:"path" kelso:"summary" doc:"File path"`
	kit.DeliverField
}

var blobDownload = kit.Op[blobIn, kit.FileResult]{
	ID: "demo.blob.download", Version: 1, Title: "Download a blob", Summary: "Download {path} of {owner}",
	Targets: kit.Targets{"owner": lower},
	Run:     func(kit.Ctx, blobIn) (kit.FileResult, error) { return kit.FileResult{}, nil },
}

func blobManifestOp(bind ...string) manifest.Op {
	return manifest.Op{ID: "demo.blob.download", Version: 1, Kind: manifest.KindRead, Risk: 1,
		Transfer: &manifest.Transfer{Download: manifest.TransferBody}, Reads: []string{"demo.thing.get"},
		File:   &manifest.FileMap{Binding: manifest.BindingRoute},
		Routes: []manifest.Route{{Method: "GET", Path: "/owners/{owner}/blobs/{sha}", File: true}}, Bind: bind}
}

func resolved(op manifest.Op, names ...string) manifest.Op {
	op.Resolve = names
	return op
}

func TestCheckConnectorDownloadBind(t *testing.T) {
	c := kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{thingGet, thingList, commentCreate, blobDownload}}
	notDownload := blobManifestOp("owner", "sha")
	notDownload.Transfer = nil
	notDownload.File = nil
	notDownload.Routes[0].File = false
	tests := []struct {
		name string
		op   manifest.Op
		want string // "" means no problem
	}{
		{"file route parameter from the metadata step", blobManifestOp("owner", "sha"), ""},
		{"a name on no route", blobManifestOp("owner", "sha", "other"), "bind field other"},
		{"an input field without the target tag", blobManifestOp("owner", "sha", "path"), "bind field path"},
		{"not a download op", notDownload, "bind field sha"},
		{"a resolved parameter the metadata step finds", resolved(blobManifestOp("owner"), "sha"), ""},
		{"a resolved input field", resolved(blobManifestOp("owner", "sha"), "path"), "resolve field path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := demoManifest
			m.Ops = append(append([]manifest.Op{}, demoManifest.Ops...), tt.op)
			got := joined(kit.CheckConnector(c, m))
			switch {
			case tt.want == "" && got != "":
				t.Fatalf("problems: %s", got)
			case tt.want != "" && !strings.Contains(got, tt.want):
				t.Fatalf("problems %q do not mention %q", got, tt.want)
			}
		})
	}
}

// A write's request may carry a target under the service's own name (a body's spaceId for the input's space): the
// target field names it with wire=, and the manifest's bind names the wire name, which is what BuildBinding finds in
// the request and the approval statement signs.

type wiredIn struct {
	Space string `json:"space" kelso:"summary,target,wire=spaceId" doc:"Space"`
	Note  string `json:"note" kelso:"summary,wire=noteText" doc:"Note"`
}

var wiredCreate = kit.Op[wiredIn, out1]{
	ID: "demo.wired.create", Version: 1, Title: "Create", Summary: "Create in {space}",
	Targets: kit.Targets{"space": lower},
	Preview: func(kit.Ctx, wiredIn) (kit.Preview, error) { return kit.Preview{}, nil },
	Run:     func(kit.Ctx, wiredIn) (out1, error) { return out1{}, nil },
}

func TestCheckConnectorWireBind(t *testing.T) {
	c := kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{thingGet, thingList, commentCreate, wiredCreate}}
	op := func(bind ...string) manifest.Op {
		return manifest.Op{ID: "demo.wired.create", Version: 1, Kind: manifest.KindWrite, Risk: 2,
			Routes: []manifest.Route{{Method: "POST", Path: "/things"}}, Bind: bind}
	}
	for _, tt := range []struct {
		name string
		op   manifest.Op
		want string // "" means no problem
	}{
		{"the wire name of a target", op("spaceId"), ""},
		{"the input name of a target", op("space"), ""},
		{"the wire name of a field that is no target", op("noteText"), "bind field noteText"},
		{"an unknown name", op("spaceID"), "bind field spaceID"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := demoManifest
			m.Ops = append(append([]manifest.Op{}, demoManifest.Ops...), tt.op)
			got := joined(kit.CheckConnector(c, m))
			switch {
			case tt.want == "" && got != "":
				t.Fatalf("problems: %s", got)
			case tt.want != "" && !strings.Contains(got, tt.want):
				t.Fatalf("problems %q do not mention %q", got, tt.want)
			}
		})
	}
}
