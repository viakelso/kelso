package approvals_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// TestConfluenceWritesBindTarget: the approval statement of every Confluence write signs the target its request
// names (06 Approval statement: bind and bh). Each write runs against the fake; the requests it builds after its
// declared reads are what BuildBinding sees at the gateway. No bind field may be absent (an absent one would carry
// the card's "sent in a later request" note, which is false for a one-request write), and the bound values must be
// the page and space the input names.
func TestConfluenceWritesBindTarget(t *testing.T) {
	mf, err := manifests.Get(atlassian.ID, atlassian.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	env := fakes.Start(t)
	conn := kit.Connection{ID: "con_atl", Label: "work", Connector: atlassian.ID, Config: map[string]string{"host": fakes.HostAtlassianCloud}}
	hash := func(v string) [32]byte {
		raw, _ := json.Marshal(v)
		h, err := grant.JSONHash(raw)
		if err != nil {
			t.Fatal(err)
		}
		return [32]byte(h)
	}
	const (
		eng     = `"space":"` + fakes.ConfluenceSpaceEng + `"`
		release = eng + `,"page":"` + fakes.ConfluencePageRelease + `"`
	)
	cases := []struct {
		op, in string
		bind   map[string]string   // route parameters the statement must sign
		bh     map[string][32]byte // body members the statement must sign
	}{
		{"atlassian.confluence.page.create", `{` + eng + `,"title":"Bound","body":"<p>x</p>","parent":"` + fakes.ConfluencePageRelease + `"}`,
			nil, map[string][32]byte{"/spaceId": hash(fakes.ConfluenceSpaceEng), "/parentId": hash(fakes.ConfluencePageRelease)}},
		// Without a parent the page goes under the space's homepage, and the request names it.
		{"atlassian.confluence.page.create", `{` + eng + `,"title":"Bound at home","body":"<p>x</p>"}`,
			nil, map[string][32]byte{"/spaceId": hash(fakes.ConfluenceSpaceEng), "/parentId": hash(fakes.ConfluencePageHome)}},
		{"atlassian.confluence.page.update", `{` + release + `,"version":5,"title":"Release process (v2)"}`,
			map[string]string{"page": fakes.ConfluencePageRelease}, nil},
		{"atlassian.confluence.page.comment.create", `{` + release + `,"body":"<p>Bound</p>"}`,
			nil, map[string][32]byte{"/pageId": hash(fakes.ConfluencePageRelease)}},
		{"atlassian.confluence.attachment.upload", `{` + release + `,"file":{"stage":"` + conformance.StageID(0) + `"}}`,
			map[string]string{"page": fakes.ConfluencePageRelease}, nil},
	}
	covered := map[string]bool{}
	for _, c := range cases {
		t.Run(c.op, func(t *testing.T) {
			covered[c.op] = true
			i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == c.op })
			var op kit.AnyOp
			for _, o := range atlassian.Ops() {
				if o.Definition().ID == c.op {
					op = o
				}
			}
			if i < 0 || op == nil {
				t.Fatalf("no op %s", c.op)
			}
			ctx := conformance.NewCtx(context.Background(), m, m.Ops[i], conn,
				&conformance.Backend{Client: env.Client(), Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}, testkit.Epoch)
			ctx.Ops = atlassian.Ops()
			stage := conformance.DefaultStage
			ctx.Staged = &stage
			if _, err := op.Invoke(ctx, json.RawMessage(c.in)); err != nil {
				t.Fatal(err)
			}
			var writes []kit.Request
			for _, r := range ctx.Asked {
				if r.Method != "GET" {
					writes = append(writes, *r)
				}
			}
			if len(writes) != 1 {
				t.Fatalf("%d write requests", len(writes))
			}
			b, err := approvals.BuildBinding(m.Ops[i].Bind, writes)
			if err != nil {
				t.Fatal(err)
			}
			if len(b.Absent) != 0 {
				t.Errorf("bind fields no request carries: %v", b.Absent)
			}
			for k, v := range c.bind {
				if b.Bind[k] != v {
					t.Errorf("bind[%s] = %q, want %q", k, b.Bind[k], v)
				}
			}
			for k, v := range c.bh {
				if b.BH[k] != v {
					t.Errorf("bh[%s] not the input's value", k)
				}
			}
			if len(b.Bind)+len(b.BH) == 0 {
				t.Error("the statement signs no target")
			}
		})
	}
	for _, o := range m.Ops {
		if o.Kind == manifest.KindWrite && len(o.ID) > len("atlassian.confluence.") && o.ID[:len("atlassian.confluence.")] == "atlassian.confluence." && !covered[o.ID] {
			t.Errorf("write %s has no binding case", o.ID)
		}
	}
}
