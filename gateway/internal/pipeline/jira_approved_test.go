package pipeline_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	cfakes "viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// An approved atlassian.jira.issue.transition runs through pipeline.ExecuteApproved against the Jira fake: its lookups
// (the issue, its transitions) are declared reads on read grants of their read ops, outside the approval; the
// transition itself is the only request on a write grant, the approval's single one (n = 1, its dh). Lookups made as
// the write's own requests would get the approved call refused approval_closed.
func TestApprovedJiraTransitionUsesOneWriteGrant(t *testing.T) {
	mf, err := manifests.Get("atlassian", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: atlassian.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldReg(t, "atlassian", func(c *catalog.Connection) {
		c.Config = map[string]string{"host": cfakes.HostAtlassianCloud}
	}, reg)
	env := cfakes.Start(t)
	client := env.Client()
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(cfakes.JiraCloudCredential))
	// The broker: sends each request to the Jira fake with the connection's credential.
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		h := req.Exec.GetHttp()
		r, err := http.NewRequest(h.GetMethod(), h.GetUrl(), bytes.NewReader(req.Body))
		if err != nil {
			return core.ExecResult{}, err
		}
		for _, kv := range h.GetHeaders() {
			r.Header.Add(kv.GetName(), kv.GetValue())
		}
		r.Header.Set("Authorization", auth)
		resp, err := client.Do(r)
		if err != nil {
			return core.ExecResult{}, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var hs []*brokerv1.Header
		for k, vs := range resp.Header {
			for _, v := range vs {
				hs = append(hs, &brokerv1.Header{Name: k, Value: v})
			}
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: uint32(resp.StatusCode), Headers: hs, BodySize: uint64(len(body))}}, Body: body}, nil
	}

	in := `{"project":"` + cfakes.JiraProjectKel + `","issue":"` + cfakes.JiraIssuePlain + `","transition":"31","to":"Done"}`
	resp, err := w.p.Call(context.Background(), pipeline.CallRequest{Principal: w.principal(), Connection: "work-github",
		Op: "atlassian.jira.issue.transition", Input: []byte(in)})
	if err != nil || resp.Status != pipeline.StatusApprovalRequired || resp.Approval == nil {
		t.Fatalf("held: %v %+v", err, resp)
	}
	a, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil || !strings.Contains(a.Preview.Text, `from status "In Progress" to "Done"`) {
		t.Fatalf("preview %+v %v", a.Preview, err)
	}
	done, err := w.approveAndExecute(resp.Approval.ID)
	if err != nil || done.Status != pipeline.StatusOK || !strings.Contains(string(done.Output), `"Done"`) {
		t.Fatalf("executed: %v %s %s", err, done.Status, done.Output)
	}

	ks := grant.Keyset{V: 1, Wsp: string(w.wsp), Keys: []grant.KeysetKey{{Kid: w.signer.kid, Alg: grant.AlgEd25519, Pub: w.pub}}}
	var writes []grant.Grant
	reads := map[string]int{}
	for _, r := range w.router.Requests {
		g, err := grant.Verify(r.Exec.GetGrant(), ks)
		if err != nil {
			t.Fatal(err)
		}
		if g.Call != string(resp.Call) {
			t.Fatalf("grant of call %s", g.Call)
		}
		switch g.Cls.Kind {
		case manifest.KindRead:
			if len(g.Act.DH) != 0 || r.Exec.GetHttp().GetMethod() != "GET" {
				t.Fatalf("read %s carries the approval or isn't a GET", g.Act.Op)
			}
			reads[g.Act.Op]++
		default:
			writes = append(writes, g)
		}
	}
	if len(writes) != 1 || writes[0].Act.Op != "atlassian.jira.issue.transition@1" || len(writes[0].Act.DH) == 0 {
		t.Fatalf("write grants %+v", writes)
	}
	if reads["atlassian.jira.issue.get@1"] == 0 || reads["atlassian.jira.issue.transition.list@1"] == 0 {
		t.Fatalf("declared reads %v", reads)
	}
}
