package outbound_test

import (
	"net/http"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/conformance/fakes"
)

// TestFixedHeaders: the manifest's fixed headers (headers.fixed, Notion's Notion-Version) are on every request the
// broker sends for the connector: the account probe, which carries no gateway headers, and an op call. The gateway's
// own Notion-Version is not on the connector's request allow-list, so it is dropped before the fixed value is set;
// this shows the fixed value arrives and the gateway's doesn't, not the replacement itself (TestSetFixed covers that).
// The Notion fake refuses any request without the version, so the probe and the call succeeding show the header
// arrived.
func TestFixedHeaders(t *testing.T) {
	w := newWorld(t)
	con := w.connection(fakes.ServiceNotion, false)
	c, err := w.token(con, fakes.NotionToken)
	if err != nil || c.Account.ID != fakes.NotionBotID || c.Account.Label != fakes.NotionWorkspace {
		t.Fatalf("probe: %+v %v", c.Account, err)
	}
	r := w.call(con, "notion.page.get@1", httpReq{method: http.MethodGet,
		url:    "https://api.notion.com/v1/pages/" + fakes.NotionTask1,
		header: http.Header{"Accept": {"application/json"}, "Notion-Version": {"2099-01-01"}}}, "read")
	expect(t, r, brokerv1.ExecResult_OK, "")
	if r.Frame.GetHttp().GetStatus() != http.StatusOK {
		t.Fatalf("call: %d %s", r.Frame.GetHttp().GetStatus(), r.Body)
	}
	reqs := w.env.Requests(fakes.HostNotion)
	if len(reqs) != 2 {
		t.Fatalf("%d requests", len(reqs))
	}
	for _, rq := range reqs {
		if got := rq.Header.Values("Notion-Version"); len(got) != 1 || got[0] != fakes.NotionVersion {
			t.Errorf("%s %s: Notion-Version %q", rq.Method, rq.Path, got)
		}
	}
}
