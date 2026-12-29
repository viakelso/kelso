package confluence_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/atlassian/confluence"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/pkg/manifest"
)

// TestPageLabelsTruncated: a page read whose labels Confluence cut (meta.hasMore) names labels in truncated, with
// null since Confluence doesn't say how many there are; whole labels name nothing.
func TestPageLabelsTruncated(t *testing.T) {
	m := loadManifest(t)
	const opID = "atlassian.confluence.page.get"
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == opID })
	for _, more := range []bool{true, false} {
		hasMore := "false"
		if more {
			hasMore = "true"
		}
		site := answers{"/pages/" + fakes.ConfluencePageRelease: `{"id":"` + fakes.ConfluencePageRelease +
			`","status":"current","spaceId":"` + fakes.ConfluenceSpaceEng + `","version":{"number":5},` +
			`"labels":{"results":[{"name":"a"},{"name":"b"}],"meta":{"hasMore":` + hasMore + `}}}`}
		ctx := conformance.NewCtx(context.Background(), m, m.Ops[i], cloudConn,
			&conformance.Backend{Client: &http.Client{Transport: site}, Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}, testkit.Epoch)
		out, err := confluence.PageGet.Invoke(ctx, json.RawMessage(`{`+release+`,"fields":"full"}`))
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Labels    []string        `json:"labels"`
			Truncated map[string]*int `json:"truncated"`
		}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		v, cut := got.Truncated["labels"]
		if len(got.Labels) != 2 || cut != more || v != nil || !more && got.Truncated != nil {
			t.Errorf("hasMore %v: %s", more, b)
		}
	}
}
