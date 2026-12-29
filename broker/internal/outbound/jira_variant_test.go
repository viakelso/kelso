package outbound_test

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// jiraConnection adds a Jira connection to host with the first-party manifest's fence.
func (w *world) jiraConnection(host string) string {
	w.t.Helper()
	c := wide
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "atlassian", Major: 1,
		Config: map[string]string{"host": host}, Ceiling: &c})
	if err != nil {
		w.t.Fatal(err)
	}
	return rec.ID
}

// jiraAuthorizations returns the Authorization headers the Jira fake got on host.
func (w *world) jiraAuthorizations(host string) []string {
	var out []string
	for _, r := range w.env.Requests(host) {
		out = append(out, r.Header.Get("Authorization"))
	}
	return out
}

// TestJiraPastedTokenVariant: Jira's manifest has two token variants, cloud_token (basic, "email:token") and
// server_pat (bearer, a Data Center personal access token), and a pasted token records neither. Each must reach its
// deployment the way that deployment reads it: the Cloud credential with basic auth, the Data Center token as a
// bearer token, on the identity probe and on every op. Regression: every pasted token went out as the first token
// variant, so a Data Center token was sent as "Basic base64(token)", the probe failed, and it could never be stored.
func TestJiraPastedTokenVariant(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	cases := []struct {
		name, host, secret, account, auth string
	}{
		{"cloud", fakes.HostAtlassianCloud, fakes.JiraCloudCredential, fakes.JiraAccountID,
			"Basic " + base64.StdEncoding.EncodeToString([]byte(fakes.JiraCloudCredential))},
		{"data center", fakes.HostJiraServer, fakes.JiraServerToken, fakes.JiraUserName, "Bearer " + fakes.JiraServerToken},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			con := w.jiraConnection(tc.host)
			c, err := w.token(con, tc.secret)
			if err != nil {
				t.Fatalf("store the pasted token: %v (sent %q)", err, w.jiraAuthorizations(tc.host))
			}
			if !strings.HasSuffix(c.Account.ID, tc.account) {
				t.Fatalf("account %q, want the one of %q", c.Account.ID, tc.account)
			}
			r := w.call(con, "atlassian.jira.user.get@1", httpReq{method: http.MethodGet,
				url: "https://" + tc.host + "/rest/api/2/myself", header: http.Header{"Accept": {"application/json"}}}, "read")
			expect(t, r, brokerv1.ExecResult_OK, "")
			if got := r.Frame.GetHttp().GetStatus(); got != http.StatusOK {
				t.Fatalf("atlassian.jira.user.get answered %d", got)
			}
			for _, a := range w.jiraAuthorizations(tc.host) {
				if a != tc.auth {
					t.Fatalf("sent Authorization %q, want %q", a, tc.auth)
				}
			}
			if _, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault); err != nil {
				t.Fatalf("check: %v", err)
			}
		})
	}
}
