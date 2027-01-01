package httpapi_test

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// TestListApprovalsFilters (22 Screens: Approvals inbox): the history filters reach the service, each item says
// whether the caller may decide it now, the requester's app shows, each carries its categories and inbox group, and
// single_reason is given only for an approval that must be approved alone (30 Approving in bulk).
func TestListApprovalsFilters(t *testing.T) {
	w := newWorld(t)
	owner := w.user // the caller's own agent: its requests may be grouped
	agent := core.PrincipalID(ids.New(ids.PrefixAgent))
	app := ids.New(ids.PrefixApp)
	hold := func(op string, version int, conn core.ConnectionID, oneTouch bool, covered ...string) core.Approval {
		t.Helper()
		a, err := w.approvals.Hold(context.Background(), core.HoldRequest{Origin: core.OfNoService(),
			Descriptor: core.Descriptor{Workspace: w.wsp,
				Principal:  core.Principal{Workspace: w.wsp, ID: agent, Kind: ids.KindAgent, App: app, Chain: core.Chain{IDs: []core.PrincipalID{owner, agent}}},
				Op:         &core.OpRef{ID: op, Version: version, Kind: "write"},
				Connection: core.ConnectionRef{ID: conn},
				Session:    core.SessionRef{ID: "ses_one", Taint: core.TaintNone}},
			Decision: core.Decision{Outcome: core.OutcomeAsk, Approvers: core.ApproverSpec{OneTouch: oneTouch},
				Categories: []string{"write", "outward"}, Rules: []string{"ask-first"}, DecidedAs: covered},
			DH: sha256.Sum256([]byte(op)),
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	comment := hold("github.issue.comment", 1, "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", false)
	post := hold("slack.chat.post", 1, "con_bbbbbbbbbbbbbbbbbbbbbbbbbb", true, "slack.message.post")

	type item struct {
		ID           string   `json:"id"`
		Op           string   `json:"op"`
		CanDecide    *bool    `json:"can_decide"`
		ByPasskey    *bool    `json:"can_decide_with_passkey"`
		SingleReason *string  `json:"single_reason"`
		Categories   []string `json:"categories"`
		Rules        []string `json:"rules"`
		DecidedAs    []string `json:"decided_as"`
		Group        *struct {
			Key, Connection, Action string
		} `json:"group"`
		Requester struct {
			App *string `json:"app"`
		} `json:"requester"`
	}
	list := func(q url.Values) map[string]item {
		t.Helper()
		r := w.send(w.principal(), http.MethodGet, "/v1/approvals?"+q.Encode(), nil)
		if r.code != http.StatusOK {
			t.Fatalf("%s: %d %s", q.Encode(), r.code, r.body)
		}
		var page struct {
			Items []item `json:"items"`
		}
		r.json(&page)
		out := map[string]item{}
		for _, it := range page.Items {
			out[it.ID] = it
		}
		return out
	}
	all := list(url.Values{})
	c, p := all[string(comment.ID)], all[string(post.ID)]
	if len(all) != 2 || c.CanDecide == nil || !*c.CanDecide || c.ByPasskey == nil || !*c.ByPasskey || c.SingleReason != nil ||
		p.SingleReason == nil || *p.SingleReason != "high_risk" {
		t.Fatalf("all: %+v", all)
	}
	if c.Group == nil || c.Group.Key == "" || c.Group.Connection != "con_aaaaaaaaaaaaaaaaaaaaaaaaaa" ||
		c.Group.Action != "github.issue.comment" || p.Group == nil || p.Group.Key == c.Group.Key {
		t.Fatalf("groups: %+v %+v", c.Group, p.Group)
	}
	if len(c.Categories) != 2 || c.Categories[0] != "write" {
		t.Fatalf("categories: %v", c.Categories)
	}
	// The person who decides sees which rule asks, and on which action when it isn't the call's own.
	if !slices.Equal(p.Rules, []string{"ask-first"}) || !slices.Equal(p.DecidedAs, []string{"slack.message.post"}) || c.DecidedAs != nil {
		t.Fatalf("why it asks: %v %v, %v", p.Rules, p.DecidedAs, c.DecidedAs)
	}
	if c.Requester.App == nil || *c.Requester.App != app {
		t.Fatalf("requester app: %+v", c.Requester)
	}
	now := time.Now().UTC()
	for name, tc := range map[string]struct {
		q    url.Values
		want []core.ApprovalID
	}{
		"op with version":     {url.Values{"op": {"github.issue.comment@1"}}, []core.ApprovalID{comment.ID}},
		"op without version":  {url.Values{"op": {"slack.chat.post"}}, []core.ApprovalID{post.ID}},
		"connection":          {url.Values{"connection": {"con_bbbbbbbbbbbbbbbbbbbbbbbbbb"}}, []core.ApprovalID{post.ID}},
		"requester in chain":  {url.Values{"requester": {string(owner)}}, []core.ApprovalID{comment.ID, post.ID}},
		"another requester":   {url.Values{"requester": {string(ids.New(ids.PrefixAgent))}}, nil},
		"since":               {url.Values{"since": {now.Add(-time.Hour).Format(time.RFC3339)}}, []core.ApprovalID{comment.ID, post.ID}},
		"until before":        {url.Values{"until": {now.Add(-time.Hour).Format(time.RFC3339)}}, nil},
		"decided only":        {url.Values{"status": {"denied,executed"}}, nil},
		"several filters":     {url.Values{"op": {"github.issue.comment"}, "connection": {"con_bbbbbbbbbbbbbbbbbbbbbbbbbb"}}, nil},
		"pending on its conn": {url.Values{"status": {"pending"}, "connection": {"con_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}, []core.ApprovalID{comment.ID}},
	} {
		got := list(tc.q)
		if len(got) != len(tc.want) {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		for _, id := range tc.want {
			if _, ok := got[string(id)]; !ok {
				t.Errorf("%s: %s missing from %+v", name, id, got)
			}
		}
	}
	if r := w.send(w.principal(), http.MethodGet, "/v1/approvals?since=yesterday", nil); r.code != http.StatusBadRequest {
		t.Fatalf("bad since: %d %s", r.code, r.body)
	}
}
