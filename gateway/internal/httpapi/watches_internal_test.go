package httpapi

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// genWatch shows a watch's source details when known and leaves them out otherwise.
func TestGenWatchSourceDetails(t *testing.T) {
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.FixedZone("x", 3600))
	w := core.Watch{ID: "wat_x", Connection: "con_x", Kind: "k", Status: core.WatchActive, Owner: "usr_x", CreatedAt: at}
	b, _ := json.Marshal(genWatch(w))
	for _, k := range []string{"app", "cadence", "expected_latency_s", "source_reason", "last_batch_at", "last_gap_at"} {
		if strings.Contains(string(b), `"`+k+`"`) {
			t.Errorf("unknown %s shown: %s", k, b)
		}
	}
	w.App, w.CadenceMinS, w.CadenceMaxS, w.ExpectedLatencyS, w.SourceReason = "app_x", 15, 30, 600, "retry_after"
	w.LastBatchAt, w.LastGapAt = at, at.Add(-time.Hour)
	g := genWatch(w)
	if g.App == nil || *g.App != "app_x" || g.Cadence == nil || g.Cadence.MinS != 15 || g.Cadence.MaxS != 30 ||
		g.ExpectedLatencyS == nil || *g.ExpectedLatencyS != 600 || g.SourceReason == nil || *g.SourceReason != "retry_after" {
		t.Fatalf("genWatch = %+v", g)
	}
	if g.LastBatchAt == nil || !g.LastBatchAt.Equal(at) || g.LastBatchAt.Location() != time.UTC || g.LastGapAt == nil || !g.LastGapAt.Equal(at.Add(-time.Hour)) {
		t.Fatalf("times = %v %v", g.LastBatchAt, g.LastGapAt)
	}
}

// genSubscription names the owning user, and the app only when the owner's client is a registered app.
func TestGenSubscriptionOwner(t *testing.T) {
	for _, c := range []struct {
		client string
		app    bool
	}{{"app_aaaaaaaaaaaaaaaaaaaaaaaaaa", true}, {"kelso-cli", false}, {"agt_x", false}, {"pat_x", false}, {"", false}} {
		g := genSubscription(core.Subscription{ID: "sub_x", Root: "usr_x", Client: c.client})
		if g.Owner == nil || *g.Owner != "usr_x" {
			t.Fatalf("owner = %v", g.Owner)
		}
		if (g.App != nil) != c.app || (c.app && *g.App != c.client) {
			t.Errorf("client %q: app = %v", c.client, g.App)
		}
	}
	// The recorded app wins: an app's agent owns its subscription under its own client.
	if g := genSubscription(core.Subscription{ID: "sub_x", Root: "usr_x", Client: "agt_x", App: "app_y"}); g.App == nil || *g.App != "app_y" {
		t.Fatalf("recorded app = %v", g.App)
	}
	if g := genSubscription(core.Subscription{ID: "sub_x"}); g.Owner != nil {
		t.Fatalf("unknown owner shown: %v", *g.Owner)
	}
}
