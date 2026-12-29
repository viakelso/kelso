package mattermost_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/pkg/manifest"
)

// TestCatalog: every op with its kind, risk, effects, flow, wire, idempotency and bound fields (09 Initial
// connectors; the common writes are post, reply in thread, edit own post, react).
func TestCatalog(t *testing.T) {
	m := loadManifest(t)
	reads := []string{
		"mattermost.user.get", "mattermost.team.list", "mattermost.channel.list", "mattermost.channel.get",
		"mattermost.post.list", "mattermost.post.get", "mattermost.thread.get",
		"mattermost.account.post.list", // chat actors
		"mattermost.file.info", "mattermost.file.download",
		"mattermost.dm.get",    // direct messages to a user
		"mattermost.user.list", // users by id (1.9.0)
	}
	type w struct {
		risk        int
		flow        []string
		wire        string
		idempotency string
		bind        []string
	}
	sink := []string{manifest.FlowPublicSink}
	writes := map[string]w{
		"mattermost.post.create": {3, sink, manifest.WireSingle, manifest.IdempotencyAtMostOnce, []string{"channel_id"}},
		"mattermost.file.upload": {3, sink, manifest.WireMulti, manifest.IdempotencyAtMostOnce, []string{"channel_id"}},
		"mattermost.post.reply":  {3, sink, manifest.WireSingle, manifest.IdempotencyAtMostOnce, []string{"channel_id", "root_id"}},
		"mattermost.post.update": {3, sink, manifest.WireMulti, manifest.IdempotencyNatural, []string{"channel_id", "post_id", "message"}},
		"mattermost.post.react":  {2, nil, manifest.WireMulti, manifest.IdempotencyNatural, []string{"channel_id", "post_id", "emoji_name"}},
		// Direct messages to a user: rh binds the exact request (the two ids; the post with the channel the read
		// found), so nothing is bound by field.
		"mattermost.dm.open":        {2, nil, manifest.WireSingle, manifest.IdempotencyNatural, nil},
		"mattermost.dm.post.create": {3, sink, manifest.WireSingle, manifest.IdempotencyAtMostOnce, nil},
	}
	if m.ID != mattermost.ID || !strings.HasPrefix(m.Version, "1.") {
		t.Fatalf("manifest %s %s", m.ID, m.Version)
	}
	var ids []string
	for _, o := range m.Ops {
		ids = append(ids, o.ID)
		if o.Version != 1 {
			t.Errorf("%s: version %d", o.ID, o.Version)
		}
		if slices.Contains(reads, o.ID) {
			if o.Kind != manifest.KindRead || o.Risk != 1 || len(o.Effects) != 0 {
				t.Errorf("%s: %s risk %d effects %v, want a read", o.ID, o.Kind, o.Risk, o.Effects)
			}
			for _, r := range o.Routes {
				usersByID := o.ID == "mattermost.user.list" && r.Method == "POST" && r.Path == "/users/ids" && r.ReadPost
				if r.Method != "GET" && !usersByID {
					t.Errorf("%s: read route %s %s", o.ID, r.Method, r.Path)
				}
			}
			continue
		}
		want, ok := writes[o.ID]
		if !ok {
			t.Errorf("unexpected op %s", o.ID)
			continue
		}
		got := w{o.Risk, o.Flow, o.Wire, o.Idempotency, o.Bind}
		if o.Kind != manifest.KindWrite || got.risk != want.risk || !slices.Equal(got.flow, want.flow) || got.wire != want.wire ||
			got.idempotency != want.idempotency || !slices.Equal(got.bind, want.bind) ||
			!slices.Equal(o.Effects, wantEffects(o.ID)) {
			t.Errorf("%s: %s %+v effects %v, want write %+v", o.ID, o.Kind, got, o.Effects, want)
		}
		// Every write has exactly its write route; a multi-request write reads the post first, with a declared read
		// of mattermost.post.get (a read route of its own used an approval's grant). The upload has
		// two write routes: the upload, then the post that attaches the file.
		if o.ID == "mattermost.file.upload" {
			if len(o.Routes) != 2 || !o.Routes[0].Upload || o.Routes[1].Path != "/posts" || len(o.Reads) != 0 {
				t.Errorf("%s: routes %+v reads %v", o.ID, o.Routes, o.Reads)
			}
			continue
		}
		if len(o.Routes) != 1 || o.Routes[0].Method == "GET" {
			t.Errorf("%s: routes %+v", o.ID, o.Routes)
		}
		if want.wire == manifest.WireMulti && !slices.Equal(o.Reads, []string{"mattermost.post.get"}) {
			t.Errorf("%s: reads %v, want [mattermost.post.get]", o.ID, o.Reads)
		}
	}
	if len(ids) != len(reads)+len(writes) {
		t.Errorf("ops %v", ids)
	}
	var goIDs []string
	for _, op := range mattermost.Ops() {
		goIDs = append(goIDs, op.Definition().ID)
	}
	if !slices.Equal(goIDs, ids) {
		t.Errorf("Go ops %v are not in manifest order %v", goIDs, ids)
	}
}

// wantEffects are a write's effects: outward, but opening a direct channel, which sends nobody anything.
func wantEffects(op string) []string {
	if op == "mattermost.dm.open" {
		return []string{}
	}
	return []string{manifest.EffectOutward}
}

// TestManifestShape: the host comes from config, so a connection can only be set up by the broker's local operator;
// the fence holds the API only; there is no OAuth variant (one server's token must never be sent to another host);
// the stream is the server's WebSocket on the default slot, inside the fence, filtered by channel.
func TestManifestShape(t *testing.T) {
	m := loadManifest(t)
	if !manifest.TakesConfig(m) || len(m.Config) != 2 || m.Config[0].Name != "host" || m.Config[1].Name != "max_items" {
		t.Errorf("config %+v", m.Config)
	}
	if got := m.Fence["default"]; len(m.Fence) != 1 || !slices.Equal(got, []string{"https://{config.host}/api/v4/"}) {
		t.Errorf("fence %v", m.Fence)
	}
	for _, v := range m.Auth.Variants {
		if v.Kind == manifest.AuthOAuth2 {
			t.Errorf("variant %s is OAuth", v.ID)
		}
	}
	if m.Partitions == nil || m.Partitions.Field != "channel_id" {
		t.Errorf("partitions %+v", m.Partitions)
	}
	fence, err := manifest.ResolveFence(m, map[string]string{"host": "chat.example.com"})
	if err != nil || len(fence["default"]) != 1 || fence["default"][0].Host != "chat.example.com" {
		t.Errorf("fence for a server: %v %v", fence, err)
	}
	for _, bad := range []string{"", "chat.example.com/evil", "chat.example.com:8443", "localhost", "-a.com", "a..com", "CHAT.EXAMPLE.COM", "chat.example.com@evil.test"} {
		if _, err := manifest.ResolveFence(m, map[string]string{"host": bad}); err == nil {
			t.Errorf("host %q accepted", bad)
		}
	}
	if len(m.Streams) != 1 {
		t.Fatalf("streams %+v", m.Streams)
	}
	s := m.Streams[0]
	if s.Kind != "mattermost.websocket" || s.Mechanism != manifest.StreamWebSocket || s.Slot != "" || s.Connect == nil ||
		s.Connect.Method != "GET" || s.Connect.Path != "/websocket" || s.Connect.URLPointer != "" ||
		s.Targets["channel_id"] != "/broadcast/channel_id" || len(s.Targets) != 1 || s.Resume != "" || s.Ack != "" {
		t.Errorf("stream %+v", s)
	}
	// Every read that returns service items declares its identity; the account read doesn't.
	for _, o := range m.Ops {
		// A download op's output is a file, not an item.
		if o.Kind == manifest.KindRead && !manifest.IsDownload(o) && (o.Identity == nil) != (o.ID == "mattermost.user.get") {
			t.Errorf("%s: identity %+v", o.ID, o.Identity)
		}
	}
	if !manifest.SourcesAtCapFits(m, "rest") {
		t.Error("sources_at_cap doesn't fit the poll share")
	}
}

// TestFieldMapsScopeEveryChannelOutput: every op whose output carries a channel id is scoped to the channel, so a
// data rule per channel applies to it (10 Data rules); every free-text path with an author names one in the output;
// a message's author is its user id.
func TestFieldMapsScopeEveryChannelOutput(t *testing.T) {
	m := loadManifest(t)
	for _, o := range m.Ops {
		if o.Content == nil {
			t.Errorf("%s has no field map", o.ID)
			continue
		}
		for ft, author := range o.Content.Authors {
			if !slices.Contains(o.Content.FreeText, ft) || author == "" {
				t.Errorf("%s: author of %q", o.ID, ft)
			}
		}
		switch o.ID {
		case "mattermost.user.get", "mattermost.user.list", "mattermost.team.list", "mattermost.post.react", "mattermost.file.download":
			continue // outputs without a channel id
		}
		if o.Content.Scope["channel"] == "" {
			t.Errorf("%s: not scoped to the channel", o.ID)
		}
		if strings.HasPrefix(o.ID, "mattermost.post.") || o.ID == "mattermost.thread.get" {
			if len(o.Content.Authors) != 1 || len(o.Content.PII) == 0 {
				t.Errorf("%s: authors %v pii %v", o.ID, o.Content.Authors, o.Content.PII)
			}
		}
	}
}

// TestCatalogSnapshot keeps the committed snapshot of the connector's op contracts (testdata/catalog.golden); a
// breaking change fails even while goldens are being updated.
func TestCatalogSnapshot(t *testing.T) {
	next := conformance.Snapshots(mattermost.Connector(), loadManifest(t))
	if b, err := os.ReadFile(filepath.Join("testdata", "catalog.golden")); err == nil {
		var prev []conformance.Snapshot
		if err := json.Unmarshal(b, &prev); err != nil {
			t.Fatal(err)
		}
		for _, why := range conformance.CompareSnapshots(prev, next) {
			t.Error("breaking change: " + why)
		}
	}
	testkit.GoldenJSON(t, "catalog", next)
}
