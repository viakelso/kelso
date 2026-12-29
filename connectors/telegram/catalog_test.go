package telegram_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/pkg/manifest"
)

// TestCatalog: every op with its kind, risk, effects, flow, idempotency and bind (09 Initial connectors: reads of
// the bot and its chats, the common writes send, reply, edit and react).
func TestCatalog(t *testing.T) {
	m := loadManifest(t)
	reads := []string{"telegram.bot.get", "telegram.chat.get", "telegram.chat.admin.list", "telegram.chat.membership.get", "telegram.update.list",
		"telegram.bot.membership.list",                // 1.6.0: the bot's membership changes in every chat
		"telegram.file.get", "telegram.file.download"} // files, connection-wide
	type w struct {
		risk        int
		flow        []string
		idempotency string
		bind        []string
		wire        string
	}
	chat, msg := []string{"chat_id"}, []string{"chat_id", "message_id"}
	writes := map[string]w{
		"telegram.message.send":  {3, []string{"public_sink"}, "at_most_once", chat, manifest.WireSingle},
		"telegram.message.reply": {3, []string{"public_sink"}, "at_most_once", chat, manifest.WireSingle},
		// The edit reads the chat before writing, as declared reads (wire multi); the chat id is bound in its body.
		"telegram.message.update": {3, []string{"public_sink"}, "natural", chat, manifest.WireMulti},
		"telegram.message.react":  {2, nil, "natural", msg, manifest.WireSingle},
		"telegram.document.send":  {3, []string{"public_sink"}, "at_most_once", chat, manifest.WireMulti},
		// 1.8.0: several staged files as one album.
		"telegram.media.group.send": {3, []string{"public_sink"}, "at_most_once", chat, manifest.WireMulti},
	}
	if m.ID != telegram.ID || !strings.HasPrefix(m.Version, "1.") {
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
				if r.Method != "GET" {
					t.Errorf("read %s routes %s %s", o.ID, r.Method, r.Path)
				}
			}
			continue
		}
		want, ok := writes[o.ID]
		if !ok {
			t.Errorf("unexpected op %s", o.ID)
			continue
		}
		got := w{o.Risk, o.Flow, o.Idempotency, o.Bind, o.Wire}
		if o.Kind != manifest.KindWrite || got.risk != want.risk || !slices.Equal(got.flow, want.flow) ||
			got.idempotency != want.idempotency || !slices.Equal(got.bind, want.bind) || got.wire != want.wire ||
			!slices.Equal(o.Effects, []string{manifest.EffectOutward}) {
			t.Errorf("%s: %s %+v effects %v, want write %+v", o.ID, o.Kind, got, o.Effects, want)
		}
	}
	if len(ids) != len(reads)+len(writes) {
		t.Errorf("ops %v", ids)
	}
	var goIDs []string
	for _, op := range telegram.Ops() {
		goIDs = append(goIDs, op.Definition().ID)
	}
	if !slices.Equal(goIDs, ids) {
		t.Errorf("Go ops %v are not in manifest order %v", goIDs, ids)
	}
}

// TestManifestShape: the token travels only in the path (kind path, prefix "bot"), the fence is the API host's root
// and nothing else, there is no OAuth variant, the bot id is the account, and requests partition by chat.
func TestManifestShape(t *testing.T) {
	m := loadManifest(t)
	if len(m.Auth.Variants) != 1 {
		t.Fatalf("variants %+v", m.Auth.Variants)
	}
	v := m.Auth.Variants[0]
	if v.Kind != manifest.AuthPath || v.Path == nil || v.Path.Prefix != "bot" {
		t.Errorf("variant %+v", v)
	}
	if got := m.Fence["default"]; len(m.Fence) != 1 || !slices.Equal(got, []string{"https://api.telegram.org/"}) {
		t.Errorf("fence %v", m.Fence)
	}
	if manifest.TakesConfig(m) {
		t.Errorf("config %+v", m.Config)
	}
	if m.Partitions == nil || m.Partitions.Field != "chat_id" {
		t.Errorf("partitions %+v", m.Partitions)
	}
	// Every read that returns items declares its identity; the bot reads (the bot, its membership in a chat) don't.
	for _, o := range m.Ops {
		// A download op's output is a file, not an item.
		if o.Kind == manifest.KindRead && !manifest.IsDownload(o) && (o.Identity == nil) != (o.ID == "telegram.bot.get" || o.ID == "telegram.chat.membership.get") {
			t.Errorf("%s: identity %+v", o.ID, o.Identity)
		}
	}
	// The per-chat kind and the account-wide membership kind (1.6.0), both read by the one long-poll stream.
	if len(m.Watches) != 2 || len(m.Streams) != 1 || m.Streams[0].Mechanism != manifest.StreamLongPoll || !telegram.WatchesEnabled {
		t.Error("the watch kinds are not registered on the long-poll stream")
	}
	for name, w := range m.Watches {
		if w.Stream != m.Streams[0].Kind {
			t.Errorf("%s: stream %q", name, w.Stream)
		}
	}
}

// TestFieldMapsScopeEveryChatOutput: every op has a field map; every op but the bot read is scoped to the chat its
// output names (the update list per item), so a data rule per chat applies (10 Data rules); every free-text path
// with an author names one.
func TestFieldMapsScopeEveryChatOutput(t *testing.T) {
	m := loadManifest(t)
	for _, o := range m.Ops {
		if o.Content == nil {
			t.Errorf("%s has no field map", o.ID)
			continue
		}
		// A file and its metadata name no person (the Bot API gives no uploader).
		fileOp := o.ID == "telegram.file.get" || o.ID == "telegram.file.download"
		// The bot's membership names no person but the bot (by id).
		if len(o.Content.PII) == 0 && o.ID != "telegram.message.react" && o.ID != "telegram.chat.membership.get" && !fileOp {
			t.Errorf("%s: no pii paths", o.ID)
		}
		for ft, author := range o.Content.Authors {
			if !slices.Contains(o.Content.FreeText, ft) || author == "" {
				t.Errorf("%s: author of %q", o.ID, ft)
			}
		}
		if o.ID == "telegram.bot.get" || fileOp { // the bot is no chat's data; the Bot API names no chat for a file

			continue
		}
		if o.Content.Scope["chat_id"] == "" {
			t.Errorf("%s: not scoped to the chat", o.ID)
		}
	}
}

// TestCatalogSnapshot keeps the committed snapshot of the connector's op contracts (testdata/catalog.golden); a
// breaking change fails even while goldens are being updated.
func TestCatalogSnapshot(t *testing.T) {
	next := conformance.Snapshots(telegram.Connector(), loadManifest(t))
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
