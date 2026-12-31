package manifest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWatchSampleLintsClean(t *testing.T) {
	m := load(t, "watches")
	if fs := Lint(m); len(fs) != 0 {
		t.Fatalf("lint: %v", fs)
	}
	w := m.Watches["sample.issue.changed"]
	if w.Events["issue.updated"].Class != "activity" || w.Events["issue.closed"].CapS != 120 {
		t.Errorf("event classes decoded as %+v", w.Events)
	}
	if c, ok := KindCap(w); !ok || c != time.Minute {
		t.Errorf("KindCap = %v, %v; want the comment cap", c, ok)
	}
	if !SourcesAtCapFits(m, "rest") {
		t.Error("the sample's sources_at_cap should fit")
	}
	// Re-encoding writes the object form, which decodes to the same spec.
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Decode(b)
	if err != nil || !jsonEqual(again, m) {
		t.Fatalf("round trip: %v", err)
	}
}

func TestWatchLintRules(t *testing.T) {
	watch := func(m *Manifest, name string, f func(*WatchSpec)) {
		w := m.Watches[name]
		f(&w)
		m.Watches[name] = w
	}
	iss := "sample.issue.changed"
	msg := "sample.message.created"
	cases := []struct {
		code string
		mut  func(m *Manifest)
	}{
		{"watch_kind_invalid", func(m *Manifest) { m.Watches["other.issue.changed"] = m.Watches[iss] }},
		{"watch_op_unknown", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Op = "sample.issue.list@2" }) }},
		{"watch_op_not_read", func(m *Manifest) {
			m.Ops[0].Kind, m.Ops[0].Risk, m.Ops[0].Idempotency, m.Ops[0].Effects = KindWrite, 2, "at_most_once", []string{EffectOutward}
		}},
		{"watch_request_route", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Request.Path = "/api/projects/{args.project}" })
		}},
		{"watch_request_route", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Request.Slot = "stream" }) }},
		{"watch_request_placeholder", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Request.Query["x"] = "{config.host}" }) }},
		{"watch_cursor_kind", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Cursor.Kind = "page" }) }},
		{"watch_cursor_from", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Cursor.From = "" }) }},
		{"watch_cursor_overlap", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Cursor = PollCursor{Kind: CursorETag, OverlapS: 5} })
		}},
		{"watch_cursor_stream", func(m *Manifest) {
			watch(m, msg, func(w *WatchSpec) { w.Cursor, w.Stream = PollCursor{Kind: CursorStream}, "" })
		}},
		{"watch_cursor_stream", func(m *Manifest) {
			watch(m, msg, func(w *WatchSpec) {
				w.Cursor, w.StreamMatch = PollCursor{Kind: CursorStream}, &WatchStreamMatch{KeepCadence: true}
			})
		}},
		{"watch_cursor_render", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Cursor.Render = "local" }) }},
		{"watch_cursor_render", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Cursor.Render = RenderRelativeMinutes })
		}},
		{"watch_cursor_render", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Cursor = PollCursor{Kind: CursorETag, Render: RenderAbsolute} })
		}},
		{"watch_cursor_start", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Cursor.StartS = -1 }) }},
		{"watch_cursor_render", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Cursor = PollCursor{Kind: CursorETag, Render: RenderUnixMs} })
		}},
		{"watch_item_order", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Item.Order = "order" }) }},
		{"watch_item_order", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Item.List, w.Item.Order = "", "/order" }) }},
		{"watch_item_order", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Item.List, w.Item.Order = "/posts", "/posts/order" })
		}},
		{"watch_item_order", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Item.List, w.Item.Order = "/posts", "/posts" })
		}},
		{"watch_cursor_since", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { delete(w.Request.Query, "updated_after") }) }},
		{"watch_request_body", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) {
				w.Request.Body = json.RawMessage(`{"query":"{ issues(project: \"{args.project}\") { id } }"}`)
			})
		}},
		{"watch_request_body", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Request.Body = json.RawMessage(`{"query":"{cursor.since}"}`) })
		}},
		{"watch_request_body", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Request.Body = json.RawMessage(`{`) }) }},
		{"watch_cursor_order", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Cursor.Order = "newest" }) }},
		{"watch_cursor_exclusive", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Cursor = PollCursor{Kind: CursorETag, Exclusive: true} })
		}},
		{"watch_cursor_order", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Cursor = PollCursor{Kind: CursorETag, Order: OrderDescending} })
		}},
		{"watch_cursor_order", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Cursor.Order, w.Cursor.From = OrderDescending, "/0/updated_at" })
		}},
		{"watch_cursor_start", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Cursor = PollCursor{Kind: CursorETag, StartS: 60} })
		}},
		{"watch_item", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Item.ID = "id" }) }},
		{"watch_item_version_order", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Item.VersionOrder = "" }) }},
		{"watch_item_version_order", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Item.VersionOrder = "newest" }) }},
		{"watch_item_version_order", func(m *Manifest) {
			m.Ops[0].Identity.Version, m.Ops[0].Identity.VersionOrder = "/etag", VersionEquality
		}},
		{"watch_id_variant", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.IDVariants = map[string]string{"left": "issue.vanished"} })
		}},
		{"watch_id_variant", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.IDVariants = map[string]string{"left": ""} })
		}},
		{"watch_id_variant", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.IDVariants = map[string]string{"added/{user_id}": IDVariantChanges} })
		}},
		{"op_identity_version", func(m *Manifest) { m.Ops[0].Identity.Version = "/updated_at" }},
		{"op_identity_version", func(m *Manifest) { m.Ops[0].Identity.VersionOrder = VersionTime }},
		{"op_identity_version", func(m *Manifest) {
			m.Ops[0].Identity.Version, m.Ops[0].Identity.VersionOrder = "updated_at", VersionTime
		}},
		{"op_identity_version", func(m *Manifest) {
			m.Ops[0].Identity.Version, m.Ops[0].Identity.VersionOrder = "/updated_at", "newest"
		}},
		{"watch_item_id", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Item.ID = "/iid" }) }},
		{"watch_op_identity", func(m *Manifest) { m.Ops[0].Identity = nil }},
		{"watch_item_type", func(m *Manifest) { m.Ops[0].Identity.Type = "sample.ticket" }},
		{"op_identity_type", func(m *Manifest) { m.Ops[0].Identity.Type = "other.issue" }},
		{"op_identity_type", func(m *Manifest) { m.Ops[0].Identity.Type = "sample" }},
		{"op_identity_pointer", func(m *Manifest) { m.Ops[0].Identity.ID = "id" }},
		{"op_identity_pointer", func(m *Manifest) { m.Ops[0].Identity.List = "messages" }},
		{"op_identity_type_at", func(m *Manifest) { m.Ops[0].Identity.TypeAt = "type" }},
		{"watch_op_identity", func(m *Manifest) { m.Ops[0].Identity.TypeAt = "/type" }},
		{"op_identity_write", func(m *Manifest) { m.Ops[1].Kind = KindWrite }},
		{"op_identity_scope", func(m *Manifest) { m.Ops[1].Identity.Scope = "Channel" }},
		{"watch_item_scope", func(m *Manifest) { m.Ops[1].Identity.Scope = "thread" }},
		{"watch_pages_cursor", func(m *Manifest) { watch(m, msg, func(w *WatchSpec) { w.Pages.Next = "" }) }},
		{"watch_pages_cursor", func(m *Manifest) { watch(m, msg, func(w *WatchSpec) { w.Pages.Param = "" }) }},
		{"watch_pages_max", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Pages.Max = 65 }) }},
		{"watch_cadence", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Cadence.DefaultS = 400 }) }},
		{"watch_events_missing", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Events = nil }) }},
		{"watch_event_class", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Events["issue.commented"] = EventClass{Class: "activity"} })
		}},
		{"watch_event_class", func(m *Manifest) {
			watch(m, msg, func(w *WatchSpec) { w.Events["message.created"] = EventClass{Class: "chat", CapS: 31} })
		}},
		{"watch_event_class", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Events["issue.vanished"] = EventClass{Class: "activity"} })
		}},
		{"watch_event_deletion", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Events["issue.deleted"] = EventClass{Class: "activity"} })
		}},
		{"watch_rate_group_unknown", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.RateGroup = "graphql" }) }},
		{"watch_stream_unknown", func(m *Manifest) { watch(m, msg, func(w *WatchSpec) { w.Stream = "sample.socket" }) }},
		{"watch_hint_invalid", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Hints = []string{"X Poll"} }) }},
		{"watch_hint_invalid", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Hints = []string{"RateLimit-Limit"} }) }},
		{"watch_hint_unpaired", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Hints = []string{"RateLimit-Remaining"} }) }},
		{"watch_hint_unpaired", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.Hints = []string{"RateLimit-Reset", "Other-Remaining"} })
		}},
		{"rate_group_watch_budget", func(m *Manifest) { g := m.RateGroups["rest"]; g.Assumption = ""; m.RateGroups["rest"] = g }},
		{"rate_group_over_budget", func(m *Manifest) { g := m.RateGroups["rest"]; g.SourcesAtCap = 31; m.RateGroups["rest"] = g }},
		{"rate_group_poll_share", func(m *Manifest) { g := m.RateGroups["rest"]; g.PollShare = 1.5; m.RateGroups["rest"] = g }},
		// rest: 2 rps, burst 20, poll share 0.5: a poll of 11 requests can't keep the calls' reserve.
		{"rate_group_burst_poll", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.RequestsPerPoll = 11 }) }},
		// A poll is admitted by its number of requests, so one that costs more would exceed the budget unseen.
		{"watch_rate_cost", func(m *Manifest) {
			for i := range m.Ops {
				if OpRef(m.Ops[i]) == m.Watches[iss].Op {
					m.Ops[i].RateCost = 2
				}
			}
		}},
		{"rate_group_burst", func(m *Manifest) { g := m.RateGroups["rest"]; g.Burst = -1; m.RateGroups["rest"] = g }},
		{"stream_mechanism", func(m *Manifest) { m.Streams[0].Mechanism = "carrier_pigeon" }},
		{"stream_connect", func(m *Manifest) { m.Streams[0].Connect = nil }},
		{"stream_reconcile", func(m *Manifest) { m.Streams[0].ReconcileS = 5 }},
		{"stream_targets", func(m *Manifest) { m.Streams[0].Targets = nil }},
		{"stream_timeout", func(m *Manifest) { m.Streams[0].Mechanism = StreamLongPoll }},
		{"stream_events", func(m *Manifest) { m.Streams[0].Events = &StreamEvents{Pointer: "/event"} }},
		{"stream_events", func(m *Manifest) { m.Streams[0].Events = &StreamEvents{Pointer: "event", Types: []string{"posted"}} }},
		{"stream_events", func(m *Manifest) { m.Streams[0].Events = &StreamEvents{Pointer: "/event", Types: []string{"a", "a"}} }},
		{"stream_events", func(m *Manifest) { m.Streams[0].Events = &StreamEvents{Pointer: "/event", Types: []string{""}} }},
		{"watch_stream_match", func(m *Manifest) {
			watch(m, iss, func(w *WatchSpec) { w.StreamMatch = &WatchStreamMatch{Targets: map[string]string{"team": "/team"}} })
		}},
		// No targets: only for a kind without arguments (the message kind's request names one).
		{"watch_stream_match", func(m *Manifest) { watch(m, msg, func(w *WatchSpec) { w.StreamMatch = &WatchStreamMatch{} }) }},
		{"watch_item_scope", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Item.Scope = "channel" }) }},
		{"watch_stream_match", func(m *Manifest) {
			watch(m, msg, func(w *WatchSpec) { w.StreamMatch = &WatchStreamMatch{Targets: map[string]string{"Team": "/team"}} })
		}},
		{"watch_stream_match", func(m *Manifest) {
			watch(m, msg, func(w *WatchSpec) { w.StreamMatch = &WatchStreamMatch{Targets: map[string]string{"team": "team"}} })
		}},
		{"watch_stream_match", func(m *Manifest) {
			watch(m, msg, func(w *WatchSpec) {
				w.StreamMatch = &WatchStreamMatch{Targets: map[string]string{"team": "/team"}, Where: &StreamEvents{Pointer: "/type"}}
			})
		}},
		{"watch_stream_match", func(m *Manifest) {
			m.Account = nil // an account match needs the manifest's account id pointers
			watch(m, msg, func(w *WatchSpec) {
				w.StreamMatch = &WatchStreamMatch{Targets: map[string]string{"team": "/team"}, Account: "/auth"}
			})
		}},
		{"watch_stream_match", func(m *Manifest) {
			watch(m, msg, func(w *WatchSpec) {
				w.StreamMatch = &WatchStreamMatch{Targets: map[string]string{"team": "/team"}, Account: "auth"}
			})
		}},
		// A kind on a shared socket-mode socket names the account each message is for.
		{"watch_stream_match", func(m *Manifest) { m.Streams[0].Mechanism = StreamSocketMode }},
		{"slot_unknown", func(m *Manifest) { m.Streams[0].Slot = "socket" }},
		{"stream_slot_shared", func(m *Manifest) { m.Ops[0].Routes[0].Slot = "stream" }},
		{"stream_slot_shared", func(m *Manifest) { watch(m, iss, func(w *WatchSpec) { w.Request.Slot = "stream" }) }},
		{"stream_slot_shared", func(m *Manifest) {
			m.Account = &Account{Probe: Probe{Method: "GET", URL: "https://api.sample.example/api/stream/me"}, ID: Pointers{"/id"}}
		}},
		{"stream_slot_shared", func(m *Manifest) { m.Streams[0].Slot, m.Streams[0].Mechanism = "", StreamSocketMode }},
		// A shared app budget can't run at one connection's ceiling rate.
		{"rate_group_ceiling_rate_shared", func(m *Manifest) {
			m.Streams[0].Mechanism = StreamSocketMode
			g := m.RateGroups["rest"]
			g.CeilingRate = true
			m.RateGroups["rest"] = g
		}},
	}
	for _, c := range cases {
		m := load(t, "watches")
		c.mut(&m)
		if got := codes(Lint(m)); !slices.Contains(got, c.code) {
			t.Errorf("%s: lint gave %v", c.code, got)
		}
	}
}

// The additions lint clean: a unix rendering (with or without start_s), a relative one with start_s, and a GraphQL
// body whose arguments travel as variables.
func TestWatchLintAdditionsClean(t *testing.T) {
	for _, f := range []func(w *WatchSpec){
		func(w *WatchSpec) { w.Cursor.Render = RenderUnix },
		func(w *WatchSpec) { w.Cursor.Render, w.Cursor.StartS = RenderUnix, 3600 },
		func(w *WatchSpec) { w.Cursor.Render, w.Cursor.StartS = RenderRelativeMinutes, 600 },
		func(w *WatchSpec) { w.Cursor.Order = OrderDescending },
		func(w *WatchSpec) { w.Cursor.Order = OrderAscending },
		func(w *WatchSpec) { w.Cursor.Exclusive = true },
		func(w *WatchSpec) { w.Cursor.Render, w.Cursor.StartS = RenderUnixMs, 300 },
		func(w *WatchSpec) {
			w.Item.List, w.Item.Order, w.Cursor.From = "/posts", "/order", "/posts/*/updated_at"
			w.Cursor.Order = OrderDescending
		},
		func(w *WatchSpec) {
			w.Request.Body = json.RawMessage(`{"query":"query($p: ID!) { issues(project: $p) { id } }","variables":{"p":"{args.project}"}}`)
		},
	} {
		m := load(t, "watches")
		w := m.Watches["sample.issue.changed"]
		f(&w)
		m.Watches["sample.issue.changed"] = w
		for _, fd := range Lint(m) {
			if strings.HasPrefix(fd.Code, "watch_cursor") || fd.Code == "watch_request_body" || fd.Code == "watch_item_order" {
				t.Errorf("%+v: %v", w.Cursor, fd)
			}
		}
	}
}

// Sources at a 30 s cap with one request a poll are polled every 24.5 s (latency.PollRate): 24 of the chat kind
// fit in the group's 1 rps share, 25 are just over it.
func TestSourcesAtCapArithmetic(t *testing.T) {
	m := load(t, "watches")
	g := m.RateGroups["rest"]
	g.SourcesAtCap = 24
	m.RateGroups["rest"] = g
	if !SourcesAtCapFits(m, "rest") {
		t.Error("24 sources at 30 s fit the share")
	}
	g.SourcesAtCap = 25
	m.RateGroups["rest"] = g
	if SourcesAtCapFits(m, "rest") || SourcesAtCapFits(m, "none") {
		t.Error("over budget, or an unknown group, fits")
	}
}

func FuzzEventClass(f *testing.F) {
	for _, s := range []string{`"chat"`, `{"class":"comment","cap_s":30}`, `{"class":"x","y":1}`, `[1]`, `null`, `"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var e EventClass
		if err := json.Unmarshal([]byte(s), &e); err != nil {
			return
		}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		var again EventClass
		if err := json.Unmarshal(b, &again); err != nil || again != e {
			t.Fatalf("EventClass %q does not round-trip", s)
		}
	})
}

// variantManifest is the sample with a user-scoped route on the issue list and one variant of the issue kind that
// polls it for {"involvement": "assignee"}.
func variantManifest(t *testing.T) Manifest {
	t.Helper()
	m := load(t, "watches")
	m.Ops[0].Routes = append(m.Ops[0].Routes, Route{Method: "GET", Path: "/api/issues"})
	w := m.Watches["sample.issue.changed"]
	w.Variants = []PollVariant{{When: map[string]string{"involvement": "assignee"},
		Request: PollRequest{Method: "GET", Path: "/api/issues",
			Query: map[string]string{"scope": "assigned_to_me", "updated_after": "{cursor.since}"}}}}
	m.Watches["sample.issue.changed"] = w
	return m
}

// Request variants (WatchSpec.Variants) lint clean when each is a route of the op, names its arguments and keeps
// the kind's method, slot, base and cursor placeholders; every rule refuses its violation.
func TestWatchVariantsLint(t *testing.T) {
	for _, fd := range Lint(variantManifest(t)) {
		if strings.HasPrefix(fd.Code, "watch_") {
			t.Errorf("clean variant: %v", fd)
		}
	}
	variant := func(m *Manifest, f func(v *PollVariant)) {
		w := m.Watches["sample.issue.changed"]
		f(&w.Variants[0])
		m.Watches["sample.issue.changed"] = w
	}
	cases := []struct {
		code string
		mut  func(m *Manifest)
	}{
		{"watch_variant_when", func(m *Manifest) { variant(m, func(v *PollVariant) { v.When = nil }) }},
		{"watch_variant_when", func(m *Manifest) { variant(m, func(v *PollVariant) { v.When["involvement"] = "{args.x}" }) }},
		{"watch_variant_when", func(m *Manifest) { variant(m, func(v *PollVariant) { v.When["involvement"] = "" }) }},
		{"watch_variant_when", func(m *Manifest) { variant(m, func(v *PollVariant) { v.When["Bad-Name"] = "x" }) }},
		{"watch_variant_when", func(m *Manifest) { variant(m, func(v *PollVariant) { v.When["involvement"] = "a\nb" }) }},
		{"watch_variant_request", func(m *Manifest) { variant(m, func(v *PollVariant) { v.Request.Method = "HEAD" }) }},
		{"watch_variant_request", func(m *Manifest) { variant(m, func(v *PollVariant) { v.Request.Base = "https://x/" }) }},
		{"watch_request_route", func(m *Manifest) { variant(m, func(v *PollVariant) { v.Request.Path = "/api/everything" }) }},
		{"watch_request_placeholder", func(m *Manifest) {
			variant(m, func(v *PollVariant) { v.Request.Query["x"] = "{config.host}" })
		}},
		{"watch_variant_args", func(m *Manifest) {
			variant(m, func(v *PollVariant) { v.Request.Query["project"] = "{args.project}" })
		}},
		{"watch_variant_cursor", func(m *Manifest) {
			variant(m, func(v *PollVariant) { delete(v.Request.Query, "updated_after") })
		}},
		{"watch_variant_cursor", func(m *Manifest) {
			variant(m, func(v *PollVariant) { v.Request.Query["page"] = "{cursor.page}" })
		}},
		// A variant that takes any project but doesn't put it in its request would poll every project for a
		// watch whose policy decision named one.
		{"watch_variant_args", func(m *Manifest) {
			variant(m, func(v *PollVariant) { v.When["project"] = VariantAny })
		}},
		// A start request can't vary with the variants.
		{"watch_variant_start", func(m *Manifest) {
			w := m.Watches["sample.issue.changed"]
			w.Cursor.Start = &PollStart{Request: PollRequest{Method: "GET", Path: "/api/issues"}, From: "/token"}
			m.Watches["sample.issue.changed"] = w
		}},
		{"watch_variant_duplicate", func(m *Manifest) {
			w := m.Watches["sample.issue.changed"]
			w.Variants = append(w.Variants, w.Variants[0])
			m.Watches["sample.issue.changed"] = w
		}},
	}
	for _, c := range cases {
		m := variantManifest(t)
		c.mut(&m)
		if got := codes(Lint(m)); !slices.Contains(got, c.code) {
			t.Errorf("%s: lint gave %v", c.code, got)
		}
	}
	// A fixed-value name may go unused: its value is the variant's fixed text (scope=assigned_to_me).
	m := variantManifest(t)
	if got := codes(Lint(m)); slices.Contains(got, "watch_variant_args") {
		t.Errorf("a fixed-value name refused: %v", got)
	}
}

func TestPollRequestArgNames(t *testing.T) {
	r := PollRequest{Path: "/p/{args.project}/{args.b}", Query: map[string]string{"q": "x {args.a} {args.project} {cursor.since}"},
		Body: json.RawMessage(`{"v":"{args.c}"}`)}
	if got := r.ArgNames(); !slices.Equal(got, []string{"a", "b", "c", "project"}) {
		t.Errorf("ArgNames = %v", got)
	}
	if got := (PollRequest{Path: "/x"}).ArgNames(); got != nil {
		t.Errorf("no placeholders: %v", got)
	}
}
