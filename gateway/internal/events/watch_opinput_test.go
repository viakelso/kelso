package events

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// firstParty is every first-party connector's catalog source, from its embedded manifest.
func firstParty(t *testing.T) []catalog.Source {
	t.Helper()
	var out []catalog.Source
	for _, c := range []kit.Connector{github.Connector(), gitlab.Connector(), google.Connector(), atlassian.Connector(),
		linear.Connector(), mattermost.Connector(), notion.Connector(), slack.Connector(), telegram.Connector()} {
		mf, err := manifests.Get(c.ID, c.Major)
		if err != nil {
			t.Fatal(err)
		}
		m, err := manifest.Decode(mf.JSON)
		if err != nil {
			t.Fatal(err)
		}
		m.ProviderRules = nil // a service's rule begins on a day; this test holds on any
		out = append(out, catalog.Source{Connector: c, Manifest: m, Digest: mf.Digest})
	}
	return out
}

// watchSamples are valid watch arguments of every first-party watch kind, with the connection facts (account and
// config) its canonicalisation needs.
var watchSamples = map[string]struct {
	args    map[string]any
	account string
	config  map[string]string
}{
	"github.issue.changed":          {args: map[string]any{"owner": "kelso-test", "name": "repo"}},
	"github.pull.changed":           {args: map[string]any{"owner": "kelso-test", "name": "repo"}},
	"github.notification.received":  {args: map[string]any{}},
	"gitlab.issue.changed":          {args: map[string]any{"project": float64(42)}},
	"gitlab.mr.changed":             {args: map[string]any{"project": float64(42)}},
	"gitlab.note.created":           {args: map[string]any{"project": float64(42)}},
	"gitlab.todo.changed":           {args: map[string]any{}},
	"google.mail.message.received":  {args: map[string]any{"label": "INBOX"}},
	"google.calendar.event.changed": {args: map[string]any{"calendar": "primary"}, account: "owner@kelso.test"},
	"atlassian.jira.issue.changed": {args: map[string]any{"project": "10000"}, config: map[string]string{"host": "kelso-test.atlassian.net"},
		account: "https://kelso-test.atlassian.net/rest/api/3/user?accountId=5b10ac8d82e05b22cc7d4ef5"},
	"linear.issue.changed":         {args: map[string]any{"team": "KEL"}},
	"linear.comment.created":       {args: map[string]any{"team": "KEL"}},
	"linear.notification.received": {args: map[string]any{}},
	"mattermost.post.created": {args: map[string]any{"channel_id": "4xp9fdt77pncbef59f4k1qe83o"},
		config: map[string]string{"host": "mm.kelso.test"}},
	"mattermost.post.mentioned": {args: map[string]any{"channel_id": "4xp9fdt77pncbef59f4k1qe83o"},
		config: map[string]string{"host": "mm.kelso.test"}},
	"mattermost.post.dm_created":      {args: map[string]any{}, config: map[string]string{"host": "mm.kelso.test"}},
	"mattermost.post.mention_created": {args: map[string]any{}, config: map[string]string{"host": "mm.kelso.test"}},
	"mattermost.post.changed": {args: map[string]any{"channel_id": "4xp9fdt77pncbef59f4k1qe83o"},
		config: map[string]string{"host": "mm.kelso.test"}},
	"mattermost.post.account_changed":    {args: map[string]any{}, config: map[string]string{"host": "mm.kelso.test"}},
	"slack.message.changed":              {args: map[string]any{"channel": "C0KELSOGEN"}, account: "T0KELSO01:U0KELSOUSR"},
	"slack.message.reacted":              {args: map[string]any{"channel": "D0KELSODM"}, account: "T0KELSO01:U0KELSOUSR"},
	"slack.message.account_changed":      {args: map[string]any{}, account: "T0KELSO01:U0KELSOUSR"},
	"slack.message.account_reacted":      {args: map[string]any{}, account: "T0KELSO01:U0KELSOUSR"},
	"notion.page.changed":                {args: map[string]any{}},
	"slack.message.mentioned":            {args: map[string]any{"channel": "C0KELSOGEN"}, account: "T0KELSO01:U0KELSOUSR"},
	"slack.message.mention_created":      {args: map[string]any{}, account: "T0KELSO01:U0KELSOUSR"},
	"slack.message.created":              {args: map[string]any{"channel": "C0KELSOGEN"}, account: "T0KELSO01:U0KELSOUSR"},
	"slack.dm.message.created":           {args: map[string]any{}, account: "T0KELSO01:U0KELSOUSR"},
	"slack.thread.changed":               {args: map[string]any{"channel": "C0KELSOGEN", "ts": "1700000000.000100"}, account: "T0KELSO01:U0KELSOUSR"},
	"telegram.update.received":           {args: map[string]any{"chat_id": float64(-1001234567890)}},
	"telegram.update.membership_changed": {args: map[string]any{}},
}

// TestEveryWatchKindDescribes: every first-party watch kind's canonical arguments, through its op input mapping
// (kit.WatchOpInput), are an input its read op's real Describe accepts, so a watch of every kind can be created.
// Slack's kinds canonicalise to a team the ops don't take, so without the mapping every slack watch would be
// invalid_input.
func TestEveryWatchKindDescribes(t *testing.T) {
	srcs := firstParty(t)
	kinds, err := NewWatchKinds(srcs...)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(srcs...)
	if err != nil {
		t.Fatal(err)
	}
	var cs jiraConns
	seen := map[string]bool{}
	for _, src := range srcs {
		for _, wk := range src.Connector.Watches {
			name := wk.Spec().Kind
			seen[name] = true
			s, ok := watchSamples[name]
			if !ok {
				t.Errorf("%s: no sample arguments", name)
				continue
			}
			cs = append(cs, catalog.Connection{Ref: core.ConnectionRef{ID: core.ConnectionID("con_" + name), Label: name,
				Connector: src.Connector.ID, Scope: "shared"}, Major: src.Connector.Major, Status: catalog.StatusActive,
				Config: s.config, AccountID: s.account,
				// Unprobed accounts of Slack and Mattermost count as persons (catalog.PersonShared): allowed shared.
				SharedPersonAllowed: true})
		}
	}
	for name := range watchSamples {
		if !seen[name] {
			t.Errorf("sample of %s, which no connector declares", name)
		}
	}
	rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: cs, Router: &fakes.BrokerRouter{Broker: "brk_x"},
		Signer: noSigner{}, Cursors: zeroKey{}, Issuer: "https://gw.test"})
	if err != nil {
		t.Fatal(err)
	}
	cat := catalog.New(reg, cs, nil)
	pol := &lastDescriptor{}
	w := &Watches{cfg: WatchConfig{Catalog: cat, Describer: rt, Policy: pol, Clock: core.SystemClock{}}}
	p := core.Principal{Workspace: "wsp_t", ID: "usr_a", Kind: "user", Scopes: []string{core.ScopeOpsRead},
		Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	ctx := context.Background()
	for _, c := range cs {
		name := c.Ref.Label
		k, err := kinds.Kind(c.Ref.Connector, c.Major, name)
		if err != nil {
			t.Fatal(err)
		}
		s := watchSamples[name]
		js, _, err := canonicalize(ctx, k, c.Ref, c.AccountID, c.Config, s.args)
		if err != nil {
			t.Errorf("%s: canonicalize: %v", name, err)
			continue
		}
		pol.d = core.Descriptor{}
		d, err := w.evaluate(ctx, p, c.Ref, k, js, nil)
		if err != nil || d.Outcome != core.OutcomeAllow {
			t.Errorf("%s: args %s: %v %+v", name, js, err, d)
			continue
		}
		if pol.d.Op == nil || pol.d.Op.ID != k.OpID || pol.d.Ctx == nil || !pol.d.Ctx.Watch {
			t.Errorf("%s: descriptor op %v ctx %+v", name, pol.d.Op, pol.d.Ctx)
		}
	}
}

// TestSlackWatchCreatedThroughGateway: slack.message.created through Watches.Create with the real catalog and op
// runtime over the store: canonical arguments with the connection's team, policy deciding slack.message.list on the
// channel (no team), the source recorded with the team. Describing the op with the canonical arguments instead would
// refuse every slack watch with invalid_input ("input: has an unknown field").
func TestSlackWatchCreatedThroughGateway(t *testing.T) {
	w := newWorld(t)
	var group string
	w.q(func(q *store.Queries) error {
		rows, err := q.ConnectionGet(w.ctx, string(w.wsp), string(w.con))
		if err == nil && len(rows) == 1 {
			group = *rows[0].BrokerGroupID
		}
		return err
	})
	con := core.ConnectionID(ids.New(ids.PrefixConnection))
	w.q(func(q *store.Queries) error {
		_, err := q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: string(con),
			Label: "chat", Connector: "slack", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: &group,
			Config: json.RawMessage(`{}`), Status: "active", Health: "ok", Origin: "tunnel", Now: w.clock.Now()})
		return err
	})
	srcs := firstParty(t)
	kinds, err := NewWatchKinds(srcs...)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(srcs...)
	if err != nil {
		t.Fatal(err)
	}
	cs := jiraConns{{Ref: core.ConnectionRef{ID: con, Label: "chat", Connector: "slack", Scope: "shared"}, Major: 1,
		Status: catalog.StatusActive, Config: map[string]string{}, AccountID: "T0KELSO01:U0KELSOUSR",
		SharedPersonAllowed: true}} // an unprobed account counts as a person (catalog.PersonShared)
	rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: cs, Router: &fakes.BrokerRouter{Broker: "brk_x"},
		Signer: noSigner{}, Cursors: zeroKey{}, Issuer: "https://gw.test"})
	if err != nil {
		t.Fatal(err)
	}
	sources, err := NewSources(SourceConfig{Tx: w.st.WithWorkspace, Kinds: kinds, Tunnel: w.tunnel, Audit: w.audit, Clock: w.clock, InUse: core.AlwaysInUse})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sources.Wait)
	pol := &lastDescriptor{}
	watches, err := NewWatches(WatchConfig{Tx: w.st.WithWorkspace, Kinds: kinds, Catalog: catalog.New(reg, cs, nil),
		Describer: rt, Policy: pol, Sources: sources, Audit: w.audit, Clock: w.clock, InUse: core.AlwaysInUse,
		Standing: w.standsNow, PolicyVersion: w.deciding, Ceiling: core.NoCeiling})
	if err != nil {
		t.Fatal(err)
	}
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt, err := watches.Create(w.ctx, p, core.WatchRequest{Connection: string(con), Kind: slack.KindMessageCreated,
		Args: map[string]any{"channel": "C0KELSOGEN"}, Events: []string{"message.created"}, Subscription: sub})
	if err != nil {
		t.Fatal(err)
	}
	if wt.Status != core.WatchActive {
		t.Fatalf("watch = %+v", wt)
	}
	d := pol.d
	if d.Op == nil || d.Op.ID != "slack.message.list" || d.Ctx == nil || !d.Ctx.Watch ||
		d.Args["channel"] != "C0KELSOGEN" || d.Args["team"] != nil || !slices.Equal(d.Targets["channel"], []string{"C0KELSOGEN"}) {
		t.Fatalf("descriptor op %v ctx %+v args %v targets %v", d.Op, d.Ctx, d.Args, d.Targets)
	}
	if a, err := brokerlocal.DecodeArgs(w.source(wt.Source).Args); err != nil || len(a) != 2 ||
		a["channel"] != "C0KELSOGEN" || a["team"] != "T0KELSO01" {
		t.Fatalf("source args %v %v", a, err)
	}
	// A team naming another workspace is still refused by the kind.
	_, err = watches.Create(w.ctx, p, core.WatchRequest{Connection: string(con), Kind: slack.KindMessageCreated,
		Args: map[string]any{"channel": "C0KELSOGEN", "team": "T0OTHER01"}, Events: []string{"message.created"}, Subscription: sub})
	if codeOf(err) != problem.InvalidInput {
		t.Fatalf("another team: %v", err)
	}
	// A DM watch beside channel watches. A source at a 30 s cap is polled every 25 s less its poll's duration
	// (latency.PollRate allows 0.5 s a request); the DM fan-out source sends 6 requests every 22 s, 5 of them from the
	// history group (its recency search is the search group's): 0.23 a second of history's 0.415, so it and 4 channel
	// sources (1/24 each) fit, and a 5th channel is over the poll budget (counted per cap, 6 would be admitted and
	// their polls would miss the cap). A DM poll of 12 requests would leave no room for even the channel watch above.
	if _, err := watches.Create(w.ctx, p, core.WatchRequest{Connection: string(con), Kind: slack.KindDMMessageCreated,
		Args: map[string]any{}, Events: []string{"message.created"}, Subscription: sub}); err != nil {
		t.Fatalf("a DM watch beside a channel watch: %v", err)
	}
	for i := 2; i <= 5; i++ {
		_, err := watches.Create(w.ctx, p, core.WatchRequest{Connection: string(con), Kind: slack.KindMessageCreated,
			Args: map[string]any{"channel": fmt.Sprintf("C0KELSOCH%d", i)}, Events: []string{"message.created"}, Subscription: sub})
		switch {
		case i <= 4 && err != nil:
			t.Fatalf("channel watch %d beside the DM watch: %v", i, err)
		case i == 5 && (codeOf(err) != problem.LimitExceeded || detailOf(err) != problem.LimitPollBudget):
			t.Fatalf("channel watch 5 beside the DM watch: %v, want limit_exceeded poll_budget", err)
		}
	}
}

// TestTelegramChatThroughBatchDecode: a telegram.update.received source's arguments go through the batch path as
// the intake runs it: canonicalised, stored as dCBOR, decoded (brokerlocal.DecodeArgs, which gives a positive integer
// as uint64) and handed to Normalize. A private chat's positive id comes back a uint64, which the kind must take:
// refusing it would reject every batch of a private-chat watch as malformed.
func TestTelegramChatThroughBatchDecode(t *testing.T) {
	kinds, err := NewWatchKinds(firstParty(t)...)
	if err != nil {
		t.Fatal(err)
	}
	k, err := kinds.Kind("telegram", telegram.Major, telegram.KindUpdateReceived)
	if err != nil {
		t.Fatal(err)
	}
	for _, chat := range []int64{5, 1<<53 - 1, -1001234567890} {
		_, cb, err := canonicalize(context.Background(), k, core.ConnectionRef{ID: "con_tg", Connector: "telegram"}, "", nil,
			map[string]any{"chat_id": float64(chat)})
		if err != nil {
			t.Fatalf("%d: canonicalize: %v", chat, err)
		}
		args, err := brokerlocal.DecodeArgs(cb)
		if err != nil {
			t.Fatal(err)
		}
		page := []byte(`{"ok":true,"result":[{"update_id":7,"message":{"message_id":1,"date":1765000000,` +
			`"chat":{"id":` + strconv.FormatInt(chat, 10) + `,"type":"private"},"text":"hello"}},` +
			`{"update_id":8,"message":{"message_id":2,"date":1765000001,"chat":{"id":42,"type":"private"},"text":"other"}}]}`)
		out, _, err := normalizePages(context.Background(), k, kit.Connection{ID: "con_tg", Connector: "telegram"}, args,
			[][]byte{page}, nil)
		if err != nil || len(out) != 1 {
			t.Fatalf("%d (args %T): %d events, %v", chat, args["chat_id"], len(out), err)
		}
	}
}
