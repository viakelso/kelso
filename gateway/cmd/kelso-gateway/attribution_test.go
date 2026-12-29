package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/attribution"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/events"
)

// offlineCtx is a kit.Ctx that sends nothing: every request gets answer (a 200 JSON body), or fails when there is
// none. Jira's canonicaliser reads the project, to pin its id; GitHub's writes read the repository, to pin its id.
type offlineCtx struct {
	context.Context
	account string
	answer  string
}

func (c offlineCtx) Request(method, tpl string, opts ...kit.RequestOption) *kit.Request {
	return &kit.Request{}
}
func (c offlineCtx) Do(_ *kit.Request, out any) error {
	if c.answer == "" {
		return errors.New("offline")
	}
	return json.Unmarshal([]byte(c.answer), out)
}
func (c offlineCtx) DoRaw(*kit.Request) (*kit.Response, error) {
	if c.answer == "" {
		return nil, errors.New("offline")
	}
	return &kit.Response{Status: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(c.answer)}, nil
}

// Read answers a declared read like DoRaw (GitHub's writes look up the repository's id with github.repo.get).
func (c offlineCtx) Read(_ string, req *kit.Request) (*kit.Response, error) { return c.DoRaw(req) }

func (c offlineCtx) Connection() kit.Connection {
	return kit.Connection{ID: "con_test", Connector: "test", Account: c.account,
		Config: map[string]string{"host": "acme.atlassian.net"}} // a Jira Cloud site; other connectors ignore it
}

// TestWriteKeysMatchEventKeys: for every first-party kind with subject args and a write op among its subject's ops, an
// app that calls the op with an event's subject.args (plus the op's other fields) gets the write mark key of that
// event's item. The event side runs the kind's own canonicaliser on watch arguments in a non-canonical spelling; the
// write side runs the op's own Describe. A canonicaliser change on either side that breaks actor.via for a connector
// fails here.
func TestWriteKeysMatchEventKeys(t *testing.T) {
	reg, _, srcs, err := registry()
	if err != nil {
		t.Fatal(err)
	}
	kinds, err := events.NewWatchKinds(srcs...)
	if err != nil {
		t.Fatal(err)
	}
	ix := writeIndex(srcs)
	const con = core.ConnectionID("con_test")
	cases := []struct {
		kind, op string
		watch    map[string]any
		item     string
		extra    map[string]any
		account  string
		answer   string // the service's answer to a canonicaliser's lookup
	}{
		{"github.issue.changed", "github.issue.comment.create", map[string]any{"owner": "Acme-Co", "name": "API.Server"},
			`{"id": 9001, "number": 118}`, map[string]any{"body": "hi"}, "", `{"id": 1296269, "full_name": "acme-co/api.server"}`},
		{"github.pull.changed", "github.issue.comment.create", map[string]any{"owner": "Acme-Co", "name": "API.Server"},
			`{"id": 9002, "number": 119}`, map[string]any{"body": "hi"}, "", `{"id": 1296269, "full_name": "acme-co/api.server"}`},
		{"gitlab.issue.changed", "gitlab.issue.close", map[string]any{"project": 42}, `{"id": 7, "project_id": 42, "iid": 118}`, nil, "", ""},
		{"gitlab.mr.changed", "gitlab.mr.close", map[string]any{"project": 42}, `{"id": 8, "project_id": 42, "iid": 12}`, nil, "", ""},
		{"atlassian.jira.issue.changed", "atlassian.jira.issue.comment.create", map[string]any{"project": 10000},
			`{"id": "10042", "project_id": "10000", "key": "ENG-7"}`, map[string]any{"body": "hi"}, "", `{"id": "10000", "key": "ENG"}`},
		{"linear.issue.changed", "linear.comment.create", map[string]any{"team": "eng"}, `{"id": "x", "identifier": "ENG-12"}`,
			map[string]any{"body": "hi"}, "", ""},
		{"linear.comment.created", "linear.reaction.create", map[string]any{"team": "eng"},
			`{"id": "0b6c2f1e-1a2b-4c3d-8e9f-0123456789ab", "issue": "ENG-12"}`, map[string]any{"emoji": "eyes"}, "", ""},
		{"slack.message.created", "slack.message.update", map[string]any{"channel": "C0123ABCD"}, `{"ts": "1768469400.000100"}`,
			map[string]any{"text": "edited"}, "T0123ABCD:U0123ABCD", ""},
		{"slack.message.mentioned", "slack.message.update", map[string]any{"channel": "C0123ABCD"}, `{"ts": "1768469400.000100"}`,
			map[string]any{"text": "edited"}, "T0123ABCD:U0123ABCD", ""},
		{"slack.message.mention_created", "slack.message.update", map[string]any{},
			`{"channel": "C0123ABCD", "ts": "1768469400.000100"}`, map[string]any{"text": "edited"}, "T0123ABCD:U0123ABCD", ""},
		{"slack.dm.message.created", "slack.message.update", map[string]any{},
			`{"channel": "D0123ABCD", "ts": "1768469400.000100"}`, map[string]any{"text": "edited"}, "T0123ABCD:U0123ABCD", ""},
		{"slack.message.changed", "slack.message.update", map[string]any{"channel": "C0123ABCD"},
			`{"channel": "C0123ABCD", "ts": "1768469400.000100"}`, map[string]any{"text": "edited"}, "T0123ABCD:U0123ABCD", ""},
		{"slack.message.reacted", "slack.reaction.add", map[string]any{"channel": "C0123ABCD"},
			`{"channel": "C0123ABCD", "ts": "1768469400.000100"}`, map[string]any{"name": "eyes"}, "T0123ABCD:U0123ABCD", ""},
		{"slack.message.account_changed", "slack.message.update", map[string]any{},
			`{"channel": "D0123ABCD", "ts": "1768469400.000100"}`, map[string]any{"text": "edited"}, "T0123ABCD:U0123ABCD", ""},
		{"slack.message.account_reacted", "slack.reaction.add", map[string]any{},
			`{"channel": "D0123ABCD", "ts": "1768469400.000100"}`, map[string]any{"name": "eyes"}, "T0123ABCD:U0123ABCD", ""},
		// The subject's ts is the op's alias of timestamp: the descriptor carries timestamp (the canonical input).
		{"slack.thread.changed", "slack.reaction.add", map[string]any{"channel": "C0123ABCD", "ts": "1768469400.000100"},
			`{"ts": "1768469400.000100"}`, map[string]any{"name": "eyes"}, "T0123ABCD:U0123ABCD", ""},
		{"gitlab.todo.changed", "gitlab.todo.done", map[string]any{}, `{"id": 77, "project_id": 42}`, nil, "", ""},
		{"linear.notification.received", "linear.comment.create", map[string]any{},
			`{"id": "0b6c2f1e-1a2b-4c3d-8e9f-0123456789ac", "issue": "ENG-12"}`, map[string]any{"body": "hi"}, "", ""},
		{"mattermost.post.created", "mattermost.post.react", map[string]any{"channel_id": "kelsochan00000000000000001"},
			`{"id": "kelsopost00000000000000302", "channel_id": "kelsochan00000000000000001"}`,
			map[string]any{"emoji_name": "eyes"}, "kelsouser00000000000000001", ""},
		{"mattermost.post.mentioned", "mattermost.post.react", map[string]any{"channel_id": "kelsochan00000000000000001"},
			`{"id": "kelsopost00000000000000302", "channel_id": "kelsochan00000000000000001"}`,
			map[string]any{"emoji_name": "eyes"}, "kelsouser00000000000000001", ""},
		{"mattermost.post.dm_created", "mattermost.post.react", map[string]any{},
			`{"id": "kelsopost00000000000000302", "channel_id": "kelsochan00000000000000001"}`,
			map[string]any{"emoji_name": "eyes"}, "kelsouser00000000000000001", ""},
		{"mattermost.post.mention_created", "mattermost.post.react", map[string]any{},
			`{"id": "kelsopost00000000000000302", "channel_id": "kelsochan00000000000000001"}`,
			map[string]any{"emoji_name": "eyes"}, "kelsouser00000000000000001", ""},
		{"mattermost.post.changed", "mattermost.post.react", map[string]any{"channel_id": "kelsochan00000000000000001"},
			`{"id": "kelsopost00000000000000302", "channel_id": "kelsochan00000000000000001"}`,
			map[string]any{"emoji_name": "eyes"}, "kelsouser00000000000000001", ""},
		{"mattermost.post.account_changed", "mattermost.post.react", map[string]any{},
			`{"id": "kelsopost00000000000000302", "channel_id": "kelsochan00000000000000001"}`,
			map[string]any{"emoji_name": "eyes"}, "kelsouser00000000000000001", ""},
		{"notion.page.changed", "notion.comment.create", map[string]any{}, `{"id": "1a2b3c4d-1a2b-4c3d-8e9f-0123456789ab"}`,
			map[string]any{"body": "hi"}, "", ""},
	}
	covered := map[string]bool{}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			covered[c.kind] = true
			connector := c.kind[:slices.Index([]byte(c.kind), '.')]
			k, err := kinds.Kind(connector, 1, c.kind)
			if err != nil {
				t.Fatal(err)
			}
			ctx := offlineCtx{Context: context.Background(), account: c.account, answer: c.answer}
			args, err := k.Impl.Canonicalize(ctx, c.watch)
			if err != nil {
				t.Fatalf("canonicalize: %v", err)
			}
			sa, ok := attribution.SubjectArgs(k.Spec.Subject, args, json.RawMessage(c.item))
			if !ok {
				t.Fatalf("no subject args from %v and %s", args, c.item)
			}
			f, ok := attribution.Fields(sa)
			if !ok {
				t.Fatalf("fields of %v", sa)
			}
			want := attribution.Key(con, k.Item, f)

			// The app calls the op with subject.args as the event carries them (JSON numbers and strings).
			in := map[string]any{}
			b, _ := json.Marshal(sa)
			if err := json.Unmarshal(b, &in); err != nil {
				t.Fatal(err)
			}
			maps.Copy(in, c.extra)
			input, _ := json.Marshal(in)
			e, ok := reg.Op(connector, 1, c.op, 0)
			if !ok {
				t.Fatalf("no op %s", c.op)
			}
			d, err := e.Impl.Describe(ctx, input)
			if err != nil {
				t.Fatalf("describe %s: %v", input, err)
			}
			desc := core.Descriptor{Connection: core.ConnectionRef{ID: con, Connector: connector},
				Op: &core.OpRef{ID: e.Op.ID, Version: e.Op.Version, Kind: e.Op.Kind}, Args: d.Args, Targets: d.Targets}
			if got := ix.WriteKeys(desc); !slices.Contains(got, want) {
				t.Fatalf("write keys %x don't include the event's %x (args %v, targets %v)", got, want, d.Args, d.Targets)
			}
		})
	}
	// Every kind whose subject lists a write op is covered.
	for _, s := range srcs {
		for name, w := range s.Manifest.Watches {
			if w.Subject == nil || len(w.Subject.Args) == 0 {
				continue
			}
			for _, op := range w.Subject.Ops {
				if o, ok := reg.Op(s.Manifest.ID, 1, op, 0); ok && o.Op.Kind == "write" && !covered[name] {
					t.Errorf("%s has a write op (%s) but no case here", name, op)
					break
				}
			}
		}
	}
}
