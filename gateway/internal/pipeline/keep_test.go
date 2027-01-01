package pipeline_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	cfakes "viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/notify"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// keeps is a pipeline.KeepStore in memory.
type keeps struct {
	mu    sync.Mutex
	items map[string]store.KeptPutParams // op/item
	// tentatives and pends are the tentative records and pending fields committed, in order; onTentative is told
	// of each as it commits.
	tentatives  []store.KeptPutParams
	pends       []string // item: fields
	retracted   []string // items
	onTentative func()
	// closed is a workspace that is being deleted: the database then takes only an item of a call, or under a key, it has.
	closed bool
	// claimed is the item (op/item) a renewal is at work on.
	claimed string
}

func (k *keeps) Keep(_ context.Context, _ *store.Queries, it store.KeptPutParams) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	known := !k.closed
	for key, old := range k.items {
		known = known || old.CallID == it.CallID || key == it.Op+"/"+it.Item
	}
	if !known {
		return errors.New("the workspace is being deleted")
	}
	k.items[it.Op+"/"+it.Item] = it
	return nil
}

func (k *keeps) Renewed(_ context.Context, _ *store.Queries, _ core.WorkspaceID, _ core.ConnectionID, op, item string, call core.CallID) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if it, ok := k.items[op+"/"+item]; ok {
		it.CallID = string(call)
		k.items[op+"/"+item] = it
	}
	return nil
}

func (k *keeps) Unkeep(_ context.Context, _ *store.Queries, _ core.WorkspaceID, _ core.ConnectionID, op, item string, match json.RawMessage) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	it, ok := k.items[op+"/"+item]
	if !ok {
		return nil
	}
	var in, want map[string]any
	_ = json.Unmarshal(it.Input, &in)
	if len(match) > 0 {
		if err := json.Unmarshal(match, &want); err != nil {
			return err
		}
	}
	for f, v := range want { // as input @> match
		if !reflect.DeepEqual(in[f], v) {
			return nil
		}
	}
	delete(k.items, op+"/"+item)
	return nil
}

func (k *keeps) Taken(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, op, item string, match json.RawMessage) error {
	k.mu.Lock()
	claimed := k.claimed == op+"/"+item
	k.mu.Unlock()
	if claimed {
		return nil
	}
	return k.Unkeep(ctx, q, wsp, con, op, item, match)
}

func (k *keeps) Tentative(_ context.Context, _ core.WorkspaceID, it store.KeptPutParams) error {
	k.mu.Lock()
	k.items[it.Op+"/"+it.Item] = it
	k.tentatives = append(k.tentatives, it)
	f := k.onTentative
	k.mu.Unlock()
	if f != nil {
		f()
	}
	return nil
}

func (k *keeps) Retract(_ context.Context, _ core.WorkspaceID, _ core.ConnectionID, op, item string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.items, op+"/"+item)
	k.retracted = append(k.retracted, item)
	return nil
}

func (k *keeps) Pend(_ context.Context, _ core.WorkspaceID, _ core.ConnectionID, op, item string, was, fields json.RawMessage) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	it, ok := k.items[op+"/"+item]
	if !ok || !jsonEqual(it.Input, was) {
		return kelso.New(problem.Conflict, "kept item changed")
	}
	in := map[string]any{}
	_ = json.Unmarshal(it.Input, &in)
	_ = json.Unmarshal(fields, &in)
	it.Input, _ = json.Marshal(in)
	k.items[op+"/"+item] = it
	k.pends = append(k.pends, item+": "+string(fields))
	return nil
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

func (k *keeps) ids() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for id := range k.items {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// Kept items (keep.go) through the pipeline, against the Slack fake: a draft saved through kelso is recorded
// tentatively before Slack is asked, then kept (its renew op's input, renew time and the creating chain); the renew op
// is the keeper's alone; a renewal the keeper runs is decided by KeeperRule without the policy, audited as a renewal,
// pends the copy's post time on the item first, and replaces the old item with the renewed one under the creator's
// chain; a lost answer is reconciled from the pending post time or the tentative record; a renewal that finds the draft
// gone drops it; sending or deleting a draft drops it; only a renew op runs as a renewal.
func TestKeptDrafts(t *testing.T) {
	mf, err := manifests.Get(slack.ID, slack.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldReg(t, "slack", nil, reg)
	env := cfakes.Start(t)
	env.Clock.Set(time.Now()) // the op runtime's clock sets post_at; the fake checks it against its own
	w.router.Func = fakeBroker(env, "Bearer "+cfakes.SlackBotToken)
	var asked []string
	w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
		asked = append(asked, d.Op.ID)
		return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"allow-all"}}
	}
	kept := &keeps{items: map[string]store.KeptPutParams{}}
	used := 0
	p, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: w.cat, Runtime: w.rt, Planner: w.rt, Policy: w.policy,
		Approvals: w.approvals, Filter: w.filter, FieldMaps: w.cat, Audit: w.audit, Results: w.results, Keeps: kept,
		Used: func(context.Context, core.Principal) { used++ },
		Tx:   func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	call := func(op string, in map[string]any) (pipeline.CallResponse, error) {
		b, _ := json.Marshal(in)
		by := w.principal()
		by.WebSession = "wse_1"
		return p.Call(ctx, pipeline.CallRequest{Principal: by, Connection: "work-github", Op: op, Input: b})
	}
	general := cfakes.SlackGeneral
	// The tentative record commits before Slack is asked: nothing is scheduled yet when it does.
	scheduledAt := -1
	// The workspace's deletion begins right after: what Slack answers then is still recorded, or nobody would end the draft.
	kept.onTentative = func() { scheduledAt, kept.closed = len(env.Slack.Scheduled()), true }
	before := len(env.Slack.Scheduled())
	resp, err := call("slack.draft.create", map[string]any{"channel": general, "text": "Draft one", "thread_ts": "1768469400.000100"})
	if err != nil || resp.Status != pipeline.StatusOK {
		t.Fatalf("create: %v %+v", err, resp)
	}
	var d slack.Draft
	if err := json.Unmarshal(resp.Output, &d); err != nil {
		t.Fatal(err)
	}
	if scheduledAt != before || len(kept.tentatives) != 1 {
		t.Fatalf("tentative record: %d committed, with %d scheduled (before: %d)", len(kept.tentatives), scheduledAt, before)
	}
	tent := kept.tentatives[0]
	var tin map[string]string
	_ = json.Unmarshal(tent.Input, &tin)
	if tent.Consumer != "kelso" || tent.Op != "slack.draft.renew" || tent.Item != pipeline.TentativeItem(resp.Call) || tent.CallID != string(resp.Call) ||
		tin["channel"] != general || tin["pending_at"] != d.PostsAt || tin["posts_at"] != d.PostsAt || tin["digest"] != d.Digest ||
		tin["id"] != "" || !tent.RenewAt.After(time.Now()) || tent.RenewAt.After(time.Now().Add(pipeline.TentativeWait+time.Minute)) {
		t.Fatalf("tentative record %+v, input %v", tent, tin)
	}
	if used != 1 {
		t.Fatalf("creating a draft was %d uses of the access", used)
	}
	// The call succeeded: the tentative record gives way to the item.
	if got := kept.ids(); !slices.Equal(got, []string{"slack.draft.renew/" + d.ID}) {
		t.Fatalf("kept %v", got)
	}
	it := kept.items["slack.draft.renew/"+d.ID]
	renewAt, _ := time.Parse(time.RFC3339, d.RenewsAt)
	var in map[string]string
	_ = json.Unmarshal(it.Input, &in)
	if it.Consumer != "kelso" || !it.RenewAt.Equal(renewAt) || in["id"] != d.ID || in["channel"] != general || in["thread_ts"] != "1768469400.000100" ||
		in["posts_at"] != d.PostsAt || in["digest"] != d.Digest || len(in) != 5 || !slices.Equal(it.Chain, []string{string(w.user)}) || it.FamilyID != nil ||
		it.ConnectionID != string(w.conn.Ref.ID) || it.CallID != string(resp.Call) {
		t.Fatalf("kept item %+v, input %v", it, in)
	}

	// The renew op is the keeper's alone: an agent's call of it, whatever its input, finds no such op and sends
	// nothing.
	n := len(env.Slack.Scheduled())
	if _, err := call("slack.draft.renew", map[string]any{"channel": general, "id": d.ID, "posts_at": d.PostsAt, "digest": d.Digest}); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("an agent's renewal: %v", err)
	}
	if len(env.Slack.Scheduled()) != n {
		t.Fatal("an agent's renewal scheduled a copy")
	}

	// The keeper renews it as the keeper principal (the creator's lineage is gone): allowed by KeeperRule, the
	// policy not asked for the renewal (its declared read of the draft is a read like any); the renewed draft is kept under the creator's chain.
	keeper := core.Principal{Workspace: w.wsp, ID: "svc_kelsokeeperaaaaaaaaaaaaaa", Kind: "service",
		ActsFor: it.Consumer,
		Chain:   core.Chain{IDs: []core.PrincipalID{w.user, "svc_kelsokeeperaaaaaaaaaaaaaa"}}}
	asked = nil
	renewItem := func(op, item string, input json.RawMessage) (pipeline.RenewResult, error) {
		before := used
		res, err := p.Renew(ctx, pipeline.Renewal{Principal: keeper, Connection: w.conn.Ref.ID, Op: op, Item: item, Input: input,
			Chain: it.Chain, Family: it.FamilyID, Consumer: it.Consumer})
		if used != before { // the keeper goes on by itself: the access that made the draft would never end
			t.Fatalf("kelso's own renewal of %s counts as use", item)
		}
		return res, err
	}
	renew := func(op, item string, input json.RawMessage) (pipeline.CallResponse, bool, error) {
		res, err := renewItem(op, item, input)
		if res.Released != "" {
			t.Fatalf("%s released: %s", op, res.Released)
		}
		return res.Response, res.Executed, err
	}
	resp, ran, err := renew("slack.draft.renew", d.ID, it.Input)
	if err != nil || !ran || resp.Status != pipeline.StatusOK {
		t.Fatalf("renew: %v %v %+v", err, ran, resp)
	}
	var d2 slack.Draft
	_ = json.Unmarshal(resp.Output, &d2)
	if slices.Contains(asked, "slack.draft.renew") || resp.Decision.Outcome != core.OutcomeAllow || !slices.Equal(resp.Decision.Rules, []string{pipeline.KeeperRule}) {
		t.Fatalf("renewal decided by %v, policy asked for %v", resp.Decision, asked)
	}
	if got := kept.ids(); !slices.Equal(got, []string{"slack.draft.renew/" + d2.ID}) || d2.ID == d.ID || d2.ThreadTS != d.ThreadTS {
		t.Fatalf("after renewal: kept %v, renewed %+v", got, d2)
	}
	// Before scheduling the copy, the renewal pended its post time and its text's digest on the item it renewed.
	if want := d.ID + `: {"digest":"` + d.Digest + `","pending_at":"` + d2.PostsAt + `"}`; !slices.Equal(kept.pends, []string{want}) || len(kept.tentatives) != 1 {
		t.Fatalf("pends %v, tentatives %d; want %s", kept.pends, len(kept.tentatives), want)
	}
	if it2 := kept.items["slack.draft.renew/"+d2.ID]; it2.Consumer != "kelso" || !slices.Equal(it2.Chain, []string{string(w.user)}) {
		t.Fatalf("renewed item of %v for %q", it2.Chain, it2.Consumer)
	}
	es := w.audit.Entries()
	e := es[len(es)-1]
	if e.Event != "call.completed" || e.Fields["renewal"] == nil || e.Fields["consumer"] != "kelso" || e.Fields["access"] != nil ||
		e.Fields["chain"].(map[string]any)["leaf"] != "svc_kelsokeeperaaaaaaaaaaaaaa" {
		t.Fatalf("audit %+v", e)
	}

	kept.closed, kept.onTentative = false, nil // the renewal, too, was recorded while the workspace was being deleted

	// The old record again, with the pending post time (as when the renewal's audit failed after the copy was
	// made): the renewal adopts the copy, makes no other, and keeps it.
	pend := it
	in["pending_at"] = d2.PostsAt
	pend.Input, _ = json.Marshal(in)
	_ = kept.Keep(ctx, nil, pend)
	n = len(env.Slack.Scheduled())
	resp, ran, err = renew("slack.draft.renew", d.ID, pend.Input)
	var adopted slack.Draft
	_ = json.Unmarshal(resp.Output, &adopted)
	if err != nil || !ran || adopted.ID != d2.ID || len(env.Slack.Scheduled()) != n {
		t.Fatalf("renewing the old record: %v %v %+v", err, ran, adopted)
	}
	if got := kept.ids(); !slices.Equal(got, []string{"slack.draft.renew/" + d2.ID}) {
		t.Fatalf("after adopting: kept %v", got)
	}

	// A create whose answer kelso never recorded (the audit failed, or the gateway stopped): its tentative record
	// alone stays, and the keeper's renewal of it finds the draft by its post time and keeps it.
	resp, err = call("slack.draft.create", map[string]any{"channel": general, "text": "Draft lost"})
	if err != nil {
		t.Fatal(err)
	}
	var lost slack.Draft
	_ = json.Unmarshal(resp.Output, &lost)
	_ = kept.Unkeep(ctx, nil, w.wsp, w.conn.Ref.ID, "slack.draft.renew", lost.ID, nil)
	tent = kept.tentatives[len(kept.tentatives)-1]
	_ = kept.Keep(ctx, nil, tent)
	resp, ran, err = renew("slack.draft.renew", tent.Item, tent.Input)
	var found slack.Draft
	_ = json.Unmarshal(resp.Output, &found)
	if err != nil || !ran || found.ID != lost.ID || found.PostsAt != lost.PostsAt {
		t.Fatalf("renewing a tentative record: %v %v %+v", err, ran, found)
	}
	if got := kept.ids(); !slices.Equal(got, []string{"slack.draft.renew/" + d2.ID, "slack.draft.renew/" + lost.ID}) &&
		!slices.Equal(got, []string{"slack.draft.renew/" + lost.ID, "slack.draft.renew/" + d2.ID}) {
		t.Fatalf("after the tentative renewal: kept %v", got)
	}
	if _, err := call("slack.draft.delete", map[string]any{"channel": general, "id": lost.ID}); err != nil {
		t.Fatal(err)
	}
	// One whose draft was never made: not_found at execution; the record stays for the keeper, which drops it
	// after a second absence.
	_ = kept.Keep(ctx, nil, tent)
	if _, ran, err := renew("slack.draft.renew", tent.Item, tent.Input); !ran || !pipeline.Gone(err) {
		t.Fatalf("renewing a tentative record of no draft: %v %v", ran, err)
	}
	if _, ok := kept.items["slack.draft.renew/"+tent.Item]; !ok {
		t.Fatal("the tentative record was dropped at its first absence")
	}
	_ = kept.Unkeep(ctx, nil, w.wsp, w.conn.Ref.ID, "slack.draft.renew", tent.Item, nil)

	// Gone from Slack, and no copy: not_found at execution, and dropped.
	goneIn, _ := json.Marshal(map[string]string{"channel": general, "id": "Q0GONE", "posts_at": d2.PostsAt,
		"digest": slack.TextDigest("never saved")})
	_ = kept.Keep(ctx, nil, store.KeptPutParams{Op: "slack.draft.renew", Item: "Q0GONE", Input: goneIn})
	if _, ran, err := renew("slack.draft.renew", "Q0GONE", goneIn); !ran || kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("renewing a gone draft: %v %v", ran, err)
	}
	if got := kept.ids(); !slices.Equal(got, []string{"slack.draft.renew/" + d2.ID}) {
		t.Fatalf("after the gone renewal: kept %v", got)
	}
	// Rescheduled in Slack to post sooner than kelso's record: released, dropped, nothing scheduled; the result says
	// so for the keeper to tell the owner.
	var rec map[string]string
	_ = json.Unmarshal(kept.items["slack.draft.renew/"+d2.ID].Input, &rec)
	later, _ := time.Parse(time.RFC3339, rec["posts_at"])
	rec["posts_at"] = later.Add(24 * time.Hour).Format(time.RFC3339)
	soonerIn, _ := json.Marshal(rec)
	res, err := renewItem("slack.draft.renew", d2.ID, soonerIn)
	if err != nil || !res.Executed || res.Released == "" {
		t.Fatalf("released: %v %+v", err, res)
	}
	if got := kept.ids(); len(got) != 0 {
		t.Fatalf("after release: kept %v", got)
	}
	_ = kept.Keep(ctx, nil, store.KeptPutParams{Op: "slack.draft.renew", Item: d2.ID, Input: soonerIn})

	// Slack refuses a draft (the bot isn't in the conversation): nothing was made, and its tentative record is
	// retracted at once.
	held := kept.ids()
	if _, err := call("slack.draft.create", map[string]any{"channel": cfakes.SlackFinance, "text": "Never made"}); err == nil {
		t.Fatal("a draft in a conversation the bot isn't in")
	}
	if last := kept.tentatives[len(kept.tentatives)-1]; !slices.Equal(kept.retracted, []string{last.Item}) {
		t.Fatalf("retracted %v, the last tentative %s", kept.retracted, last.Item)
	}
	if got := kept.ids(); !slices.Equal(got, held) {
		t.Fatalf("after a refused create: kept %v, want %v", got, held)
	}

	// Only a renew op runs as a renewal.
	if _, ran, err := renew("slack.draft.create", "x", json.RawMessage(`{"channel":"`+general+`","text":"x"}`)); ran || kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("a renewal of slack.draft.create: %v %v", ran, err)
	}

	// Sending the draft ends it; so does deleting one.
	if _, err := call("slack.draft.send", map[string]any{"channel": general, "id": d2.ID}); err != nil {
		t.Fatal(err)
	}
	resp, err = call("slack.draft.create", map[string]any{"channel": general, "text": "Draft two"})
	if err != nil {
		t.Fatal(err)
	}
	var d3 slack.Draft
	_ = json.Unmarshal(resp.Output, &d3)
	if got := kept.ids(); !slices.Equal(got, []string{"slack.draft.renew/" + d3.ID}) {
		t.Fatalf("after send and create: kept %v", got)
	}
	// A delete or send naming the kept draft's id in another conversation (one that exists, or none) finds no such
	// draft there: not_found, and the kept draft is no news of it, so it stays kept (and scheduled in Slack).
	for _, op := range []string{"slack.draft.delete", "slack.draft.send"} {
		for _, ch := range []string{cfakes.SlackFinance, "C0NOWHERE"} {
			if _, err := call(op, map[string]any{"channel": ch, "id": d3.ID}); kelso.CodeOf(err) != problem.NotFound {
				t.Fatalf("%s of %s in %s: %v", op, d3.ID, ch, err)
			}
			if got := kept.ids(); !slices.Equal(got, []string{"slack.draft.renew/" + d3.ID}) {
				t.Fatalf("after %s in %s: kept %v", op, ch, got)
			}
		}
	}
	if _, err := call("slack.draft.delete", map[string]any{"channel": general, "id": d3.ID}); err != nil {
		t.Fatal(err)
	}
	if got := kept.ids(); len(got) != 0 {
		t.Fatalf("after delete: kept %v", got)
	}
	// Neither a delete nor a send of one that a renewal is at work on takes the record: the renewal may have made a copy. The
	// calls are another person's, whose declared reads have a limit of their own.
	call = func(op string, in map[string]any) (pipeline.CallResponse, error) {
		b, _ := json.Marshal(in)
		by := w.principal()
		by.Chain.IDs = append([]core.PrincipalID{"usr_another"}, by.Chain.IDs[1:]...)
		return p.Call(ctx, pipeline.CallRequest{Principal: by, Connection: "work-github", Op: op, Input: b})
	}
	for _, op := range []string{"slack.draft.delete", "slack.draft.send"} {
		for _, gone := range []bool{false, true} {
			resp, err := call("slack.draft.create", map[string]any{"channel": general, "text": "Draft under renewal"})
			if err != nil {
				t.Fatal(err)
			}
			var d slack.Draft
			_ = json.Unmarshal(resp.Output, &d)
			key := "slack.draft.renew/" + d.ID
			it := kept.items[key]
			if gone { // the renewal has deleted it already
				if _, err := call("slack.draft.delete", map[string]any{"channel": general, "id": d.ID}); err != nil {
					t.Fatal(err)
				}
				_ = kept.Keep(ctx, nil, it)
			}
			kept.claimed = key
			if _, err := call(op, map[string]any{"channel": general, "id": d.ID}); (kelso.CodeOf(err) == problem.NotFound) != gone {
				t.Fatalf("%s, gone %v: %v", op, gone, err)
			}
			if got := kept.ids(); !slices.Equal(got, []string{key}) {
				t.Fatalf("after %s during a renewal, gone %v: kept %v", op, gone, got)
			}
			// The renewal itself finds nothing left and drops it.
			if _, _, err := renew("slack.draft.renew", d.ID, it.Input); !pipeline.Gone(err) || len(kept.ids()) != 0 {
				t.Fatalf("the renewal after %s, gone %v: %v, kept %v", op, gone, err, kept.ids())
			}
			kept.claimed = ""
		}
	}
	// A send of a draft gone already (deleted in Slack) drops it too.
	_ = kept.Keep(ctx, nil, store.KeptPutParams{Op: "slack.draft.renew", Item: d.ID, Input: it.Input})
	if _, err := call("slack.draft.send", map[string]any{"channel": general, "id": d.ID}); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("sending a gone draft: %v", err)
	}
	if got := kept.ids(); len(got) != 0 {
		t.Fatalf("after sending a gone draft: kept %v", got)
	}

	// A renewal Slack answered, whose result then can't be screened (not_found from the gateway's own session
	// lookup): no news that the draft is gone. It stays kept, and the next renewal finds the copy and keeps that.
	resp, err = call("slack.draft.create", map[string]any{"channel": general, "text": "Draft three"})
	if err != nil {
		t.Fatal(err)
	}
	var d4 slack.Draft
	_ = json.Unmarshal(resp.Output, &d4)
	late := w.with(func(c *pipeline.Config) { c.Keeps, c.Taints = kept, goneSession{&fakes.Taints{}} })
	item := func() json.RawMessage { return kept.items["slack.draft.renew/"+d4.ID].Input }
	res, err = late.Renew(ctx, pipeline.Renewal{Principal: keeper, Connection: w.conn.Ref.ID, Op: "slack.draft.renew",
		Item: d4.ID, Input: item(), Chain: it.Chain})
	if !res.Executed || kelso.CodeOf(err) != problem.UnknownOutcome || pipeline.Gone(err) {
		t.Fatalf("a renewal that failed after Slack's answer: %v %+v", err, res)
	}
	if got := kept.ids(); !slices.Equal(got, []string{"slack.draft.renew/" + d4.ID}) {
		t.Fatalf("after it: kept %v", got)
	}
	n = len(env.Slack.Scheduled())
	resp, _, err = renew("slack.draft.renew", d4.ID, item())
	var d5 slack.Draft
	_ = json.Unmarshal(resp.Output, &d5)
	if err != nil || len(env.Slack.Scheduled()) != n {
		t.Fatalf("the next renewal: %v, %d scheduled (before: %d)", err, len(env.Slack.Scheduled()), n)
	}
	if got := kept.ids(); d5.ID == d4.ID || !slices.Equal(got, []string{"slack.draft.renew/" + d5.ID}) {
		t.Fatalf("after the next renewal: kept %v", got)
	}

	// The operator took Slack out of the ceiling of the app that runs the workspace. Its agent can't list drafts any
	// more, but the draft it left is still moved on in its name, or Slack would post it.
	w.policy.Func = func(desc core.Descriptor, _ core.DecisionContext) core.Decision {
		asked = append(asked, desc.Op.ID)
		if c := desc.Principal.Ceiling; c != nil {
			if out := c.Outside(desc); out != "" {
				return core.Decision{Outcome: core.OutcomeDeny, DenyCode: string(problem.CeilingDenied), CeilingOut: out}
			}
		}
		return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"allow-all"}}
	}
	creator := w.principal()
	creator.Ceiling = &core.AppCeiling{Scopes: []string{core.ScopeOpsRead, core.ScopeOpsWrite}, Connectors: []string{"github"},
		Operations: []string{"github.*"}}
	if _, err := p.Call(ctx, pipeline.CallRequest{Principal: creator, Connection: "work-github", Op: "slack.draft.list",
		Input: json.RawMessage(`{}`)}); kelso.CodeOf(err) != problem.CeilingDenied {
		t.Fatalf("listing drafts outside the ceiling: %v", err)
	}
	asked = nil
	res, err = p.Renew(ctx, pipeline.Renewal{Principal: creator, Connection: w.conn.Ref.ID, Op: "slack.draft.renew", Item: d5.ID,
		Input: kept.items["slack.draft.renew/"+d5.ID].Input, Chain: it.Chain})
	if err != nil || !res.Executed || res.Response.Status != pipeline.StatusOK || len(asked) != 0 {
		t.Fatalf("a renewal outside the ceiling: %v %+v, policy asked for %v", err, res, asked)
	}
	if got := kept.ids(); len(got) != 1 || got[0] == "slack.draft.renew/"+d5.ID {
		t.Fatalf("after a renewal outside the ceiling: kept %v", got)
	}

}

// A rule saved after a draft was made denies everything on its connection. Without its renewal the draft would post by itself, so that
// goes on, with the one read it needs, and the audit entries say for whom. Nobody else gets that read, and no new draft is made.
func TestKeptDraftUnderALaterRule(t *testing.T) {
	mf, err := manifests.Get(slack.ID, slack.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldReg(t, "slack", nil, reg)
	env := cfakes.Start(t)
	env.Clock.Set(time.Now())
	w.router.Func = fakeBroker(env, "Bearer "+cfakes.SlackBotToken)
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"later"}}
	}
	kept := &keeps{items: map[string]store.KeptPutParams{}}
	w.p = w.with(func(c *pipeline.Config) { c.Keeps = kept })
	ctx := context.Background()
	at := time.Now().Add(5 * 24 * time.Hour).Truncate(time.Second)
	id := schedule(t, env, cfakes.SlackGeneral, "Draft one", at)
	in, _ := json.Marshal(map[string]string{"channel": cfakes.SlackGeneral, "id": id, "posts_at": at.UTC().Format(time.RFC3339), "digest": slack.TextDigest("Draft one")})
	_ = kept.Keep(ctx, nil, store.KeptPutParams{Op: "slack.draft.renew", Item: id, Input: in})
	n := len(env.Slack.Scheduled())
	for op, in := range map[string]string{"slack.draft.list": `{}`, "slack.draft.create": `{"channel":"` + cfakes.SlackGeneral + `","text":"No"}`} {
		if _, err := w.p.Call(ctx, pipeline.CallRequest{Principal: w.principal(), Connection: "work-github", Op: op,
			Input: json.RawMessage(in)}); kelso.CodeOf(err) != problem.PolicyDenied || len(env.Slack.Scheduled()) != n {
			t.Errorf("%s under that rule: %v", op, err)
		}
	}

	from := len(w.audit.Entries())
	res, err := w.p.Renew(ctx, pipeline.Renewal{Principal: w.principal(), Connection: w.conn.Ref.ID, Op: "slack.draft.renew", Item: id, Input: in,
		Chain: []string{string(w.user)}})
	if got := kept.ids(); err != nil || res.Released != "" || len(got) != 1 || got[0] == "slack.draft.renew/"+id || len(env.Slack.Scheduled()) != n {
		t.Fatalf("the renewal: %v %+v, kept %v, %d scheduled (before: %d)", err, res, got, len(env.Slack.Scheduled()), n)
	}
	reads, renewed := 0, 0
	for _, e := range w.audit.Entries()[from:] {
		switch e.Event {
		case opruntime.EventRead:
			reads++
			if r, _ := e.Fields["read"].(map[string]any); r["authorized_by"] != opruntime.AuthorizedByUpkeep {
				t.Errorf("the read's entry says %v", r)
			}
		case "call.completed":
			renewed++
			if r, _ := e.Fields["renewal"].(map[string]any); r["upkeep"] != true {
				t.Errorf("the renewal's entry says %v", r)
			}
		}
	}
	if reads == 0 || renewed != 1 {
		t.Errorf("audited %d reads and %d renewals", reads, renewed)
	}
}

// Ending a kept draft (Pipeline.End) deletes it at Slack on a connection that is disabled or removed already, and under
// a policy that denies everything: it takes away only what kelso left there. An agent can't call the op that does it.
func TestEndKeptDraft(t *testing.T) {
	mf, err := manifests.Get(slack.ID, slack.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{catalog.StatusActive, catalog.StatusDisabled, catalog.StatusRemoved} {
		t.Run(status, func(t *testing.T) {
			w := newWorldReg(t, "slack", func(c *catalog.Connection) { c.Status = status }, reg)
			env := cfakes.Start(t)
			env.Clock.Set(time.Now())
			w.router.Func = finding(m, "slack.draft.discard", fakeBroker(env, "Bearer "+cfakes.SlackBotToken))
			w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
				return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"deny-all"}}
			}
			kept := &keeps{items: map[string]store.KeptPutParams{}}
			w.p = w.with(func(c *pipeline.Config) {
				c.Keeps = kept
				c.Used = func(context.Context, core.Principal) { t.Error("kelso's own ending of a draft counts as use") }
				c.Stands = func(context.Context, core.Descriptor) (core.Principal, error) {
					return core.Principal{}, kelso.New(problem.Unauthenticated, "revoked") // kelso ends the draft all the same
				}
			})
			ctx := context.Background()

			// A draft as slack.draft.create leaves it.
			at := time.Now().Add(100 * 24 * time.Hour).Truncate(time.Second)
			id := schedule(t, env, cfakes.SlackGeneral, "Draft one", at)
			in, _ := json.Marshal(map[string]string{"channel": cfakes.SlackGeneral, "id": id, "posts_at": at.UTC().Format(time.RFC3339),
				"digest": slack.TextDigest("Draft one")})
			_ = kept.Keep(ctx, nil, store.KeptPutParams{Op: "slack.draft.renew", Item: id, Input: in})
			n := len(env.Slack.Scheduled())

			if _, err := w.p.Call(ctx, pipeline.CallRequest{Principal: w.principal(), Connection: "work-github", Op: "slack.draft.discard",
				Input: in}); err == nil || len(env.Slack.Scheduled()) != n {
				t.Fatalf("an agent's call of the end op: %v", err)
			}
			keeper := core.Principal{Workspace: w.wsp, ID: "svc_kelsokeeperaaaaaaaaaaaaaa", Kind: "service",
				Chain: core.Chain{IDs: []core.PrincipalID{w.user, "svc_kelsokeeperaaaaaaaaaaaaaa"}}}
			rn := pipeline.Renewal{Principal: keeper, Connection: w.conn.Ref.ID, Op: "slack.draft.renew", Item: id, Input: in,
				Chain: []string{string(w.user)}}
			// Only an op with an end op ends.
			other := rn
			other.Op = "slack.draft.delete"
			if res, err := w.p.End(ctx, other); err == nil || res.Executed || len(env.Slack.Scheduled()) != n {
				t.Fatalf("ending through slack.draft.delete: %v", err)
			}
			res, err := w.p.End(ctx, rn)
			if err != nil || !res.Executed || res.Released != "" || res.Gone {
				t.Fatalf("ending: %v %+v", err, res)
			}
			if got := len(env.Slack.Scheduled()); got != n-1 {
				t.Fatalf("%d scheduled at Slack, want %d", got, n-1)
			}
			if got := kept.ids(); len(got) != 0 {
				t.Fatalf("still kept: %v", got)
			}
			es := w.audit.Entries()
			e := es[len(es)-1]
			rec, _ := e.Fields["renewal"].(map[string]any)
			if e.Event != "call.completed" || rec["ended"] != true {
				t.Fatalf("audit %+v", e)
			}
			// It looked for the draft under its own grant: after a withdrawal the broker serves no other op.
			if slices.ContainsFunc(es, func(e core.AuditEntry) bool { return e.Event == opruntime.EventRead }) {
				t.Error("another op read for the ending")
			}
			// Again (the record of a run that was cut off): it is gone.
			_ = kept.Keep(ctx, nil, store.KeptPutParams{Op: "slack.draft.renew", Item: id, Input: in})
			if res, err := w.p.End(ctx, rn); !res.Executed || !pipeline.Gone(err) || len(kept.ids()) != 0 {
				t.Fatalf("ending it again: %v, kept %v", err, kept.ids())
			}
			// Set to post sooner by a person: it stays at Slack, and in the record until somebody has been told.
			sooner := schedule(t, env, cfakes.SlackGeneral, "Draft one", at.Add(-24*time.Hour))
			moved, _ := json.Marshal(map[string]string{"channel": cfakes.SlackGeneral, "id": sooner, "posts_at": at.UTC().Format(time.RFC3339),
				"digest": slack.TextDigest("Draft one")})
			_ = kept.Keep(ctx, nil, store.KeptPutParams{Op: "slack.draft.renew", Item: sooner, Input: moved})
			rn.Item, rn.Input = sooner, moved
			if res, err := w.p.End(ctx, rn); err != nil || res.Released == "" || len(kept.ids()) != 1 || len(env.Slack.Scheduled()) != n {
				t.Fatalf("ending one that was moved: %v %+v, kept %v", err, res, kept.ids())
			}
		})
	}
}

// finding answers the looks of op through broker as the broker does (manifest.Find).
func finding(m manifest.Manifest, op string, broker func(core.ExecRequest) (core.ExecResult, error)) func(core.ExecRequest) (core.ExecResult, error) {
	o := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == op })]
	return func(req core.ExecRequest) (core.ExecResult, error) {
		i := slices.IndexFunc(o.Routes, func(r manifest.Route) bool { return r.Find != nil && r.Method == req.Exec.GetHttp().GetMethod() })
		if i < 0 || len(req.Body) == 0 {
			return broker(req)
		}
		want, err := o.Routes[i].Find.Wants(req.Body)
		if err != nil {
			return core.ExecResult{}, err
		}
		req.Body = nil
		res, err := broker(req)
		res.Body = o.Routes[i].Find.Answer(res.Body, want)
		if h := res.Result.GetHttp(); h != nil {
			h.BodySize = uint64(len(res.Body))
		}
		return res, err
	}
}

// oneItem is the keeper.Items of one due item.
type oneItem struct {
	keeper.Items
	it store.KeptItem
}

func (o oneItem) Due(context.Context, core.WorkspaceID, time.Time, int32) ([]store.KeptItem, error) {
	return []store.KeptItem{o.it}, nil
}
func (o oneItem) Of(context.Context, core.WorkspaceID, []core.ConnectionID) ([]store.KeptItem, error) {
	return []store.KeptItem{o.it}, nil
}
func (oneItem) Claim(context.Context, core.WorkspaceID, store.KeptItem, time.Time) (bool, error) {
	return true, nil
}
func (oneItem) Recipients(context.Context, core.WorkspaceID, core.ConnectionID, core.PrincipalID) ([]core.UserID, error) {
	return []core.UserID{"usr_owner"}, nil
}

func (oneItem) Ending(context.Context, core.WorkspaceID) ([]core.ConnectionID, error) {
	return nil, nil
}
func (oneItem) Owed(context.Context, core.WorkspaceID, time.Time, []core.BrokerID, core.ConnectionID, int32) ([]keeper.Owing, error) {
	return nil, nil
}

// withdrawn is a pipeline at a connection that may not be used for its drafts any more.
type withdrawn struct{ *pipeline.Pipeline }

func (withdrawn) Renew(context.Context, pipeline.Renewal) (pipeline.RenewResult, error) {
	return pipeline.RenewResult{}, kelso.New(problem.UseNotPermitted, "")
}

type told func(core.KeepNotice)

func (f told) Keep(_ context.Context, _ core.WorkspaceID, _ core.UserID, n core.KeepNotice) error {
	f(n)
	return nil
}

// From Slack's answer to the words of the notice: kelso says that nothing was posted only of a draft that Slack confirmed it
// deleted. One that went between the look and the deletion may have been posted.
func TestANoticeOfAnEndedDraftSaysWhatIsKnown(t *testing.T) {
	mf, err := manifests.Get(slack.ID, slack.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name         string
		gone         bool
		missingCopy  bool
		pending      bool
		cursorSize   int
		optionalText bool
		says, not    string
		titleSays    string
		titleSaysN   string
	}{
		{name: "deleted", says: "Nothing was posted", not: "may have been posted", titleSays: "deleted", titleSaysN: "no longer scheduled"},
		{name: "optional text omitted", optionalText: true, says: "Nothing was posted", not: "not known", titleSays: "deleted", titleSaysN: "no longer scheduled"},
		{name: "both parts deleted", pending: true, says: "Nothing was posted", not: "not known", titleSays: "deleted", titleSaysN: "no longer scheduled"},
		{name: "cursor of 1025 bytes", cursorSize: 1025, says: "Nothing was posted", not: "not known", titleSays: "deleted", titleSaysN: "no longer scheduled"},
		{name: "cursor of 2048 bytes", cursorSize: 2048, says: "Nothing was posted", not: "not known", titleSays: "deleted", titleSaysN: "no longer scheduled"},
		{name: "pending copy already absent", missingCopy: true, says: "not known whether it was posted", not: "Nothing was posted", titleSays: "no longer scheduled", titleSaysN: "deleted"},
		{name: "gone before the deletion", gone: true, says: "not known whether it was posted", not: "Nothing was posted", titleSays: "no longer scheduled", titleSaysN: "deleted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorldReg(t, "slack", nil, reg)
			env := cfakes.Start(t)
			env.Clock.Set(time.Now())
			base := fakeBroker(env, "Bearer "+cfakes.SlackBotToken)
			pages := 0
			broker := finding(m, "slack.draft.discard", func(req core.ExecRequest) (core.ExecResult, error) {
				res, err := base(req)
				if c.optionalText && req.Exec.GetHttp().GetMethod() == "GET" {
					var doc map[string]any
					if err := json.Unmarshal(res.Body, &doc); err != nil {
						t.Fatal(err)
					}
					for _, item := range doc["scheduled_messages"].([]any) {
						delete(item.(map[string]any), "text")
					}
					doc["future"] = map[string]any{"nested": true}
					res.Body, _ = json.Marshal(doc)
				}
				if c.cursorSize != 0 && req.Exec.GetHttp().GetMethod() == "GET" {
					pages++
					if pages == 1 {
						res.Body = []byte(`{"ok":true,"scheduled_messages":[],"response_metadata":{"next_cursor":"` + strings.Repeat("x", c.cursorSize) + `"}}`)
					}
				}
				return res, err
			})
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				if c.gone && strings.HasSuffix(req.Exec.GetHttp().GetUrl(), "/chat.deleteScheduledMessage") {
					if _, err := broker(req); err != nil { // somebody else was first
						return core.ExecResult{}, err
					}
				}
				return broker(req)
			}
			w.p = w.with(func(cfg *pipeline.Config) { cfg.Keeps = &keeps{items: map[string]store.KeptPutParams{}} })
			at := time.Now().Add(5 * 24 * time.Hour).Truncate(time.Second)
			id := schedule(t, env, cfakes.SlackGeneral, "Draft one", at)
			fields := map[string]string{"channel": cfakes.SlackGeneral, "id": id, "posts_at": at.UTC().Format(time.RFC3339), "digest": slack.TextDigest("Draft one")}
			if c.pending {
				schedule(t, env, cfakes.SlackGeneral, "Draft one", at.Add(24*time.Hour))
			}
			if c.missingCopy || c.pending {
				fields["pending_at"] = at.Add(24 * time.Hour).UTC().Format(time.RFC3339)
			}
			in, _ := json.Marshal(fields)
			var got []core.KeepNotice
			k, err := keeper.New(keeper.Config{Items: oneItem{it: store.KeptItem{WorkspaceID: string(w.wsp), ConnectionID: string(w.conn.Ref.ID),
				Op: "slack.draft.renew", Item: id, Input: in, RenewAt: time.Now(), ActsAt: &at, Chain: []string{string(w.user)}}},
				Renewer: withdrawn{w.p}, Lineage: noLineage{}, Notifier: told(func(n core.KeepNotice) { got = append(got, n) }),
				InUse: core.AlwaysInUse, MayKeep: core.AlwaysUsable,
				MayEnd: func(context.Context, core.WorkspaceID) (core.Begun, *kelso.Error, error) {
					return core.Begun{}, nil, nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := k.Sweep(context.Background(), w.wsp); err != nil || len(got) != 1 || !got[0].Ended {
				t.Fatalf("%v, told %+v", err, got)
			}
			if c.cursorSize != 0 && pages != 2 {
				t.Fatalf("pages %d, want 2", pages)
			}
			n := notify.Notification{Kind: notify.KindKeepEnded, Keep: &got[0]}
			if text := n.Body(); !strings.Contains(text, c.says) || strings.Contains(text, c.not) || !strings.Contains(text, id) {
				t.Errorf("the notice: %s", text)
			}
			if title := n.Title(); !strings.Contains(title, c.titleSays) || strings.Contains(title, c.titleSaysN) {
				t.Errorf("the title: %s", title)
			}
		})
	}
}

type noLineage struct{}

func (noLineage) CheckLineage(context.Context, core.WorkspaceID, core.FamilyID, core.Descriptor) (core.Principal, error) {
	return core.Principal{}, kelso.New(problem.Unauthenticated, "")
}

// schedule schedules a message at the fake Slack, past kelso.
func schedule(t *testing.T, env *cfakes.Env, channel, text string, at time.Time) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"channel": channel, "text": text, "post_at": at.Unix()})
	r, err := http.NewRequest(http.MethodPost, "https://slack.com/api/chat.scheduleMessage", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+cfakes.SlackBotToken)
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := env.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		ID    string `json:"scheduled_message_id"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.ID == "" {
		t.Fatalf("scheduling: %v %s", err, out.Error)
	}
	return out.ID
}

// A listing that cannot establish absence keeps the draft recorded and retryable, and warns its owner of failed deletion.
func TestKeeperRetriesAnUnfaithfulDraftPage(t *testing.T) {
	mf, err := manifests.Get(slack.ID, slack.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"list is a string":           `{"ok":true,"scheduled_messages":"private response"}`,
		"list is null":               `{"ok":true,"scheduled_messages":null}`,
		"list is missing":            `{"ok":true}`,
		"item is not an object":      `{"ok":true,"scheduled_messages":["private response"]}`,
		"possible copy without text": `{"ok":true,"scheduled_messages":[{"id":"Q2","channel_id":"C0KELSOGEN","post_at":1799452800}]}`,
		"item has no id":             `{"ok":true,"scheduled_messages":[{"text":"private response","post_at":1}]}`,
		"trailing garbage":           `{"ok":true,"scheduled_messages":[]}private response`,
		"trailing document":          `{"ok":true,"scheduled_messages":[]}{"text":"private response"}`,
		"cursor is too long":         `{"ok":true,"scheduled_messages":[],"response_metadata":{"next_cursor":"` + strings.Repeat("x", 2049) + `"}}`,
		"cursor is an object":        `{"ok":true,"scheduled_messages":[],"response_metadata":{"next_cursor":{"text":"private response"}}}`,
		"metadata is not an object":  `{"ok":true,"scheduled_messages":[],"response_metadata":"private response"}`,
		"service error":              `{"ok":false,"error":"ratelimited"}`,
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorldReg(t, "slack", nil, reg)
			env := cfakes.Start(t)
			broker := fakeBroker(env, "Bearer "+cfakes.SlackBotToken)
			calls := 0
			w.router.Func = finding(m, "slack.draft.discard", func(req core.ExecRequest) (core.ExecResult, error) {
				calls++
				if req.Exec.GetHttp().GetMethod() != "GET" {
					t.Error("a deletion was attempted")
				}
				res, err := broker(req)
				res.Body = []byte(body)
				return res, err
			})
			at := time.Now().Add(5 * 24 * time.Hour).Truncate(time.Second)
			in, _ := json.Marshal(map[string]string{"channel": cfakes.SlackGeneral, "id": "Q1", "posts_at": at.UTC().Format(time.RFC3339), "pending_at": "2027-01-09T00:00:00Z", "digest": slack.TextDigest("Draft one")})
			kept := &keeps{items: map[string]store.KeptPutParams{"slack.draft.renew/Q1": {Op: "slack.draft.renew", Item: "Q1", Input: in}}}
			w.p = w.with(func(cfg *pipeline.Config) { cfg.Keeps = kept })
			items := &retryItem{oneItem: oneItem{it: store.KeptItem{WorkspaceID: string(w.wsp), ConnectionID: string(w.conn.Ref.ID), Op: "slack.draft.renew", Item: "Q1", Input: in, RenewAt: time.Now(), ActsAt: &at, Chain: []string{string(w.user)}}}}
			var notices []core.KeepNotice
			k, err := keeper.New(keeper.Config{Items: items, Renewer: withdrawn{w.p}, Lineage: noLineage{},
				Notifier: told(func(n core.KeepNotice) { notices = append(notices, n) }), InUse: core.AlwaysInUse, MayKeep: core.AlwaysUsable,
				MayEnd: func(context.Context, core.WorkspaceID) (core.Begun, *kelso.Error, error) {
					return core.Begun{}, nil, nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if _, err := k.Sweep(t.Context(), w.wsp); err != nil {
					t.Fatal(err)
				}
			}
			if items.failed != 2 || items.dropped || calls != 2 || len(kept.ids()) != 1 || !items.it.NextTry.After(time.Now()) {
				t.Fatalf("failed %d, dropped %v, calls %d, kept %v, next %s", items.failed, items.dropped, calls, kept.ids(), items.it.NextTry)
			}
			if len(notices) != 1 {
				t.Fatalf("failed-deletion notices: %d, want 1", len(notices))
			}
			n := notices[0]
			text := (notify.Notification{Kind: notify.KindKeepFailing, Keep: &n}).Body()
			if !n.Withdrawn || n.Ended || !strings.Contains(text, "That has failed") || !strings.Contains(text, at.UTC().Format(time.RFC3339)) || strings.Contains(text, "private response") {
				t.Errorf("notice: %+v, %s", n, text)
			}
		})
	}
}

type retryItem struct {
	oneItem
	failed  int
	dropped bool
}

func (r *retryItem) Failed(_ context.Context, _ core.WorkspaceID, _ store.KeptItem, _ string, next time.Time, notified *time.Time) error {
	r.failed++
	r.it.NextTry = next
	if notified != nil {
		r.it.NotifiedAt = notified
	}
	return nil
}

func (r *retryItem) Drop(context.Context, core.WorkspaceID, store.KeptItem) error {
	r.dropped = true
	return nil
}
