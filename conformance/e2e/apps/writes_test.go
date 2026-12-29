package apps

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/e2e/exampleapp"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// The app acts on what it receives. For each connector it reacts to a scripted change's
// event with the common writes (comment or reply, status change, react) under the connections' trusted-writes
// preset: the low-risk write runs at once, the outward one is held, approved by the user on kelso's approval page
// (the passkey statement), and runs then. The app's subscription carries the approvals' lifecycle:
// approval.requested, approval.decided and approval.executed, each naming the approval.
//
// The matrix, by connector (comment or reply / status change / react; "-": the connector has no such op):
//
//	github      comment (held)            close (allowed)              reaction (allowed)
//	slack       thread reply (held)       -                            reaction (allowed)
//	gmail       reply (held), reply       labels (held)                -
//	            draft (allowed)
//	calendar    -                         respond (held), delete       -
//	                                      (held, a floor op)
//	jira        comment (held)            transition (held), assign    -
//	gitlab      note (held)               close (allowed)              award emoji (allowed)
//	linear      comment (held)            state (allowed)              reaction (allowed)
//	mattermost  thread reply (held)       -                            reaction (allowed)
//	telegram    reply (held)              -                            reaction (allowed)
//	notion      comment (held)            status property (allowed)    -
//
// The mail reply goes to the sender with the subject's "Re:", not into the thread: a threaded reply names the
// answered message's Message-ID, and the gmail fake's messages carry none.
//
// The app addresses an item by its event's subject.args (23 Subject arguments) where the kind declares them; the
// telegram kind declares none (its manifest entry comes later), and the slack and gitlab watches wait on known
// defects, so those take the item's address from the event's item or the scripted change.

// write is one write the app makes about a service's item.
type write struct {
	op    string
	input map[string]any // merged over the item's address
	// prep, when set, reads what the write needs beyond the item's address (a transition id, the sender) through
	// the app's own reads, and returns it to merge over the input.
	prep func(ctx context.Context, b *exampleapp.App, con string, addr map[string]any) (map[string]any, error)
}

// serviceWrites are each service's writes: allowed runs under trusted-writes (risk 2), held asks (risk 3, or a floor
// op). Gmail's only write below risk 3 is saving a draft.
var serviceWrites = map[string]struct{ allowed, held []write }{
	"github": {
		allowed: []write{{op: "github.issue.reaction.create", input: map[string]any{"content": "eyes"}},
			{op: "github.issue.close", input: map[string]any{"reason": "completed"}}},
		held: []write{{op: "github.issue.comment.create", input: map[string]any{"body": "Picked up on the app."}}},
	},
	"slack": {
		allowed: []write{{op: "slack.reaction.add", input: map[string]any{"name": "eyes"}}},
		held:    []write{{op: "slack.message.post", input: map[string]any{"text": "Picked up on the app."}}},
	},
	"gmail": {
		allowed: []write{{op: "google.draft.create", input: map[string]any{"body": "Draft: picked up on the app."}, prep: mailReply}},
		held: []write{{op: "google.message.labels.update", input: map[string]any{"add": []string{"STARRED"}}},
			{op: "google.message.send", input: map[string]any{"body": "Picked up on the app."}, prep: mailReply}},
	},
	"calendar": {
		held: []write{{op: "google.calendar.event.respond", input: map[string]any{"response": "accepted",
			"organizer": "bob@example.com", "send_updates": "none"}},
			{op: "google.calendar.event.delete", input: map[string]any{"send_updates": "none"}}},
	},
	"jira": {
		allowed: []write{{op: "atlassian.jira.issue.assign", input: map[string]any{"unassign": true}}},
		held: []write{{op: "atlassian.jira.issue.comment.create", input: map[string]any{"body": "Picked up on the app."}},
			{op: "atlassian.jira.issue.transition", prep: jiraTransition}},
	},
	"gitlab": {
		allowed: []write{{op: "gitlab.issue.react", input: map[string]any{"name": "eyes"}}, {op: "gitlab.issue.close"}},
		held:    []write{{op: "gitlab.issue.note.create", input: map[string]any{"body": "Picked up on the app."}}},
	},
	"linear": {
		allowed: []write{{op: "linear.reaction.create", input: map[string]any{"emoji": "eyes"}},
			{op: "linear.issue.state.update", input: map[string]any{"state": fakes.LinearStateEngProgress}}},
		held: []write{{op: "linear.comment.create", input: map[string]any{"body": "Picked up on the app."}}},
	},
	"mattermost": {
		allowed: []write{{op: "mattermost.post.react", input: map[string]any{"emoji_name": "eyes"}}},
		held:    []write{{op: "mattermost.post.reply", input: map[string]any{"message": "Picked up on the app."}}},
	},
	"telegram": {
		allowed: []write{{op: "telegram.message.react", input: map[string]any{"emoji": "👍"}}},
		held:    []write{{op: "telegram.message.reply", input: map[string]any{"text": "Picked up on the app."}}},
	},
	"notion": {
		allowed: []write{{op: "notion.page.status.update", input: map[string]any{"property": "Status", "status": "Done"}}},
		held:    []write{{op: "notion.comment.create", input: map[string]any{"body": "Picked up on the app."}}},
	},
}

// readData runs a read op as the app and decodes its result's data into out.
func readData(ctx context.Context, b *exampleapp.App, con, op string, in map[string]any, out any) error {
	r, err := b.Op(ctx, con, op, in)
	if err != nil {
		return err
	}
	if r.Status != http.StatusOK || r.Result == nil {
		return fmt.Errorf("%s: %d %s", op, r.Status, r.Raw)
	}
	raw, err := json.Marshal(r.Result.Data)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// mailReply reads the mail (google.message.get) and addresses the reply to its sender, under its subject.
func mailReply(ctx context.Context, b *exampleapp.App, con string, addr map[string]any) (map[string]any, error) {
	var m struct {
		From struct {
			Address string `json:"address"`
		} `json:"from"`
		Subject string `json:"subject"`
	}
	if err := readData(ctx, b, con, "google.message.get", map[string]any{"id": addr["id"]}, &m); err != nil {
		return nil, err
	}
	if m.From.Address == "" {
		return nil, fmt.Errorf("google.message.get: the mail has no sender address")
	}
	return map[string]any{"to": []string{m.From.Address}, "subject": "Re: " + m.Subject}, nil
}

// jiraTransition picks a transition of the issue to another status than its own (atlassian.jira.issue.transition.list).
func jiraTransition(ctx context.Context, b *exampleapp.App, con string, addr map[string]any) (map[string]any, error) {
	var ts struct {
		Status      string `json:"status"`
		Transitions []struct {
			ID string `json:"id"`
			To string `json:"to"`
		} `json:"transitions"`
	}
	if err := readData(ctx, b, con, "atlassian.jira.issue.transition.list", addr, &ts); err != nil {
		return nil, err
	}
	for _, x := range ts.Transitions {
		if x.To != ts.Status {
			return map[string]any{"transition": x.ID, "to": x.To}, nil
		}
	}
	return nil, fmt.Errorf("atlassian.jira.issue.transition.list: no transition out of %q: %+v", ts.Status, ts.Transitions)
}

// address returns the input fields that name the item of a service's event or scripted change, as each write op
// of the service takes them.
func address(s Service, ev *exampleapp.Event, c fakes.Change) (map[string]any, error) {
	if ev != nil {
		if subj, ok := ev.ServiceSubject(); ok && len(subj.Args) > 0 {
			a := maps.Clone(subj.Args)
			switch s.Name {
			case "mattermost":
				a["root_id"] = a["post_id"] // the reply's thread is the post
			}
			return a, nil
		}
	}
	switch s.Name {
	case "telegram": // no subject args yet: the update's message
		if ev == nil {
			return nil, fmt.Errorf("telegram: no event")
		}
		var it struct {
			Chat struct {
				ID int64 `json:"id"`
			} `json:"chat"`
			Message struct {
				MessageID int64 `json:"message_id"`
			} `json:"message"`
		}
		if err := json.Unmarshal(ev.Item, &it); err != nil || it.Message.MessageID == 0 || it.Chat.ID == 0 {
			return nil, fmt.Errorf("telegram: no message in the item %s", ev.Item)
		}
		return map[string]any{"chat_id": it.Chat.ID, "message_id": it.Message.MessageID}, nil
	case "slack":
		return map[string]any{"channel": c.Target, "ts": c.ID, "thread_ts": c.ID}, nil
	case "gitlab":
		p, _ := strconv.Atoi(c.Target)
		iid, _ := strconv.Atoi(c.ID)
		return map[string]any{"project": p, "iid": iid}, nil
	}
	return nil, fmt.Errorf("%s: the event has no subject args", s.Name)
}

// threadFields are address fields only a reply takes.
var threadFields = map[string]bool{"root_id": true, "thread_ts": true}

// opFields are the address fields an op takes, where it takes only some of them.
var opFields = map[string][]string{
	"slack.reaction.add": {"channel", "ts"}, "slack.message.post": {"channel", "thread_ts"},
	"mattermost.post.react": {"channel_id", "post_id"}, "mattermost.post.reply": {"channel_id", "root_id"},
	"google.message.send": {}, // a new message: the reply's fields come from prep
	"google.draft.create": {}, // as google.message.send
}

// prepare is a write's input with what its prep reads merged over it.
func prepare(ctx context.Context, b *exampleapp.App, con string, addr map[string]any, w write) (map[string]any, error) {
	in := inputOf(addr, w)
	if w.prep != nil {
		more, err := w.prep(ctx, b, con, addr)
		if err != nil {
			return nil, err
		}
		maps.Copy(in, more)
	}
	return in, nil
}

// inputOf is a write's input: the fields of the item's address the op takes, then the write's own.
func inputOf(addr map[string]any, w write) map[string]any {
	in := map[string]any{}
	for k, v := range addr {
		if ks, only := opFields[w.op]; only && !slices.Contains(ks, k) || !only && threadFields[k] {
			continue
		}
		in[k] = v
	}
	maps.Copy(in, w.input)
	return in
}

func TestCommonWrites(t *testing.T) {
	t.Parallel()
	env := Shared(t)
	ctx := context.Background()
	app := env.App(t, "Writes app", AppOptions{})
	sub, err := app.CreateSubscription(ctx, "app", "approval.requested", "approval.decided", "approval.executed")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range Services() {
		if _, broken := watchBroken(s); broken {
			continue
		}
		if _, err := app.Watch(ctx, sub.Id, env.Conn(s), s.Kind, s.Args, s.Events); err != nil {
			t.Fatalf("%s: %v", s.Name, err)
		}
	}
	stop := app.Start(sub.Id, exampleapp.LongPoll)
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Error(err)
		}
	})
	time.Sleep(5 * time.Second)

	for i, s := range Services() {
		t.Run(s.Name, func(t *testing.T) {
			t.Parallel()
			ws, ok := serviceWrites[s.Name]
			if !ok {
				t.Fatalf("no writes for %s", s.Name)
			}
			tag := fmt.Sprintf("app-writes-%s-%d", s.Name, time.Now().UnixNano())
			c := env.Change(s, 40+i, tag)
			var ev *exampleapp.Event
			if _, broken := watchBroken(s); !broken {
				wctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
				e, err := app.Wait(wctx, func(e exampleapp.Event) bool { return e.Subscription == sub.Id && s.Matches(c, tag)(e) })
				cancel()
				if err != nil {
					t.Fatalf("the change's event: %v", err)
				}
				ev = &e
			}
			addr, err := address(s, ev, c)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range ws.allowed {
				in, err := prepare(ctx, app, env.Conn(s), addr, w)
				if err != nil {
					t.Errorf("%s: %v", w.op, err)
					continue
				}
				r, err := app.Op(ctx, env.Conn(s), w.op, in)
				if err != nil {
					t.Errorf("%s %v: %v", w.op, in, err)
					continue
				}
				if r.Held() || r.Status != http.StatusOK {
					t.Errorf("%s under trusted-writes: %d %s, want it run at once", w.op, r.Status, r.Raw)
				}
			}
			if name, ok := heldWriteDefects[s.Name]; ok {
				skipDefect(t, name)
			}
			for _, w := range ws.held {
				in, err := prepare(ctx, app, env.Conn(s), addr, w)
				if err != nil {
					t.Errorf("%s: %v", w.op, err)
					continue
				}
				r, err := app.Op(ctx, env.Conn(s), w.op, in)
				if err != nil {
					t.Errorf("%s %v: %v", w.op, in, err)
					continue
				}
				if !r.Held() {
					t.Errorf("%s under trusted-writes ran without asking: %d %s", w.op, r.Status, r.Raw)
					continue
				}
				checkApprovalLifecycle(t, env, app, sub.Id, r.Approval, w.op)
			}
		})
	}
}

// checkApprovalLifecycle approves a held write on the approval page and checks the app's subscription carries
// approval.requested, approval.decided and approval.executed for it, and that the write ran.
func checkApprovalLifecycle(t *testing.T, env *Env, app *exampleapp.App, sub, apr, op string) {
	t.Helper()
	wctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	of := func(typ string) func(exampleapp.Event) bool {
		return func(e exampleapp.Event) bool { return e.Subscription == sub && e.Type == typ && e.SubjectID() == apr }
	}
	if _, err := app.Wait(wctx, of("approval.requested")); err != nil {
		t.Errorf("%s: no approval.requested for %s: %v", op, apr, err)
		return
	}
	if err := env.Approve(apr, op, "approve"); err != nil {
		t.Errorf("%s: approve %s: %v", op, apr, err)
		return
	}
	for _, typ := range []string{"approval.decided", "approval.executed"} {
		ev, err := app.Wait(wctx, of(typ))
		if err != nil {
			res, _ := env.S.Owner.Call(stack.Request{Method: "GET", Route: "/v1/approvals/{approval}",
				Params: map[string]string{"approval": apr}})
			var outcome json.RawMessage
			werr := app.Do(context.Background(), "GET", "/v1/approvals/"+apr+"/wait?timeout_s=1", nil, &outcome)
			t.Errorf("%s: no %s for %s: %v; the approval: %s; its outcome: %s %v", op, typ, apr, err, res.Body, outcome, werr)
			for _, a := range env.AuditTail(400) {
				if strings.Contains(a, apr) {
					t.Logf("audit: %s", a)
				}
			}
			return
		}
		if !ev.System() || len(ev.Data) == 0 {
			t.Errorf("%s: %s is not a system event with data: %s", op, typ, ev.Raw)
		}
	}
	res, err := env.S.Owner.Must(http.StatusOK, stack.Request{Method: "GET", Route: "/v1/approvals/{approval}",
		Params: map[string]string{"approval": apr}})
	if err != nil {
		t.Error(err)
		return
	}
	var a struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(res.Body, &a); err != nil || a.Status != "executed" {
		t.Errorf("%s: approval %s is %q after approval.executed, want executed: %s", op, apr, a.Status, res.Body)
	}
}
