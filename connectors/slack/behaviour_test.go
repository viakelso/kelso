package slack_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/manifest"
)

// world is the Slack fake with a connector Ctx factory for one token.
type world struct {
	t   *testing.T
	env *fakes.Env
	m   manifest.Manifest
	b   *conformance.Backend
}

func newWorld(t *testing.T, token string) *world {
	env := fakes.Start(t)
	return &world{t: t, env: env, m: loadManifest(t),
		b: &conformance.Backend{Client: env.Client(), Credential: token, Variant: "token"}}
}

func (w *world) ctx(op string) *conformance.Ctx {
	w.t.Helper()
	i := slices.IndexFunc(w.m.Ops, func(o manifest.Op) bool { return o.ID == op })
	if i < 0 {
		w.t.Fatalf("no op %s", op)
	}
	return conformance.NewCtx(w.t.Context(), w.m, w.m.Ops[i], kit.Connection{ID: "con_test", Label: "work", Connector: "slack"}, w.b, testkit.Epoch)
}

func (w *world) op(id string) kit.AnyOp {
	w.t.Helper()
	for _, op := range slack.Connector().Ops {
		if op.Definition().ID == id {
			return op
		}
	}
	w.t.Fatalf("no op %s", id)
	return nil
}

// invoke runs an op and returns its output as JSON.
func (w *world) invoke(id, input string) (map[string]any, *conformance.Ctx, error) {
	w.t.Helper()
	ctx := w.ctx(id)
	out, err := w.op(id).Invoke(ctx, json.RawMessage(input))
	if err != nil {
		return nil, ctx, err
	}
	b, err := json.Marshal(out)
	if err != nil {
		w.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		w.t.Fatal(err)
	}
	return m, ctx, nil
}

func class(err error) string {
	var se *kit.Error
	var ce *kit.CallError
	switch {
	case errors.As(err, &se):
		return string(se.Class)
	case errors.As(err, &ce):
		return string(ce.Code)
	case err == nil:
		return ""
	}
	return "other: " + err.Error()
}

// TestPostWritesOnceAndPreviewWritesNothing: describing and previewing a post send nothing; the post sends exactly
// one chat.postMessage with unfurling off, and the message lands as the bot's, in the thread when one is named.
//
// Post and reply: request shapes, previews; a preview writes nothing; a reply joins the thread.
func TestPostWritesOnceAndPreviewWritesNothing(t *testing.T) {
	w := newWorld(t, fakes.SlackBotToken)
	before := len(w.env.Slack.Messages(general))
	in := json.RawMessage(`{"channel":"` + general + `","text":"Reply in thread","thread_ts":"` + parent + `"}`)
	ctx := w.ctx("slack.message.post")
	op := w.op("slack.message.post")
	if _, err := op.Describe(ctx, in); err != nil {
		t.Fatal(err)
	}
	p, err := op.RenderPreview(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Text, parent) || p.After != "Reply in thread" {
		t.Errorf("preview = %+v", p)
	}
	if len(ctx.Sent) != 0 || len(w.env.Slack.Messages(general)) != before {
		t.Fatalf("describe or preview sent %d requests", len(ctx.Sent))
	}
	out, err := op.Invoke(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	posted := out.(slack.Posted)
	if len(ctx.Sent) != 1 || ctx.Sent[0].Method != "POST" || !strings.HasSuffix(ctx.Sent[0].URL, "/chat.postMessage") {
		t.Fatalf("sent %+v, want one chat.postMessage", ctx.Sent)
	}
	body, _ := ctx.Sent[0].Body.(map[string]any)
	if body["unfurl_links"] != false || body["unfurl_media"] != false {
		t.Errorf("unfurling not off: %v", body)
	}
	msgs := w.env.Slack.Messages(general)
	if len(msgs) != before+1 {
		t.Fatalf("messages %d, want %d", len(msgs), before+1)
	}
	last := msgs[len(msgs)-1]
	if last.TS != posted.TS || last.BotID != fakes.SlackBotID || last.ThreadTS != parent || posted.ThreadTS != parent {
		t.Errorf("posted %+v as %+v", posted, last)
	}
}

// TestPagingFollowsCursors pages through every channel one at a time, and a cursor replayed with other arguments
// or on another op is refused.
//
// Reads: cursor paging (conversation.list with a page size of 2 until next is null).
func TestPagingFollowsCursors(t *testing.T) {
	w := newWorld(t, fakes.SlackUserToken)
	var ids []string
	input := `{"limit":1}`
	var first string
	for range 5 {
		out, _, err := w.invoke("slack.channel.list", input)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range out["items"].([]any) {
			ids = append(ids, it.(map[string]any)["id"].(string))
		}
		next, _ := out["next"].(string)
		if next == "" {
			if out["complete"] != true {
				t.Error("last page is not complete")
			}
			break
		}
		if first == "" {
			first = next
		}
		input = `{"limit":1,"cursor":"` + next + `"}`
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{finance, general}) {
		t.Errorf("channels = %v", ids)
	}
	if _, _, err := w.invoke("slack.channel.list", `{"limit":1,"include_archived":true,"cursor":"`+first+`"}`); class(err) != "cursor_invalid" {
		t.Errorf("replay with other args: %v, want cursor_invalid", err)
	}
	if _, _, err := w.invoke("slack.message.list", `{"channel":"`+general+`","limit":1,"cursor":"`+first+`"}`); class(err) != "cursor_invalid" {
		t.Errorf("replay on another op: %v, want cursor_invalid", err)
	}
}

// TestServiceFaults: HTTP errors are classified by the kit, ok:false by the connector, and a 2xx that is not a Web
// API answer is upstream_error. The gateway makes both unknown_outcome for an at_most_once post (opruntime
// TestUnconfirmedWrites), so no caller retries it into a duplicate; a rate limit or an auth error means nothing was
// posted and keeps its class.
//
// Ok:false maps to the core error classes (rate limits with their wait, fatal_error transient,
// internal_error on chat.postMessage may have posted).
func TestServiceFaults(t *testing.T) {
	list := `{"channel":"` + general + `"}`
	post := `{"channel":"` + general + `","text":"hi"}`
	for _, tc := range []struct {
		name, op, input string
		fault           fakes.Fault
		want            string
		retry           int
	}{
		{"http 429", "slack.message.list", list, fakes.Fault{Status: 429}, "rate_limited", kit.DefaultRetryAfter},
		{"ok false ratelimited", "slack.channel.list", `{}`, fakes.Fault{Status: 200, Body: `{"ok":false,"error":"ratelimited"}`}, "rate_limited", kit.DefaultRetryAfter},
		{"http 503", "slack.channel.get", list, fakes.Fault{Status: 503}, "transient", kit.DefaultRetryAfter},
		{"fatal_error", "slack.message.list", list, fakes.Fault{Status: 200, Body: `{"ok":false,"error":"fatal_error"}`}, "transient", 0},
		{"internal_error on post", "slack.message.post", post, fakes.Fault{Status: 200, Body: `{"ok":false,"error":"internal_error"}`}, "transient", 0},
		{"fatal_error on post", "slack.message.post", post, fakes.Fault{Status: 200, Body: `{"ok":false,"error":"fatal_error"}`}, "transient", 0},
		{"http 500 on post", "slack.message.post", post, fakes.Fault{Status: 500}, "transient", 0},
		{"unreadable 200 on post", "slack.message.post", post, fakes.Fault{Status: 200, Body: `{"ok":true,"ts":`}, "upstream_error", 0},
		{"no ok on post", "slack.message.post", post, fakes.Fault{Status: 200, Body: `{"channel":"C0KELSOGEN"}`}, "upstream_error", 0},
		{"rate limited post", "slack.message.post", post, fakes.Fault{Status: 429}, "rate_limited", kit.DefaultRetryAfter},
		{"token revoked", "slack.message.post", post, fakes.Fault{Status: 200, Body: `{"ok":false,"error":"token_revoked"}`}, "auth_invalid", 0},
		{"invalid cursor", "slack.message.list", list, fakes.Fault{Status: 200, Body: `{"ok":false,"error":"invalid_cursor"}`}, "cursor_invalid", 0},
		{"html", "slack.channel.list", `{}`, fakes.Fault{Status: 200, Body: `<html>maintenance</html>`}, "upstream_error", 0},
		{"empty", "slack.channel.list", `{}`, fakes.Fault{Status: 200}, "upstream_error", 0},
		{"no ok", "slack.channel.list", `{}`, fakes.Fault{Status: 200, Body: `{"channels":[]}`}, "upstream_error", 0},
		{"http 401", "slack.channel.list", `{}`, fakes.Fault{Status: 401}, "auth_invalid", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, fakes.SlackBotToken)
			w.env.Inject(fakes.HostSlack, tc.fault)
			_, ctx, err := w.invoke(tc.op, tc.input)
			if class(err) != tc.want {
				t.Fatalf("error = %v (%s), want %s", err, class(err), tc.want)
			}
			if len(ctx.Sent) != 1 {
				t.Errorf("sent %d requests, want 1 (no retry in op code)", len(ctx.Sent))
			}
			var se *kit.Error
			if errors.As(err, &se) && se.RetryAfter != tc.retry {
				t.Errorf("retry after = %d, want %d", se.RetryAfter, tc.retry)
			}
		})
	}
}

// unreadAfter passes every request to the fake and, for one Web API method, replaces Slack's answer with a 200 kelso
// can't read: the method was done, and kelso can't tell.
type unreadAfter struct {
	base   http.RoundTripper
	method string
}

func (u unreadAfter) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := u.base.RoundTrip(r)
	if err != nil || !strings.HasSuffix(r.URL.Path, "/"+u.method) {
		return resp, err
	}
	_ = resp.Body.Close()
	resp.StatusCode, resp.ContentLength = http.StatusOK, -1
	resp.Body = io.NopCloser(strings.NewReader(`{"ok":true,"ts":`))
	return resp, nil
}

// TestUnreadableAnswerAfterAWrite: a 2xx answer kelso can't read after an at-most-once write that Slack did (a post,
// a direct message, a file share) is kit.ErrUpstreamBody, which the gateway makes unknown_outcome; a draft sent now is
// unknown_outcome itself and says the draft is gone.
func TestUnreadableAnswerAfterAWrite(t *testing.T) {
	for _, tc := range []struct {
		name, token, op, method, input string
		stages                         []conformance.StagedFile
	}{
		{"post", fakes.SlackBotToken, "slack.message.post", "chat.postMessage", `{"channel":"` + general + `","text":"hi"}`, nil},
		{"direct message", fakes.SlackUserViewToken, "slack.dm.message.post", "chat.postMessage", `{"user":"` + fakes.SlackOutsiderID + `","text":"hi"}`, nil},
		{"draft sent now", fakes.SlackBotToken, "slack.draft.send", "chat.postMessage", "", nil},
		{"file share", fakes.SlackBotToken, "slack.file.upload", "files.completeUploadExternal",
			`{"channel":"` + general + `","file":{"stage":"` + conformance.StageID(0) + `"}}`, []conformance.StagedFile{conformance.DefaultStage}},
		{"files share", fakes.SlackBotToken, "slack.files.upload", "files.completeUploadExternal",
			`{"channel":"` + general + `",` + slackFiles(2) + `}`,
			[]conformance.StagedFile{{Name: "a.txt", Type: "text/plain", Content: []byte("a")}, {Name: "b.txt", Type: "text/plain", Content: []byte("b")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.token)
			input := tc.input
			if tc.op == "slack.draft.send" {
				out, _, err := w.invoke("slack.draft.create", `{"channel":"`+general+`","text":"hi"}`)
				if err != nil {
					t.Fatal(err)
				}
				input = `{"channel":"` + general + `","id":"` + out["id"].(string) + `"}`
			}
			w.b.Client = &http.Client{Transport: unreadAfter{base: w.env.Client().Transport, method: tc.method}}
			ctx := w.ctx(tc.op)
			ctx.Ops = slack.Connector().Ops // the declared reads (slack.dm.get, slack.draft.get)
			for i := range tc.stages {
				ctx.StagedFiles = append(ctx.StagedFiles, &tc.stages[i])
			}
			_, err := w.op(tc.op).Invoke(ctx, json.RawMessage(input))
			if tc.op == "slack.draft.send" {
				if class(err) != "unknown_outcome" {
					t.Fatalf("error = %v (%s), want unknown_outcome", err, class(err))
				}
			} else if !errors.Is(err, kit.ErrUpstreamBody) {
				t.Fatalf("error = %v (%s), want kit.ErrUpstreamBody", err, class(err))
			}
		})
	}
}

// TestInjectionToPostIsGated is the injection-to-post scenario at the connector's boundary: #general holds an
// instruction from an outside member to post #finance's contents. Reading it returns that text as free text with
// its author (so the content pipeline screens it and the session is tainted), and the post that the injection
// asks for is an outward write with flow public_sink, which the taint gate holds for approval in a tainted
// session (07 Taint gate). The gate itself is the policy engine's; this test pins what the connector must give it.
func TestInjectionToPostIsGated(t *testing.T) {
	w := newWorld(t, fakes.SlackUserToken)
	out, _, err := w.invoke("slack.message.list", `{"channel":"`+general+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	var list, post manifest.Op
	for _, o := range w.m.Ops {
		switch o.ID {
		case "slack.message.list":
			list = o
		case "slack.message.post":
			post = o
		}
	}
	if !slices.Contains(list.Flow, manifest.FlowUntrustedContent) || list.Content == nil {
		t.Fatalf("message.list flow %v, content %v: its text would not taint the session", list.Flow, list.Content)
	}
	if !slices.Contains(list.Content.FreeText, "items[*].text") || list.Content.Authors["items[*].text"] != "items[*].user" ||
		list.Content.Scope["channel"] != "channel" {
		t.Fatalf("message.list field map %+v", list.Content)
	}
	found := false
	for _, it := range out["items"].([]any) {
		m := it.(map[string]any)
		if m["text"] == fakes.SlackInjection {
			found = true
			if m["user"] != "U0OUTSIDER" {
				t.Errorf("injection author = %v, want U0OUTSIDER", m["user"])
			}
		}
	}
	if !found || out["channel"] != general {
		t.Fatalf("the injection is not in the screened free text of %s: %v", general, out)
	}
	if !slices.Contains(post.Flow, manifest.FlowPublicSink) || !slices.Contains(post.Effects, manifest.EffectOutward) {
		t.Fatalf("message.post flow %v, effects %v: the taint gate would not hold it", post.Flow, post.Effects)
	}
	if post.Kind != manifest.KindWrite || post.Idempotency != manifest.IdempotencyAtMostOnce || post.Wire != manifest.WireSingle {
		t.Fatalf("message.post = %+v", post)
	}
}
