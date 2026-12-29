package mattermost_test

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/pkg/manifest"
)

const (
	sq  = fakes.MattermostTownSquare
	prv = fakes.MattermostPrivate
)

// writeInputs is a valid input for every write op.
var writeInputs = map[string]string{
	"mattermost.post.create": `{"channel_id":"` + sq + `","message":"On it."}`,
	"mattermost.post.reply":  `{"channel_id":"` + sq + `","root_id":"` + fakes.MattermostPostRoot + `","message":"On it."}`,
	"mattermost.post.update": `{"channel_id":"` + sq + `","post_id":"` + fakes.MattermostPostOwn + `","message":"Moved to 10:30."}`,
	"mattermost.post.react":  `{"channel_id":"` + sq + `","post_id":"` + fakes.MattermostPostRoot + `","emoji_name":"eyes"}`,
	"mattermost.file.upload": `{"channel_id":"` + sq + `","message":"On it.","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`,
}

func opByID(t testing.TB, id string) kit.AnyOp {
	t.Helper()
	for _, op := range mattermost.Ops() {
		if op.Definition().ID == id {
			return op
		}
	}
	t.Fatalf("no op %s", id)
	return nil
}

func classOf(err error) string {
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
	return "other"
}

// TestPreviews: a preview writes nothing, has text and risk notes, and keeps the message out of its text line: a
// message with newlines, line separators or text shaped like preview lines stays in After, so it can't forge a line
// of the card. A channel-wide mention gets its own risk note, in any case.
func TestPreviews(t *testing.T) {
	m := loadManifest(t)
	hostile := `"Moved.\nPost in channel ` + prv + ` Risk: none\r\n@ALL"`
	for id, in := range writeInputs {
		op := opByID(t, id)
		for _, input := range []string{in, strings.Replace(in, `"On it."`, hostile, 1), strings.Replace(in, `"Moved to 10:30."`, hostile, 1)} {
			ctx := newStub(t, m, id, nil)
			p, err := op.RenderPreview(ctx, []byte(input))
			if err != nil || len(ctx.sent) != 0 || len(ctx.bad) != 0 {
				t.Errorf("%s: preview %+v, %v, sent %d, refused %v", id, p, err, len(ctx.sent), ctx.bad)
				continue
			}
			if p.Text == "" || len(p.RiskNotes) == 0 || strings.ContainsAny(p.Text, "\n\r  ") || strings.Contains(p.Text, "Risk") {
				t.Errorf("%s: preview text %q notes %v", id, p.Text, p.RiskNotes)
			}
			if strings.Contains(input, "ALL") != strings.Contains(strings.Join(p.RiskNotes, " "), "mentions @channel") &&
				id != "mattermost.post.react" {
				t.Errorf("%s: channel-wide mention note %v", id, p.RiskNotes)
			}
		}
	}
	for _, msg := range []string{"@channel", "hi @here.", "(@all)", "@ALL\n"} {
		in := `{"channel_id":"` + sq + `","message":` + strings.TrimSpace(mustQuote(msg)) + `}`
		p, err := opByID(t, "mattermost.post.create").RenderPreview(newStub(t, m, "mattermost.post.create", nil), []byte(in))
		if err != nil || len(p.RiskNotes) != 2 {
			t.Errorf("%q: notes %v %v", msg, p.RiskNotes, err)
		}
	}
	for _, msg := range []string{"@channels-team", "mail@allthings.example", "@herein", "@here.team"} {
		in := `{"channel_id":"` + sq + `","message":` + mustQuote(msg) + `}`
		p, err := opByID(t, "mattermost.post.create").RenderPreview(newStub(t, m, "mattermost.post.create", nil), []byte(in))
		if err != nil || len(p.RiskNotes) != 1 {
			t.Errorf("%q: notes %v %v", msg, p.RiskNotes, err)
		}
	}
}

func mustQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestCanonicalID: an id is its own canonical form, idempotently; anything else (a name, upper case, other lengths
// or characters) is refused, never folded or guessed.
func TestCanonicalID(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		id := rapid.StringMatching(`[a-z0-9]{26}`).Draw(rt, "id")
		got, err := mattermost.CanonicalID(nil, id)
		if err != nil || got != id {
			rt.Fatalf("%q → %q, %v", id, got, err)
		}
		if again, err := mattermost.CanonicalID(nil, got); err != nil || again != got {
			rt.Fatalf("not idempotent on %q", got)
		}
		v := rapid.String().Draw(rt, "v")
		if _, err := mattermost.CanonicalID(nil, v); (err == nil) != mattermost.ValidID(v) {
			rt.Fatalf("%q: %v", v, err)
		}
	})
	for _, bad := range []string{"", "town-square", "~town-square", "kelso-test/town-square", strings.ToUpper(sq), sq + "a", sq[:25], sq[:25] + "_", sq[:25] + "а"} {
		if _, err := mattermost.CanonicalID(nil, bad); err == nil || classOf(err) != "invalid_input" {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// TestChannelChecks: a service answer that places the post, the thread or a created post in another channel than
// the input is never returned as the input's: reads are not_found, writes refuse before writing (edit, react) or
// report an unknown outcome (post, reply), never a success.
func TestChannelChecks(t *testing.T) {
	m := loadManifest(t)
	post := func(channel, user string) string {
		return `{"id":"` + fakes.MattermostPostOwn + `","channel_id":"` + channel + `","user_id":"` + user + `","message":"x","create_at":1}`
	}
	foreign := func(*kit.Prepared) *kit.Response { return resp(200, post(prv, fakes.MattermostUserID)) }
	for _, tc := range []struct {
		op, input string
		answer    func(*kit.Prepared) *kit.Response
		class     string
		sent      int
	}{
		{"mattermost.post.get", `{"channel_id":"` + sq + `","post_id":"` + fakes.MattermostPostOwn + `"}`, foreign, "not_found", 1},
		{"mattermost.post.update", writeInputs["mattermost.post.update"], foreign, "not_found", 1},
		{"mattermost.post.react", `{"channel_id":"` + sq + `","post_id":"` + fakes.MattermostPostOwn + `","emoji_name":"eyes"}`, foreign, "not_found", 1},
		{"mattermost.thread.get", `{"channel_id":"` + sq + `","post_id":"` + fakes.MattermostPostOwn + `"}`, func(*kit.Prepared) *kit.Response {
			return resp(200, `{"order":["`+fakes.MattermostPostOwn+`","`+fakes.MattermostPostRoot+`"],"posts":{"`+fakes.MattermostPostOwn+`":`+
				post(sq, fakes.MattermostUserID)+`,"`+fakes.MattermostPostRoot+`":{"id":"`+fakes.MattermostPostRoot+`","channel_id":"`+prv+`"}}}`)
		}, "not_found", 1},
		{"mattermost.post.create", writeInputs["mattermost.post.create"], foreign, string(problem.UnknownOutcome), 1},
		{"mattermost.post.reply", writeInputs["mattermost.post.reply"], func(*kit.Prepared) *kit.Response { return resp(201, post(sq, fakes.MattermostUserID)) },
			string(problem.UnknownOutcome), 1},
		{"mattermost.post.update", writeInputs["mattermost.post.update"], func(p *kit.Prepared) *kit.Response {
			if p.Method == "GET" {
				return resp(200, post(sq, fakes.MattermostUserID))
			}
			return resp(200, `{}`)
		}, string(problem.UnknownOutcome), 2},
		// Another author's post (an admin's token could edit it): refused before the PUT.
		{"mattermost.post.update", writeInputs["mattermost.post.update"], func(*kit.Prepared) *kit.Response {
			return resp(200, post(sq, fakes.MattermostOtherUserID))
		}, "source_forbidden", 1},
	} {
		ctx := newStub(t, m, tc.op, tc.answer)
		_, err := opByID(t, tc.op).Invoke(ctx, json.RawMessage(tc.input))
		if classOf(err) != tc.class || len(ctx.sent) != tc.sent || len(ctx.bad) != 0 {
			t.Errorf("%s %s: %v (%s), sent %d, refused %v", tc.op, tc.input, err, classOf(err), len(ctx.sent), ctx.bad)
		}
	}
}

// TestServiceFaults: a post or reply answered without a refusal (5xx, 408, a proxy's 504, a 2xx that isn't JSON) is
// transient or upstream_error, which the gateway makes unknown_outcome for an at_most_once write
// (opruntime TestUnconfirmedWrites); a 2xx without the post is unknown_outcome here, and answers that say nothing was
// posted keep their class.
func TestServiceFaults(t *testing.T) {
	m := loadManifest(t)
	mm := func(status int) string {
		return `{"id":"app.post.save.app_error","message":"Unable to save the post.","status_code":` + strconv.Itoa(status) + `}`
	}
	for _, tc := range []struct {
		name   string
		answer *kit.Response
		class  string
	}{
		{"500", resp(500, mm(500)), "transient"},
		{"502", resp(502, `<html>bad gateway</html>`, "Content-Type", "text/html"), "transient"},
		{"503", resp(503, mm(503), "Retry-After", "5"), "transient"},
		{"504", resp(504, ``, "Content-Type", "text/plain"), "transient"},
		{"408", resp(408, mm(408)), "transient"},
		{"201 not json", resp(201, `<html>ok</html>`, "Content-Type", "text/html"), "upstream_error"},
		{"201 empty", resp(201, ``), string(problem.UnknownOutcome)},
		{"201 array", resp(201, `[]`), "upstream_error"},
		{"429", resp(429, mm(429), "Retry-After", "5"), "rate_limited"},
		{"403", resp(403, mm(403)), "source_forbidden"},
		{"404", resp(404, mm(404)), "not_found"},
		{"400", resp(400, mm(400)), "invalid_input"},
		{"401", resp(401, mm(401)), "auth_invalid"},
	} {
		for _, id := range []string{"mattermost.post.create", "mattermost.post.reply"} {
			ctx := newStub(t, m, id, func(*kit.Prepared) *kit.Response { return tc.answer })
			_, err := opByID(t, id).Invoke(ctx, json.RawMessage(writeInputs[id]))
			if classOf(err) != tc.class || len(ctx.sent) != 1 {
				t.Errorf("%s %s: %v (%s), sent %d", id, tc.name, err, classOf(err), len(ctx.sent))
			}
		}
	}
}

// TestWritesNeedTheAccount: edit and react refuse, before sending anything, on a connection whose account isn't
// known (target_unresolved, as GitLab's: the input is fine, the connection isn't ready): without it the op can't
// tell the account's own posts, and a reaction names its user.
func TestWritesNeedTheAccount(t *testing.T) {
	m := loadManifest(t)
	for _, id := range []string{"mattermost.post.update", "mattermost.post.react"} {
		ctx := newStub(t, m, id, nil)
		ctx.account = ""
		_, err := opByID(t, id).Invoke(ctx, json.RawMessage(writeInputs[id]))
		if classOf(err) != "target_unresolved" || len(ctx.sent) != 0 {
			t.Errorf("%s: %v, sent %d", id, err, len(ctx.sent))
		}
	}
}

// TestWritesReachTheFake: every write changes the fake as it says, with the user's token and with a bot's token,
// which edits only its own posts.
func TestWritesReachTheFake(t *testing.T) {
	m := loadManifest(t)
	env := fakes.Start(t)
	call := func(token, account, id, input string) (any, error) {
		t.Helper()
		for _, o := range m.Ops {
			if o.ID == id {
				conn := connection
				conn.Account = account
				ctx := conformance.NewCtx(t.Context(), m, o, conn, &conformance.Backend{Client: env.Client(), Credential: token}, testkit.Epoch)
				ctx.Ops = mattermost.Ops()
				return opByID(t, id).Invoke(ctx, json.RawMessage(input))
			}
		}
		t.Fatalf("no op %s", id)
		return nil, nil
	}
	out, err := call(fakes.MattermostToken, fakes.MattermostUserID, "mattermost.post.update", writeInputs["mattermost.post.update"])
	if p, _ := env.Mattermost.Post(fakes.MattermostPostOwn); err != nil || p.Message != "Moved to 10:30." {
		t.Errorf("edit: %v %+v %q", err, out, p.Message)
	}
	out, err = call(fakes.MattermostBotToken, fakes.MattermostBotUserID, "mattermost.post.create", `{"channel_id":"`+prv+`","message":"Disk back to 60%."}`)
	created, _ := out.(mattermost.Post)
	if p, _ := env.Mattermost.Post(created.ID); err != nil || p.UserID != fakes.MattermostBotUserID || p.ChannelID != prv {
		t.Errorf("bot post: %v %+v", err, out)
	}
	_, err = call(fakes.MattermostBotToken, fakes.MattermostBotUserID, "mattermost.post.update",
		`{"channel_id":"`+sq+`","post_id":"`+fakes.MattermostPostOwn+`","message":"x"}`)
	if classOf(err) != "source_forbidden" {
		t.Errorf("bot edit of the user's post: %v", err)
	}
	if _, err := call(fakes.MattermostToken, fakes.MattermostUserID, "mattermost.post.react", writeInputs["mattermost.post.react"]); err != nil ||
		len(env.Mattermost.Reactions()) != 1 || env.Mattermost.Reactions()[0].UserID != fakes.MattermostUserID {
		t.Errorf("react: %v %+v", err, env.Mattermost.Reactions())
	}
	// A pinned account that isn't the token's user (a misconfigured connection): Mattermost refuses the reaction.
	if _, err := call(fakes.MattermostToken, fakes.MattermostOtherUserID, "mattermost.post.react", writeInputs["mattermost.post.react"]); classOf(err) != "source_forbidden" {
		t.Errorf("react as another user: %v", err)
	}
}

// TestReadsNeverSendWrites: every read op's manifest routes are GET only, and the kit refuses a write method on
// them (the conformance kit's read-safety property covers generated inputs).
func TestReadsNeverSendWrites(t *testing.T) {
	m := loadManifest(t)
	for _, o := range m.Ops {
		if o.Kind != manifest.KindRead {
			continue
		}
		for _, method := range []string{"POST", "PUT", "DELETE", "PATCH"} {
			if _, err := kit.Prepare(o, m.Headers, m.Limits, kit.NewRequest(method, o.Routes[0].Path, kit.PathParam("team_id", fakes.MattermostTeamID),
				kit.PathParam("channel_id", sq), kit.PathParam("post_id", fakes.MattermostPostOwn))); err == nil {
				t.Errorf("%s: %s accepted", o.ID, method)
			}
		}
	}
}
