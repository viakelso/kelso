package managed

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SignInChoice connects Slack at a real gateway in the ways that its product chooses: as the app's one bot, and as a person who
// only lets it read, though Slack gives more. The pool's host lets new accounts be changed, until narrow takes that back. posted
// counts the messages that reached Slack.
func SignInChoice(ctx context.Context, target Target, narrow func() error, posted func() int) ([]Failure, error) {
	contract, err := LoadContract()
	if err != nil {
		return nil, err
	}
	key, err := NewKey("", "ES256")
	if err != nil {
		return nil, err
	}
	cases := []Case{{"choosing how to sign in at Slack", func(r *run) {
		c := ceiling()
		c.Connectors = append(c.Connectors, "slack")
		c.Permissions["outward"], c.Permissions["high_risk"] = "allow", "allow"
		r.order(Order{Do: SetCeiling, App: r.App.ClientID, Ceiling: c})
		for _, k := range r.is(r.manage(get, "/connectors", nil), http.StatusOK).items() {
			ways, _ := k["sign_ins"].([]any)
			r.check(k["connector"] != "slack" || k["offered"] == nil && len(ways) == 4, "without a workspace Slack is %v", k)
		}
		ws := r.workspace()
		r.is(r.manage(http.MethodPatch, "/"+ws, object{"policy": object{"shortcut": "full-access"}}), http.StatusOK) // or Slack's messages ask
		offer := r.slackOffer(ws, "changes_allowed")
		var ways []string
		for _, v := range offer["sign_ins"].([]any) {
			way, _ := v.(map[string]any)
			id, _ := way["id"].(string)
			ways = append(ways, id)
			r.check((way["signs_in_as"] == "bot") == (id == "oauth_app") && (way["default"] == true) == (id == "oauth_app") &&
				(way["asks_to_write"] == false) == (id == "oauth_user_read"), "a way to sign in says %v", way)
		}
		r.check(strings.Join(ways, " ") == "oauth_app oauth_user_read oauth_user oauth_user_no_search", "Slack is offered as %v", ways)

		create := func(user, way string, extra object) answer {
			body := object{"user": user, "connector": "slack", "return_url": r.ReturnURL, "state": sessionState}
			if way != "" {
				body["sign_in"] = way
			}
			for k, v := range extra {
				body[k] = v
			}
			return r.manage(post, "/"+ws+"/connect-sessions", body)
		}
		r.refusedInput(create("u1", "nothing", nil))
		message := func(user string, con any) answer {
			id, _ := con.(string)
			return r.api(r.acting(ws, user), post, "/v1/connections/"+id+"/ops/slack.message.post", object{"channel": "C0KELSOGEN", "text": "Hello " + Random(8)},
				"Idempotency-Key", jti())
		}

		bot := r.is(create("u1", "oauth_app", nil), http.StatusCreated)
		r.check(bot.text("sign_in") == "oauth_app" && bot.text("new_accounts") == "changes_allowed", "the session says %v", bot.body)
		b := r.browser()
		b.open(bot.text("url"))
		b.shows("This connects the app's bot, not your own account.")
		b.slack()
		r.ended(r.read(ws, bot.text("id")), "awaiting_completion", "")
		done := r.is(r.complete(ws, bot.text("id"), b.returned().Get("code"), "u1"), http.StatusOK)
		r.ended(done, "completed", "")
		before := posted()
		r.is(message("u1", done.object("connection")["id"]), http.StatusOK)
		r.check(posted() == before+1, "the bot's message didn't reach Slack")

		taken := r.is(create("u2", "oauth_app", nil), http.StatusCreated)
		b = r.browser()
		b.open(taken.text("url"))
		b.slack()
		b.shows("bot is already connected by somebody else in this workspace.", "sign in as yourself instead.")
		r.ended(r.read(ws, taken.text("id")), "failed", "bot_already_connected")

		person := r.is(create("u2", "oauth_user_read", nil), http.StatusCreated)
		b = r.browser()
		b.open(person.text("url"))
		b.shows("As yourself, only to read.", "only read this account, not change anything in it.")
		b.slack()
		b.shows("gave more than you chose; kelso uses only reading.")
		b.press("return")
		done = r.is(r.complete(ws, person.text("id"), b.returned().Get("code"), "u2"), http.StatusOK)
		r.ended(done, "completed", "")
		con := done.object("connection")["id"]
		r.check(done.text("sign_in") == "oauth_user_read" && done.object("connection")["limited"] == false, "the completed session says %v", done.body)
		id, _ := con.(string)
		r.is(r.api(r.acting(ws, "u2"), post, "/v1/connections/"+id+"/ops/slack.channel.list", object{}), http.StatusOK)
		before = posted()
		a := message("u2", con)
		r.check(a.status == http.StatusForbidden && posted() == before, "a write with an account connected only to read: status %d %s, %d messages at Slack",
			a.status, a.text("code"), posted()-before)
		again := r.is(create("u2", "", object{"connection": con}), http.StatusCreated)
		r.check(again.text("sign_in") == "oauth_user_read" && again.body["new_accounts"] == nil, "signing in again says %v", again.body)

		r.must(narrow(), "the pool's host allows only reading")
		r.slackOffer(ws, "read_only")
		all := r.is(create("u2", "oauth_user", nil), http.StatusCreated)
		r.check(all.text("new_accounts") == "read_only", "the session says %v", all.body)
		b = r.browser()
		b.open(all.text("url"))
		b.shows("only read a newly connected account, even if Slack asks for more.")
	}}}
	return runCases(ctx, cases, func(r *run) { r.Target, r.contract, r.dpop, r.nonces = target, contract, key, map[string]string{} }), nil
}

// slackOffer waits until the workspace's pool has said what new accounts may do, and returns what is said of Slack.
func (r *run) slackOffer(ws, newAccounts string) map[string]any {
	for until := time.Now().Add(2 * time.Minute); ; r.pause() {
		a := r.is(r.manage(get, "/connectors?workspace="+ws, nil), http.StatusOK)
		if a.text("new_accounts") == newAccounts {
			for _, k := range a.items() {
				if k["connector"] == "slack" {
					r.check(k["offered"] == true, "Slack isn't offered: %v", k)
					return k
				}
			}
		}
		r.check(time.Now().Before(until), "new accounts are %q, want %q", a.text("new_accounts"), newAccounts)
	}
}

func (b *browser) shows(words ...string) {
	page := html.UnescapeString(b.page)
	for _, w := range words {
		b.r.check(strings.Contains(page, w), "the page doesn't say %q: %s", w, page)
	}
}

// slack clicks and comes back from Slack's page, where the person agrees.
func (b *browser) slack() {
	b.press("start")
	b.r.check(b.left != nil, "the browser isn't sent to Slack: status %d", b.code)
	b.do(get, b.left.String(), url.Values{}, "")
	b.r.check(b.at != nil, "Slack doesn't send the browser back")
}
