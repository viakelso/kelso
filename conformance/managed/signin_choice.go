package managed

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// SignInChoice connects Slack in the ways that the product chooses: as the app's one bot, and as a person who only lets it read,
// though Slack gives more. The pool's host lets new accounts be changed, until narrow takes that back. posted counts the messages
// that reached Slack.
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
			r.check(way["method"] == "oauth2" && (way["signs_in_as"] == "bot") == (id == "oauth_app") && (way["default"] == true) == (id == "oauth_app") &&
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
		b.slack(false)
		r.ended(r.read(ws, bot.text("id")), "awaiting_completion", "")
		done := r.is(r.complete(ws, bot.text("id"), b.returned().Get("code"), "u1"), http.StatusOK)
		r.ended(done, "completed", "")
		r.check(done.object("connection")["account_id_steady"] == false && done.object("connection")["account_host"] == "slack.com", "the bot's account is %v", done.body)
		before := posted()
		r.is(message("u1", done.object("connection")["id"]), http.StatusOK)
		r.check(posted() == before+1, "the bot's message didn't reach Slack")

		taken := r.is(create("u2", "oauth_app", nil), http.StatusCreated)
		b = r.browser()
		b.open(taken.text("url"))
		b.slack(false)
		b.shows("bot is already connected by somebody else in this workspace.", "sign in as yourself instead.")
		r.ended(r.read(ws, taken.text("id")), "failed", "bot_already_connected")

		person := r.is(create("u2", "oauth_user_read", nil), http.StatusCreated)
		b = r.browser()
		b.open(person.text("url"))
		b.shows("As yourself, only to read.", "only read this account, not change anything in it.")
		b.slack(false)
		b.shows("gave more than you chose; kelso uses only reading.")
		b.press("return")
		done = r.is(r.complete(ws, person.text("id"), b.returned().Get("code"), "u2"), http.StatusOK)
		r.ended(done, "completed", "")
		con := done.object("connection")["id"]
		r.check(done.text("sign_in") == "oauth_user_read" && done.object("connection")["limited"] == false, "the completed session says %v", done.body)
		id, _ := con.(string)
		r.is(r.api(r.acting(ws, "u2"), post, "/v1/connections/"+id+"/ops/slack.channel.list", object{}), http.StatusOK)
		sends := func(user string, con any) string {
			id, _ := con.(string)
			for _, v := range r.is(r.api(r.acting(ws, user), get, "/v1/catalog?connection="+id, nil), http.StatusOK).body["ops"].([]any) {
				op, _ := v.(map[string]any)
				if op["id"] != "slack.message.post" {
					continue
				}
				for _, c := range op["connections"].([]any) {
					if c, _ := c.(map[string]any); c["connection"] == id {
						said, _ := c["outcome"].(string)
						return said
					}
				}
			}
			return "not listed"
		}
		notSent := func(what, user string, con any, code string) {
			n := posted()
			a := message(user, con)
			r.check(a.status == http.StatusForbidden && a.text("code") == code && posted() == n, "%s: status %d %s (%s), %d messages at Slack", what,
				a.status, a.text("code"), a.text("detail"), posted()-n)
		}
		notSent("a write with an account connected only to read", "u2", con, "policy_denied")
		r.check(sends("u2", con) == "deny", "the catalog says of sending with an account connected only to read: %s", sends("u2", con))
		again := r.is(create("u2", "", object{"connection": con}), http.StatusCreated)
		r.check(again.text("sign_in") == "oauth_user_read" && again.body["new_accounts"] == nil, "signing in again says %v", again.body)

		// An account that was first connected only to read stays so, and says it once the person agrees to more.
		through := func(a answer, user string, pages ...string) answer {
			b := r.browser()
			b.open(r.is(a, http.StatusCreated).text("url"))
			b.slack(true)
			if len(pages) > 0 {
				b.shows(pages...)
				b.press("return")
			}
			done := r.is(r.complete(ws, a.text("id"), b.returned().Get("code"), user), http.StatusOK)
			r.ended(done, "completed", "")
			return done
		}
		done = through(create("u2", "oauth_user", object{"connection": con}), "u2")
		r.check(done.object("connection")["id"] == con && done.object("connection")["limited"] == true, "an account connected first only to read says %v", done.body)
		notSent("a write with an account connected first only to read", "u2", con, "policy_denied")
		// Disconnecting it doesn't free it from that.
		id, _ = con.(string)
		for until := time.Now().Add(time.Minute); r.manage(del, "/"+ws+"/connections/"+id, nil).status != http.StatusOK; r.pause() {
			r.check(time.Now().Before(until), "the disconnected account's credential isn't destroyed")
		}
		done = through(create("u2", "oauth_user", nil), "u2")
		r.check(done.object("connection")["limited"] == true, "an account connected anew after it was first connected only to read says %v", done.body)

		// One that could write is only read while the person wants it so.
		ws = r.workspace()
		r.is(r.manage(http.MethodPatch, "/"+ws, object{"policy": object{"shortcut": "full-access"}}), http.StatusOK)
		r.slackOffer(ws, "changes_allowed")
		con = through(create("u1", "oauth_user", nil), "u1").object("connection")["id"]
		r.is(message("u1", con), http.StatusOK)
		done = through(create("u1", "oauth_user_read", object{"connection": con}), "u1", "gave more than you chose")
		r.check(done.object("connection")["id"] == con && done.object("connection")["limited"] == false, "signed in again only to read: %v", done.body)
		notSent("a write after signing in again only to read", "u1", con, "use_not_permitted")
		said := message("u1", con)
		r.check(said.text("reason") == "scopes_not_agreed", "a write after signing in again only to read says %v", said.body)
		through(create("u1", "oauth_user", object{"connection": con}), "u1")
		r.is(message("u1", con), http.StatusOK)

		ws = r.workspace()
		r.is(r.manage(http.MethodPatch, "/"+ws, object{"policy": object{"shortcut": "full-access"}}), http.StatusOK)
		r.must(narrow(), "the pool's host allows only reading")
		r.slackOffer(ws, "read_only")
		all := r.is(create("u2", "oauth_user", nil), http.StatusCreated)
		r.check(all.text("new_accounts") == "read_only", "the session says %v", all.body)
		b = r.browser()
		b.open(all.text("url"))
		b.shows("only read a newly connected account, even if Slack asks for more.")
		b.slack(false)
		done = r.is(r.complete(ws, all.text("id"), b.returned().Get("code"), "u2"), http.StatusOK)
		r.check(done.object("connection")["limited"] == true, "an account that the host lets only be read says %v", done.body)
		notSent("a write where the host allows only reading", "u2", done.object("connection")["id"], "policy_denied")
	}}}
	return runCases(ctx, cases, func(r *run) { r.Target, r.contract, r.dpop, r.nonces = target, contract, key, map[string]string{} }), nil
}

// slackOffer is offer for Slack.
func (r *run) slackOffer(ws, newAccounts string) map[string]any {
	return r.offer(ws, "slack", newAccounts)
}

// offer waits until the workspace's pool has said that new accounts may do newAccounts, or with an empty one anything at all, and returns what is said of a connector.
func (r *run) offer(ws, connector, newAccounts string) map[string]any {
	for until := time.Now().Add(2 * time.Minute); ; r.pause() {
		a := r.is(r.manage(get, "/connectors?workspace="+ws, nil), http.StatusOK)
		if said := a.text("new_accounts"); said == newAccounts || newAccounts == "" && said != "" {
			for _, k := range a.items() {
				// Until the new workspace's pool has reported, offered is absent.
				if k["connector"] == connector && (k["offered"] != nil || time.Now().After(until)) {
					r.check(k["offered"] == true, "%s isn't offered: %v", connector, k)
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

// forms are those of the fake service's page: each has a button that ends the sign-in in one way.
var forms, fields = regexp.MustCompile(`(?s)<form .*?</form>`), regexp.MustCompile(`name="(account|label|wider)" value="([^"]*)"`)

// slack clicks and comes back from Slack's page, where the person agrees and Slack gives all that it can. At the fake, which plays
// Slack itself, they press a button, or with ordered an order does that.
func (b *browser) slack(ordered bool) {
	b.start()
	if b.left == nil && strings.HasPrefix(b.at.Path, "/fake-service/") {
		person := SignIn{Result: "ok", Account: "T0FAKE:U0OCTOCAT", Label: "octocat", Wider: true}
		if ordered {
			b.r.order(Order{Do: NextSignIn, SignIn: &person})
			b.open(b.at.String())
			return
		}
		form := url.Values{"do": {"ok"}}
		for i, f := range forms.FindAllString(b.page, -1) {
			if i == 0 || strings.Contains(f, "gives more") {
				for _, v := range fields.FindAllStringSubmatch(f, -1) {
					form.Set(v[1], html.UnescapeString(v[2]))
				}
			}
		}
		b.do(post, b.at.String(), form, b.r.URL)
		return
	}
	b.r.check(b.left != nil, "the browser isn't sent to Slack: status %d", b.code)
	b.do(get, b.left.String(), url.Values{}, "")
	// A gateway limits how many sign-ins come back from one address, and its page asks to wait and load it again.
	for until := time.Now().Add(time.Minute); b.code == http.StatusTooManyRequests && time.Now().Before(until); b.open(b.at.String()) {
		b.r.pause()
	}
	b.r.check(b.at != nil, "Slack doesn't send the browser back")
}
