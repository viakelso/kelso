package fake

import (
	"net/http"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
)

// way is one way to sign in at a service, in the words of the real gateway.
type way struct {
	id, description string
	bot             bool // it connects the app's one bot, whoever signs in
	asks            []string
	writes          bool
}

const (
	slackPeople = "See the channels of your Slack workspace and the people in it"
	slackRead   = "Read all public channels, and the private channels and direct messages that you are in, with their files and reactions"
	slackSearch = "Search everything that you can see in Slack"
	slackSend   = "Send, change and delete messages, files and reactions in your name, and start direct messages"
)

// ways are those of the connectors that the fake offers, the default first.
var ways = map[string][]way{
	"github": {{"oauth_app", "Full access to repositories", false, []string{
		"Read and change all your repositories, private ones included, with their code, settings, webhooks and who has access",
		"Manage your own projects, and the projects, invitations, team memberships and webhooks of your organisations"}, true}},
	"slack": {
		{"oauth_app", "As the app's bot, in the channels it is added to", true, []string{
			"Read the channels that the bot is in, with their files and reactions",
			"Send, change and delete messages, files and reactions as the bot", slackPeople}, true},
		{"oauth_user_read", "As yourself, only to read", false, []string{slackRead, slackSearch, slackPeople}, false},
		{"oauth_user", "As yourself, to read and write", false, []string{slackRead, slackSearch, slackSend, slackPeople}, true},
		{"oauth_user_no_search", "As yourself, to read and write, without search", false, []string{slackRead, slackSend, slackPeople}, true},
	},
}

// wayOf finds a way to sign in at a connector, its default with an empty id.
func wayOf(connector, id string) (way, bool) {
	for _, w := range ways[connector] {
		if id == "" || w.id == id {
			return w, true
		}
	}
	return way{}, false
}

// SignInWords are the texts of each connector's ways to sign in, with the id first.
func SignInWords() map[string][][]string {
	out := map[string][][]string{}
	for connector, all := range ways {
		for _, w := range all {
			out[connector] = append(out[connector], append([]string{w.id, w.description}, w.asks...))
		}
	}
	return out
}

func viewWays(connector string) []any {
	out := []any{}
	for i, w := range ways[connector] {
		as := "person"
		if w.bot {
			as = "bot"
		}
		out = append(out, map[string]any{"id": w.id, "description": w.description, "signs_in_as": as, "asks_for": w.asks, "asks_to_write": w.writes, "default": i == 0})
	}
	return out
}

// What the pool's host lets a new account do. With notKnown the pool doesn't say it, as one from before that report: a new account
// can only be read, so that a product which took the silence for a permission notices.
const (
	readOnly = "read_only"
	changes  = "changes_allowed"
	notKnown = "not_known"
)

// sayNewAccounts adds what a product learns beforehand.
func (g *Gateway) sayNewAccounts(m map[string]any) {
	if g.newAccounts != notKnown {
		m["new_accounts"] = g.newAccounts
	}
}

// startsReadOnly says whether a new connection to the session's account can only ever be read in this workspace: because of the
// way that was chosen, the pool's host, or an earlier connection to the account, whose limit stays.
func (g *Gateway) startsReadOnly(w *workspace, s *session) bool {
	chosen, _ := wayOf(s.Connector, s.SignIn)
	return !chosen.writes && g.has("read-only way lasts") || g.newAccounts != changes && g.has("new accounts only read") ||
		slices.ContainsFunc(w.Connections, func(k *connection) bool {
			return k.Connector == s.Connector && k.Account == s.Account && k.ReadOnly && g.has("account keeps its limit")
		})
}

// limited says whether the connection may do less than the person agreed to.
func (k *connection) limited() bool {
	chosen, _ := wayOf(k.Connector, k.SignIn)
	return k.ReadOnly && chosen.writes
}

// mayWrite refuses a write that the person or the pool's host didn't allow, as the broker would.
func (g *Gateway) mayWrite(k *connection) *refusal {
	chosen, _ := wayOf(k.Connector, k.SignIn)
	switch {
	case k.ReadOnly:
		return no(problem.PolicyDenied, "hard.access_read")
	case !chosen.writes && g.has("read-only way"):
		bad := no(problem.UseNotPermitted, "whoever connected this account signed in only to read, and this changes something")
		bad.reason = "signed_in_to_read"
		if k.Wider {
			bad.reason = "scopes_not_agreed"
		}
		return bad
	}
	return nil
}

// theBot is the account behind every sign-in as the app's bot.
var theBot = managed.SignIn{Result: "ok", Account: "T0FAKE:U0BOT", Label: "The app's bot"}

// told is a page that the person has to read before going back, and nil where the browser goes straight back.
func (s *session) told(service string) []string {
	switch {
	case s.Reason == botTaken:
		return []string{"This " + service + " bot is already connected by somebody else in this workspace.",
			"If the product lets you choose, sign in as yourself instead."}
	case s.Wider && s.Phase == "awaiting_completion":
		return []string{service + " gave more than you chose; kelso uses only reading."}
	}
	return nil
}

const botTaken = "bot_already_connected"

// leave ends the service's part: the browser goes back to the product, after a page if there is something to say.
func (g *Gateway) leave(w http.ResponseWriter, r *http.Request, s *session, withCode bool) {
	if text := s.told(serviceName(s.Connector)); text != nil {
		show(w, http.StatusOK, shown{Title: "Connect " + serviceName(s.Connector), Text: text,
			Buttons: []button{{Action: r.URL.RequestURI(), Do: "return", Label: "Back"}}})
		return
	}
	back(w, r, s, withCode)
}

func serviceName(connector string) string {
	for _, k := range catalog {
		if k.id == connector {
			return k.name
		}
	}
	return connector
}

// firstPage is the page behind a session's link.
func (g *Gateway) firstPage(s *session, action string) shown {
	service := serviceName(s.Connector)
	out := shown{Title: "Connect " + service, Text: []string{"The account will be used by the person who started this in the app."},
		Buttons: []button{{Action: action, Do: "start", Label: "Continue"}, {Action: action, Do: "back", Label: "Back"}}}
	chosen, _ := wayOf(s.Connector, s.SignIn)
	switch {
	case s.SignIn != "" && !chosen.writes:
		out.Text = append(out.Text, "kelso lets the product only read this account, not change anything in it.")
	case s.Wanted == "" && g.newAccounts == readOnly:
		out.Text = append(out.Text, "kelso lets the product only read a newly connected account, even if "+service+" asks for more.")
	}
	if s.SignIn != "" {
		if chosen.bot {
			out.Text = append(out.Text, "This connects the app's bot, not your own account.")
		}
		out.Text = append(out.Text, "The way to sign in: "+chosen.description+". "+service+" will ask you to allow this:")
		out.List = chosen.asks
	}
	return out
}

// serviceButtons are those of the fake service for a session: who signs in, and how else it can end.
func serviceButtons(s *session, action string) []button {
	choice := func(do, label, account, name, wider string) button {
		return button{Action: action, Do: do, Label: label, Fields: map[string]string{"account": account, "label": name, "wider": wider}}
	}
	chosen, _ := wayOf(s.Connector, s.SignIn)
	var out []button
	switch {
	case chosen.bot:
		out = append(out, choice("ok", "Allow the app's bot", theBot.Account, theBot.Label, ""))
	default:
		octocat, hubot := "583231", "480938"
		if s.Connector == "slack" {
			octocat, hubot = "T0FAKE:U0OCTOCAT", "T0FAKE:U0HUBOT"
		}
		out = append(out, choice("ok", "Sign in as octocat", octocat, "octocat", ""), choice("ok", "Sign in as hubot", hubot, "hubot", ""))
		if !chosen.writes {
			out = append(out, choice("ok", "Sign in as octocat, and the service gives more than was chosen", octocat, "octocat", "yes"))
		}
	}
	return append(out, choice("declined", "Decline", "", "", ""), choice("service_refused", "An administrator must approve first", "", "", ""),
		choice("service_unavailable", "The service fails", "", "", ""), choice("refresh_required", "Give access that ends soon", "", "", ""),
		choice("setup_error", "The OAuth app is set up wrongly", "", "", ""))
}
