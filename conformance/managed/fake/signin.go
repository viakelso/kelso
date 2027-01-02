package fake

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
)

// way is one way to sign in at a service, in the words of the real gateway.
type way struct {
	id, description string
	bot             bool // it connects the app's one bot, whoever signs in
	asks            []string
	writes          bool
	sealed          bool   // the person pastes a token or types a password on kelso's page
	rights          string // what every such token may do
}

const (
	slackPeople  = "See the channels of your Slack workspace and the people in it"
	slackRead    = "Read all public channels, and the private channels and direct messages that you are in, with their files and reactions"
	slackSearch  = "Search everything that you can see in Slack"
	allItsRights = "Use all the rights that the token was made with, which kelso can't make smaller at "
	slackSend    = "Send, change and delete messages, files and reactions in your name, and start direct messages"
)

// ways are those of the connectors that the fake offers, the default first.
var ways = map[string][]way{
	"github": {{id: "oauth_app", description: "Full access to repositories", asks: []string{
		"Read and change all your repositories, private ones included, with their code, settings, webhooks and who has access",
		"Manage your own projects, and the projects, invitations, team memberships and webhooks of your organisations"}, writes: true}},
	"slack": {
		{id: "oauth_app", description: "As the app's bot, in the channels it is added to", bot: true, asks: []string{
			"Read the channels that the bot is in, with their files and reactions",
			"Send, change and delete messages, files and reactions as the bot", slackPeople}, writes: true},
		{id: "oauth_user_read", description: "As yourself, only to read", asks: []string{slackRead, slackSearch, slackPeople}},
		{id: "oauth_user", description: "As yourself, to read and write", asks: []string{slackRead, slackSearch, slackSend, slackPeople}, writes: true},
		{id: "oauth_user_no_search", description: "As yourself, to read and write, without search", asks: []string{slackRead, slackSend, slackPeople}, writes: true},
	},
	"gitlab": {{id: "token", description: "With an access token, also on your own GitLab server", asks: []string{
		"With the scope api: read and change everything that the token's account can, in all its groups and projects, with code and packages",
		"With the scope read_api: only read that", allItsRights + "GitLab, so make one with no more than is needed"}, writes: true, sealed: true}},
	mailbox: {{id: "password", description: "With the password of your mailbox, or an app password", asks: []string{
		"Read, change, move and delete all the mail in your mailbox", "Send mail in your name, unless you leave out the server for sending",
		"A password has all the rights of your mailbox, which kelso can't make smaller at your provider. An app password can be taken back there without changing your own"}, writes: true, sealed: true,
		rights: "Everything that your password allows in this mailbox"}},
	"mattermost": {{id: "token", description: "With an access token", asks: []string{
		"Read and change everything that the token's account can in Mattermost, such as messages, files and channels, private ones included",
		allItsRights + "Mattermost, so use an account that isn't an administrator"}, writes: true, sealed: true, rights: "Everything that this account can do in Mattermost"}},
	"telegram": {{id: "bot_token", description: "With your bot's token", bot: true, asks: []string{
		"Read the messages that the bot gets, with their files, and see the chats it is in",
		"Send, change and delete messages as the bot, and do all else that the bot can in its chats", allItsRights + "Telegram"}, writes: true, sealed: true,
		rights: "Everything that this bot can do in Telegram"}},
}

// mailbox is the connector whose page asks for an address and a password instead of a token.
const mailbox = "mail"

// noApp are the ways for which the pool's host has set no OAuth app. GitLab's default is among them, so that a session there has
// to name its way.
var noApp = map[string][]string{"gitlab": {"oauth_app", "oauth_app_read"}}

// undecided says that a connector's default way isn't offered, and the session names none or one that isn't offered either.
func undecided(connector, chosen string) bool {
	return len(noApp[connector]) > 0 && (chosen == "" || slices.Contains(noApp[connector], chosen))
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

// sealedWay is the way of a connection whose token the pool's host pasted: none where the connector can't take one from a person.
func sealedWay(connector string) string {
	for _, w := range ways[connector] {
		if w.sealed {
			return w.id
		}
	}
	return ""
}

// SignInWords are the texts of each connector's ways to sign in, with the id first.
func SignInWords() map[string][][]string {
	out := map[string][][]string{}
	for connector, all := range ways {
		for _, w := range all {
			words := []string{w.id, w.description}
			for _, a := range w.asks {
				if rest, of := strings.CutPrefix(a, allItsRights); of {
					words = append(words, allItsRights)
					a = rest
				}
				words = append(words, a)
			}
			out[connector] = append(out[connector], words)
		}
	}
	return out
}

func (g *Gateway) viewWays(connector string) []any {
	out := []any{}
	for i, w := range ways[connector] {
		as := "person"
		if w.bot {
			as = "bot"
		}
		method := "oauth2"
		if w.sealed && g.has("method") {
			method = "sealed"
		}
		out = append(out, map[string]any{"id": w.id, "method": method, "description": w.description, "signs_in_as": as, "asks_for": w.asks, "asks_to_write": w.writes,
			"default": i == 0 && len(noApp[connector]) == 0})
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
	chosen, _ := wayOf(s.Connector, s.SignIn)
	switch {
	case chosen.sealed && s.Phase == "awaiting_completion":
		rights := chosen.rights
		if rights == "" {
			rights = "Not known: " + service + " doesn't say it of this token"
		}
		if s.Connector == mailbox {
			return []string{"Is this the right mailbox?", "Your mail provider accepted the password.", "Login: " + s.Label, "The password's rights: " + rights}
		}
		return []string{"Is this the right account?", service + " accepted the token.", "Account: " + s.Label, "The token's rights: " + rights}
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
		buttons := []button{{Action: r.URL.RequestURI(), Do: "return", Label: "Back"}}
		if chosen, _ := wayOf(s.Connector, s.SignIn); chosen.sealed && s.Phase == "awaiting_completion" {
			buttons[0].Label = "Yes, back"
			buttons = append(buttons, button{Action: r.URL.RequestURI(), Do: "back", Label: "No, don't connect it"})
		}
		show(w, http.StatusOK, shown{Title: "Connect " + serviceName(s.Connector), Text: text, Buttons: buttons})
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
		more := service + " asks for more."
		if chosen.sealed {
			more = "the token allows more."
		}
		if s.Connector == mailbox {
			more = "the password allows more."
		}
		out.Text = append(out.Text, "kelso lets the product only read a newly connected account, even if "+more)
	}
	if s.Connector == mailbox {
		out.Title = "Connect your mailbox"
		out.Text, out.List = append(out.Text, "You'll type your mail address and then the password of your mailbox, or an app password.", noMicrosoft, "What the password lets kelso do:"), chosen.asks
		return out
	}
	if chosen.sealed {
		out.Text, out.List = append(out.Text, "You'll paste a token from "+service+" on the next page.", "What a token lets kelso do:"), chosen.asks
		return out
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

// people are the two accounts behind the buttons, by connector.
var people = map[string][2]managed.SignIn{
	"slack":      {{Account: "T0FAKE:U0OCTOCAT", Label: "octocat"}, {Account: "T0FAKE:U0HUBOT", Label: "hubot"}},
	mailbox:      {{Account: "octocat@example.test@mail.example.test", Label: "octocat@example.test"}, {Account: "hubot@example.test@mail.example.test", Label: "hubot@example.test"}},
	"mattermost": {{Account: "fakeoctocat000000000000001", Label: "octocat"}, {Account: "fakehubot00000000000000002", Label: "hubot"}},
	"telegram":   {{Account: "7000000001", Label: "octocat_bot"}, {Account: "7000000002", Label: "hubot_bot"}},
}

func accountsOf(connector string) [2]managed.SignIn {
	if p, ok := people[connector]; ok {
		return p
	}
	return [2]managed.SignIn{{Account: "583231", Label: "octocat"}, {Account: "480938", Label: "hubot"}}
}

// tokenTries is how many tokens a service may refuse in one session.
const tokenTries = 5

// tokenPage stands for the page on which a real gateway has the person type a server and a token. The fake takes none: each button
// says what was pasted.
func tokenPage(s *session, action, note string) shown {
	who := accountsOf(s.Connector)
	paste := func(a managed.SignIn) button {
		return button{Action: action, Do: "ok", Label: "Paste the token of " + a.Label, Fields: map[string]string{"account": a.Account, "label": a.Label}}
	}
	out := shown{Title: "Connect " + serviceName(s.Connector), Text: []string{"Here the person pastes a token. Never paste a real one into the fake: press what was pasted."},
		Buttons: []button{paste(who[0]), paste(who[1]), {Action: action, Do: "token_rejected", Label: "Paste a token that the service refuses"},
			{Action: action, Do: "service_unavailable", Label: "The service fails"}, {Action: action, Do: "back", Label: "Back"}}}
	if s.Connector == mailbox {
		out.Text[0] = "Here the person types a mail address and its password. Never type a real one into the fake: press what was typed."
		out.Buttons[0].Label, out.Buttons[1].Label = "Type the password of "+who[0].Label, "Type the password of "+who[1].Label
		out.Buttons[2].Label = "Type a password that the provider refuses"
		out.Buttons = slices.Insert(out.Buttons, 3, button{Action: action, Do: passwordUnavailable, Label: "Type an address at Outlook.com"})
	}
	if note != "" {
		out.Text = append([]string{note}, out.Text...)
	}
	return out
}

// passwordUnavailable is an address whose provider takes no password: the person hears it before they could type one.
const (
	passwordUnavailable = "password_unavailable"
	noMicrosoft         = "Mail at Microsoft 365, Outlook.com, Hotmail or Live can't be connected in this way, because Microsoft doesn't take passwords from other programs any more, app passwords included."
)

// refusedToken counts a token that the service didn't accept. The person may paste another until the tries are used up.
func (g *Gateway) refusedToken(s *session) (note string, over bool) {
	s.Refused++
	if left := tokenTries - s.Refused; left > 0 || !g.has("tries") {
		what := serviceName(s.Connector) + " doesn't accept this token."
		if s.Connector == mailbox {
			what = "Your mail provider doesn't accept this login and password."
		}
		return what + " Tries left: " + strconv.Itoa(left) + ".", false
	}
	return "", true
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
		who := accountsOf(s.Connector)
		octocat, hubot := who[0].Account, who[1].Account
		out = append(out, choice("ok", "Sign in as octocat", octocat, "octocat", ""), choice("ok", "Sign in as hubot", hubot, "hubot", ""))
		if !chosen.writes {
			out = append(out, choice("ok", "Sign in as octocat, and the service gives more than was chosen", octocat, "octocat", "yes"))
		}
	}
	return append(out, choice("declined", "Decline", "", "", ""), choice("service_refused", "An administrator must approve first", "", "", ""),
		choice("service_unavailable", "The service fails", "", "", ""), choice("refresh_required", "Give access that ends soon", "", "", ""),
		choice("setup_error", "The OAuth app is set up wrongly", "", "", ""))
}
