package managed_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/pkg/manifest"
)

var slackWays = []string{"oauth_app", "oauth_user_read", "oauth_user", "oauth_user_no_search"}

// offersSlack lets the app's customers connect Slack too, in each way or in those given.
func (w *connectWorld) offersSlack(ways ...string) {
	w.Helper()
	if _, err := w.reg.SetCeiling(w.Context(), w.by.App, func(c *managed.Ceiling) { c.Connectors = []string{"github", "slack"} }); err != nil {
		w.Fatal(err)
	}
	if err := w.reg.SetConnectSettings(w.Context(), w.by.App, managed.ConnectSettings{Name: "Board", ReturnURLs: []string{"https://product.test/connected"}, Connectors: []string{"github", "slack"}}); err != nil {
		w.Fatal(err)
	}
	if ways == nil {
		ways = slackWays
	}
	for _, id := range ways {
		w.pool.offers = append(w.pool.offers, managed.SignInOffer{Connector: "slack", Major: 1, Authorization: id, App: "shared"})
	}
}

func (w *connectWorld) tryChoose(connector, way string, again ...core.ConnectionID) (managed.ConnectSession, error) {
	in := managed.ConnectCreate{User: "u1", Connector: connector, SignIn: way, ReturnURL: "https://product.test/connected", State: strings.Repeat("a", 24)}
	if len(again) > 0 {
		in.Connection = again[0]
	}
	return w.engine.Create(w.Context(), w.by, w.workspace.ID, in)
}

func (w *connectWorld) choose(connector, way string, again ...core.ConnectionID) managed.ConnectSession {
	w.Helper()
	s, err := w.tryChoose(connector, way, again...)
	if err != nil {
		w.Fatal(err)
	}
	return s
}

// Every sign-in of the connectors has words, with the manifest's first as the first: that is the one the broker takes when nobody
// chose. Those that only read are told from the others by their name, as the connectors give it. A typed secret has words where
// the broker's pool takes one.
func TestConnectWaysAreTheManifests(t *testing.T) {
	for _, mf := range manifests.All() {
		var m manifest.Manifest
		if err := json.Unmarshal(mf.JSON, &m); err != nil {
			t.Fatal(err)
		}
		first := true
		for _, v := range m.Auth.Variants {
			w, ok := managed.ConnectWay(m.ID, v.ID)
			if v.Kind != manifest.AuthOAuth2 && !slices.Contains([]string{"telegram bot_token", "mattermost token", "gitlab token", "mail password"}, m.ID+" "+v.ID) {
				if ok {
					t.Errorf("%s %s is no sign-in", m.ID, v.ID)
				}
				continue
			}
			if w.Sealed() == (v.Kind == manifest.AuthOAuth2) {
				t.Errorf("%s %s is sealed: %v", m.ID, v.ID, w.Sealed())
			}
			if w.Sealed() {
				var typed []string
				for _, f := range w.Form.Fields {
					typed = append(typed, f.Key)
				}
				if m.ID == "mail" {
					for _, f := range typed {
						if _, ok := m.ConfigField(f); !ok || len(typed) != 8 {
							t.Errorf("mail asks for %v", typed)
						}
					}
				} else if takes := slices.ContainsFunc(m.Config, func(f manifest.ConfigField) bool { return f.Name == "host" }); takes != slices.Equal(typed, []string{"host"}) || !takes && len(typed) > 0 {
					t.Errorf("%s %s asks for %v", m.ID, v.ID, typed)
				}
			}
			if !ok || w.Description == "" || len(w.AsksFor) == 0 {
				t.Errorf("no words for %s %s", m.ID, v.ID)
			}
			if w.Writes == strings.HasSuffix(v.ID, "_read") {
				t.Errorf("%s %s writes: %v", m.ID, v.ID, w.Writes)
			}
			if d, _ := managed.ConnectWay(m.ID, ""); first && d.ID != v.ID {
				t.Errorf("%s: the default is %q, the broker takes %q", m.ID, d.ID, v.ID)
			}
			first = false
		}
	}
}

// The words were written for exactly these scopes, from the services' documentation of them. When a manifest asks for others, read
// that again, correct the words in connect_ways.go, and only then the list here. Notion has no scopes.
func TestConnectWordsAreForTheseScopes(t *testing.T) {
	const gmail, google = "https://www.googleapis.com/auth/gmail.", "https://www.googleapis.com/auth/"
	const events, files, who = google + "calendar.events " + google + "calendar.calendarlist.readonly ", google + "drive.readonly " + google + "drive ", "openid email"
	const slackUser = "channels:read groups:read im:read mpim:read channels:history groups:history im:history mpim:history "
	const slackWrites = "chat:write reactions:write im:write mpim:write files:read files:write"
	read := map[string]string{
		"github oauth_app": "repo", "gitlab oauth_app": "api", "gitlab oauth_app_read": "read_api",
		"linear oauth_app": "read read,write", "linear oauth_app_read": "read", "notion oauth_app": "",
		"microsoft oauth_read":       "Mail.Read User.Read offline_access",
		"google oauth_app":           gmail + "readonly " + gmail + "send " + gmail + "modify " + events + files + who,
		"google oauth_calendar_send": gmail + "send " + events + who,
		"google oauth_mail_files":    gmail + "readonly " + gmail + "modify " + files + who,
		"slack oauth_app":            "channels:read groups:read channels:history groups:history chat:write reactions:read reactions:write users:read files:read files:write",
		"slack oauth_user_read":      slackUser + "search:read reactions:read users:read files:read",
		"slack oauth_user":           slackUser + "search:read reactions:read users:read " + slackWrites,
		"slack oauth_user_no_search": slackUser + "reactions:read users:read " + slackWrites,
	}
	for _, mf := range manifests.All() {
		var m manifest.Manifest
		if err := json.Unmarshal(mf.JSON, &m); err != nil {
			t.Fatal(err)
		}
		for _, v := range m.Auth.Variants {
			if v.Kind != manifest.AuthOAuth2 {
				continue
			}
			way := m.ID + " " + v.ID
			if want, ok := read[way]; !ok || strings.Join(v.OAuth.Scopes, " ") != want {
				t.Errorf("%s asks for %q, its words are for %q", way, strings.Join(v.OAuth.Scopes, " "), want)
			}
			delete(read, way)
		}
	}
	if len(read) != 0 {
		t.Errorf("no such sign-ins: %v", read)
	}
}

// The broker gets exactly the chosen way in each of its orders, and nothing at all when nobody chose.
func TestConnectChosenSignInReachesTheBroker(t *testing.T) {
	for _, way := range append([]string{""}, slackWays...) {
		t.Run("way "+way, func(t *testing.T) {
			w := newConnectWorld(t)
			w.offersSlack()
			s := w.choose("slack", way)
			if s.SignIn != way || w.get(s.ID).SignIn != way {
				t.Errorf("the session says %q, then %q", s.SignIn, w.get(s.ID).SignIn)
			}
			cookie, state := w.start(s)
			if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, s.ID, w.stage(s, cookie, state), "u1"); err != nil {
				t.Fatal(err)
			}
			w.run(s.ID)
			if got := w.get(s.ID); got.State != "completed" || got.SignIn != way {
				t.Errorf("%s with %q", got.State, got.SignIn)
			}
			var ops []string
			for _, a := range w.pool.calls {
				if ops = append(ops, a.Op); a.Binding.Authorization != way {
					t.Errorf("%s with %q", a.Op, a.Binding.Authorization)
				}
			}
			for _, op := range []string{"staging.begin", "staging.stage", "staging.activate"} {
				if !slices.Contains(ops, op) {
					t.Errorf("no %s in %v", op, ops)
				}
			}
		})
	}
}

// What can't be chosen is refused before there is a link, and what stops being offered before anybody is sent away.
func TestConnectRefusesASignInThatIsNotOffered(t *testing.T) {
	w := newConnectWorld(t)
	w.offersSlack("oauth_app", "oauth_user_read")
	for _, known := range []bool{true, false} {
		w.pool.known = known
		for _, way := range []string{"nothing", "user_token", "oauth_calendar_send", "OAUTH_USER"} {
			_, err := w.tryChoose("slack", way)
			refusal(t, "an unknown way", err, problem.InvalidInput, "connect session: sign_in")
		}
	}
	w.pool.known = true
	_, err := w.tryChoose("slack", "oauth_user")
	refusal(t, "one the pool doesn't offer", err, problem.CeilingDenied, "slack oauth_user")
	w.pool.offers[1].App, w.pool.offers[1].Reason = "", "no_oauth_app"
	_, err = w.tryChoose("slack", "oauth_app")
	refusal(t, "one without an app", err, problem.CeilingDenied, "slack oauth_app")
	if n := w.fix.Scalar(`SELECT count(*) FROM connect_sessions WHERE workspace_id = $1`, string(w.workspace.ID)); n != int64(0) {
		t.Errorf("%v sessions", n)
	}

	s := w.choose("slack", "oauth_user_read")
	w.pool.offers = slices.DeleteFunc(w.pool.offers, func(o managed.SignInOffer) bool { return o.Authorization == "oauth_user_read" })
	w.pool.offers[1].App, w.pool.offers[1].Reason = "shared", "" // another way at the same service is no substitute
	err = w.engine.Start(t.Context(), w.workspace.ID, s.ID, s.URL[strings.LastIndex(s.URL, "/")+1:], browserCookie())
	want(t, err, problem.NotFound)
	if got := w.get(s.ID); got.State != "created" || len(w.pool.calls) != 0 {
		t.Errorf("%s after %d orders", got.State, len(w.pool.calls))
	}
}

// Signing in again takes the way of the connection, unless the product says another: the bot isn't the person's account.
func TestConnectAgainKeepsTheWay(t *testing.T) {
	w := newConnectWorld(t)
	w.offersSlack()
	a := &accounts{list: map[core.ConnectionID]core.ManagedConnection{}}
	w.ws.UseConnections(a)
	w.pool.newAccounts = managed.NewAccountsReadOnly
	for _, tc := range []struct{ has, chosen, want string }{
		{"oauth_user", "", "oauth_user"}, {"oauth_user", "oauth_user_read", "oauth_user_read"}, {"oauth_app", "", "oauth_app"},
		{"", "oauth_user_read", "oauth_user_read"}, // not known, and named
	} {
		id := core.ConnectionID(ids.New(ids.PrefixConnection))
		a.list[id] = core.ManagedConnection{ID: id, User: "u1", Connector: "slack", State: core.ManagedActive, SignIn: tc.has}
		s := w.choose("slack", tc.chosen, id)
		if s.SignIn != tc.want {
			t.Errorf("connected with %q, chosen %q: %q", tc.has, tc.chosen, s.SignIn)
		}
		if s.NewAccounts != "" {
			t.Error("a connected account is told what new ones may do")
		}
	}
	// The default could ask for more than the person agreed to, so without a known way nobody is sent anywhere.
	for reported, code := range map[bool]problem.Code{false: problem.CheckUnavailable, true: problem.InvalidInput} { // true: a pasted token
		id := core.ConnectionID(ids.New(ids.PrefixConnection))
		a.list[id] = core.ManagedConnection{ID: id, User: "u1", Connector: "slack", State: core.ManagedActive, SignInReported: reported}
		_, err := w.tryChoose("slack", "", id)
		want(t, err, code)
		if s := w.choose("slack", "oauth_user", id); s.SignIn != "oauth_user" {
			t.Errorf("named, it is %q", s.SignIn)
		}
	}
}

// The page says what was chosen and what the account may do, and nothing that it doesn't know.
func TestConnectPageSaysWhatWasChosen(t *testing.T) {
	const way, readWay = "The way to sign in:", "kelso lets Board only read this account, not change anything in it."
	const readNew, bot = "kelso lets Board only read a newly connected account, even if SLACK asks for more.", "This connects the app's bot, not your own account."
	all := []string{way, readWay, readNew, bot}
	for name, tc := range map[string]struct {
		way, newAccounts string
		again            bool
		title            string
		says             []string
	}{
		"nothing chosen":             {"", "", false, "Connect your SLACK account", nil},
		"changes are allowed":        {"", managed.NewAccountsChanges, false, "Connect your SLACK account", nil},
		"the host allows reading":    {"", managed.NewAccountsReadOnly, false, "Connect your SLACK account", []string{readNew}},
		"reading and writing":        {"oauth_user", managed.NewAccountsChanges, false, "Connect your SLACK account", []string{way}},
		"chosen, and only reading":   {"oauth_user", managed.NewAccountsReadOnly, false, "Connect your SLACK account", []string{way, readNew}},
		"only to read":               {"oauth_user_read", managed.NewAccountsChanges, false, "Connect your SLACK account", []string{way, readWay}},
		"only to read, both":         {"oauth_user_read", managed.NewAccountsReadOnly, false, "Connect your SLACK account", []string{way, readWay}},
		"the bot":                    {"oauth_app", "", false, "Connect SLACK", []string{way, bot}},
		"again, which keeps its say": {"oauth_user", managed.NewAccountsReadOnly, true, "Connect your SLACK account", []string{way}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newConnectSite(t)
			s.offersSlack()
			s.pool.newAccounts = tc.newAccounts
			var again []core.ConnectionID
			if tc.again {
				id := core.ConnectionID(ids.New(ids.PrefixConnection))
				s.ws.UseConnections(&accounts{list: map[core.ConnectionID]core.ManagedConnection{id: {ID: id, User: "u1", Connector: "slack", State: core.ManagedActive}}})
				again = append(again, id)
			}
			r := s.browser().get(link(s.choose("slack", tc.way, again...)))
			r.has(t, http.StatusOK, append([]string{"<h1>" + tc.title + "</h1>"}, tc.says...)...)
			for _, sentence := range all {
				if !slices.Contains(tc.says, sentence) && strings.Contains(r.body, strings.ReplaceAll(sentence, "'", "&#39;")) {
					t.Errorf("says %q", sentence)
				}
			}
			if chosen, ok := managed.ConnectWay("slack", tc.way); tc.way != "" {
				if !ok {
					t.Fatal("no words")
				}
				r.has(t, http.StatusOK, chosen.Description)
				for _, ask := range chosen.AsksFor {
					r.has(t, http.StatusOK, "<li>"+ask+"</li>")
				}
			} else if strings.Contains(r.body, "<li>") {
				t.Error("lists what nobody chose")
			}
		})
	}
}

// Over HTTP: the list names the ways the pool offers, a session takes one of them, and both say what a new account may do.
func TestConnectChoiceOverHTTP(t *testing.T) {
	s := newConnectSite(t)
	s.offersSlack("oauth_app", "oauth_user_read", "oauth_user")
	in := "?workspace=" + string(s.workspace.ID)
	list := func(query string) (ways []any, newAccounts any) {
		t.Helper()
		code, got := s.api(s.by.App, http.MethodGet, "/connectors"+query, nil)
		if code != http.StatusOK {
			t.Fatalf("%d %v", code, got)
		}
		for _, v := range got["items"].([]any) {
			if m := v.(map[string]any); m["connector"] == "slack" {
				ways, _ = m["sign_ins"].([]any)
			}
		}
		return ways, got["new_accounts"]
	}
	body := func(way any) map[string]any {
		b := map[string]any{"user": "u1", "connector": "slack", "return_url": returnURL, "state": strings.Repeat("a", 24)}
		if way != nil {
			b["sign_in"] = way
		}
		return b
	}
	ways, _ := list(in)
	var got []string
	for _, v := range ways {
		w := v.(map[string]any)
		line := w["id"].(string) + " " + w["signs_in_as"].(string)
		if w["asks_to_write"] == true {
			line += " writes"
		}
		if w["default"] == true {
			line += " default"
		}
		if got = append(got, line); w["description"] == "" || len(w["asks_for"].([]any)) == 0 {
			t.Errorf("no words: %v", w)
		}
	}
	if want := []string{"oauth_app bot writes default", "oauth_user_read person", "oauth_user person writes"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	for _, may := range []string{"", managed.NewAccountsReadOnly, managed.NewAccountsChanges} {
		s.pool.newAccounts = may
		var want any
		if may != "" {
			want = may
		}
		if _, n := list(in); n != want {
			t.Errorf("the list says %v, want %v", n, want)
		}
		code, c := s.api(s.by.App, http.MethodPost, s.sessions(), body("oauth_user_read"))
		if code != http.StatusCreated || c["sign_in"] != "oauth_user_read" || c["new_accounts"] != want {
			t.Errorf("created: %d %v", code, c)
		}
		if _, c = s.api(s.by.App, http.MethodGet, s.sessions()+"/"+c["id"].(string), nil); c["sign_in"] != "oauth_user_read" {
			t.Errorf("read: %v", c)
		}
	}
	// Without a workspace nobody knows what a pool offers, but what each way asks for is the same everywhere.
	if all, n := list(""); len(all) != 4 || n != nil || !reflect.DeepEqual(all[:3], ways) {
		t.Errorf("without a workspace: %v %v", all, n)
	}
	if code, c := s.api(s.by.App, http.MethodPost, s.sessions(), body(nil)); code != http.StatusCreated || c["sign_in"] != nil {
		t.Errorf("no choice: %d %v", code, c)
	}
	for _, way := range []any{"", "nothing", 7, strings.Repeat("x", 65)} {
		if code, c := s.api(s.by.App, http.MethodPost, s.sessions(), body(way)); code != http.StatusBadRequest || c["code"] != string(problem.InvalidInput) {
			t.Errorf("%v: %d %v", way, code, c)
		}
	}
	if code, c := s.api(s.by.App, http.MethodPost, s.sessions(), body("oauth_user_no_search")); code != http.StatusForbidden || c["code"] != string(problem.CeilingDenied) || c["detail"] != "slack oauth_user_no_search" {
		t.Errorf("not offered: %d %v", code, c)
	}
	// A default that isn't offered isn't named as one.
	s.pool.offers = slices.DeleteFunc(s.pool.offers, func(o managed.SignInOffer) bool { return o.Authorization == "oauth_app" && o.Connector == "slack" })
	for _, v := range func() []any { w, _ := list(in); return w }() {
		if v.(map[string]any)["default"] == true {
			t.Errorf("a default that isn't offered: %v", v)
		}
	}
}

// offersMicrosoft lets the app's customers connect Outlook mail.
func (w *connectWorld) offersMicrosoft() {
	w.Helper()
	if _, err := w.reg.SetCeiling(w.Context(), w.by.App, func(c *managed.Ceiling) { c.Connectors = []string{"github", "microsoft"} }); err != nil {
		w.Fatal(err)
	}
	if err := w.reg.SetConnectSettings(w.Context(), w.by.App, managed.ConnectSettings{Name: "Board", ReturnURLs: []string{returnURL}, Connectors: []string{"microsoft"}}); err != nil {
		w.Fatal(err)
	}
	w.pool.offers = append(w.pool.offers, managed.SignInOffer{Connector: "microsoft", Major: 1, Authorization: "oauth_read", App: "shared"})
}

// Microsoft's terms ask for the person's express permission, and a company's administrator can have to give theirs first. The
// person reads both before the sign-in, chosen way or not, and a product learns them from the list.
func TestConnectSaysWhatMicrosoftNeedsBeforehand(t *testing.T) {
	const agents, admin = "AI agents will read the mail of this account, through kelso.", "In a company or school, an administrator may have to approve this app at Microsoft first."
	s := newConnectSite(t)
	s.offersMicrosoft()
	for _, way := range []string{"", "oauth_read"} {
		s.browser().get(link(s.choose("microsoft", way))).has(t, http.StatusOK, agents, admin)
	}
	// Microsoft sends the person back with either word where an administrator has to approve first.
	for _, said := range []string{"access_denied", "consent_required"} {
		c := s.choose("microsoft", "")
		b := s.started(c)
		s.back(c, b.callback(url.Values{"state": {s.stateOf(c.ID)}, "error": {said}}))
		s.is(c.ID, "failed", "declined")
		b.get(page(c)).has(t, http.StatusOK, "ask your administrator first")
	}
	_, got := s.api(s.by.App, http.MethodGet, "/connectors?workspace="+string(s.workspace.ID), nil)
	for _, v := range got["items"].([]any) {
		if m := v.(map[string]any); m["connector"] == "microsoft" {
			w := m["sign_ins"].([]any)[0].(map[string]any)
			if !reflect.DeepEqual(w["before"], []any{agents, admin}) || w["admin_may_have_to_approve"] != true {
				t.Errorf("the list says %v", w)
			}
			return
		}
	}
	t.Errorf("not in the list: %v", got)
}
