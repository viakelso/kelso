package pool

import (
	"context"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

func TestSignInOffersUseTheSameHostAppChoiceWithoutSecrets(t *testing.T) {
	s, _, _ := newApps(t)
	m, err := fakes.Manifest("github")
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.Auth.Variants {
		if o := m.Auth.Variants[i].OAuth; o != nil {
			o.TokenURL = tokenServer + "/token"
		}
	}
	m.Fence[brokerlocal.SlotOAuth] = []string{tokenServer + "/token"}
	variants := []manifest.Manifest{m}
	if _, err := s.r.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "first-product", ManagingApp: app1}, {ID: "second-product", ManagingApp: app2}}}, 0); err != nil {
		t.Fatal(err)
	}
	read := func(app, want string) {
		t.Helper()
		offers, err := s.Of(app).SignIns(variants)
		if err != nil {
			t.Fatal(err)
		}
		if len(offers.Offers) == 0 {
			t.Fatal("no OAuth authorizations reported")
		}
		for _, o := range offers.Offers {
			if o.Connector != "github" || o.Major != 1 || o.Authorization == "" {
				t.Fatalf("authorization: %s", o)
			}
			if want == "" || want == "app_needs_servers" {
				reason := "no_oauth_app"
				if want != "" {
					reason = want
				}
				if o.App != "" || o.Reason != reason {
					t.Fatalf("unavailable: %s", o)
				}
			} else if o.App != want || o.Reason != "" {
				t.Fatalf("want %s: %s", want, o)
			}
		}
		raw, _ := proto.Marshal(offers)
		canary.AssertAbsent(t, "sign-in offers", raw)
		for _, private := range []string{"first-product", "second-product", "client-shared", "client-own"} {
			if strings.Contains(string(raw), private) {
				t.Fatalf("reported private app metadata %q", private)
			}
		}
	}
	read(app1, "")
	enter(t, s, "client-shared", "", canary.ClientSecret("offer-shared"))
	if err := s.Allow("github", "client-shared", app1, true); err != nil {
		t.Fatal(err)
	}
	read(app1, "shared")
	read(app2, "")
	enter(t, s, "client-own", app1, canary.ClientSecret("offer-own"))
	read(app1, "product")
	read(app2, "")
	if err := s.Remove(context.Background(), "github", "client-own"); err != nil {
		t.Fatal(err)
	}
	read(app1, "shared")
	if err := s.Allow("github", "client-shared", app1, false); err != nil {
		t.Fatal(err)
	}
	read(app1, "")
	if err := s.Allow("github", "client-shared", app1, true); err != nil {
		t.Fatal(err)
	}
	// The chosen app has the right permission but its secret was entered for another destination.
	for i := range m.Auth.Variants {
		if o := m.Auth.Variants[i].OAuth; o != nil {
			o.TokenURL = "https://elsewhere.invalid/token"
		}
	}
	m.Fence[brokerlocal.SlotOAuth] = []string{"https://elsewhere.invalid/token"}
	variants = []manifest.Manifest{m}
	read(app1, "app_needs_servers")
	// An unlisted managing app has no product to sign in for, even if an app was permitted earlier.
	if _, err := s.r.SetHostList(brokerlocal.HostList{}, 1); err != nil {
		t.Fatal(err)
	}
	read(app1, "")
}

func TestSignInOffersAreUnknownWhenTheRegistryCannotBeRead(t *testing.T) {
	s, _, _ := newApps(t)
	if err := s.r.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := s.Of(app1).SignIns(nil); err == nil || out != nil {
		t.Fatal("unreadable registry gave a known snapshot")
	}
}

func TestSlackOffersUseTheSharedAppTeamLimiter(t *testing.T) {
	s, _, _ := newApps(t)
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	m, ok := ms.Get("slack", 1)
	if !ok {
		t.Fatal("Slack manifest missing")
	}
	_, err = s.r.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: app1}}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.SetSecret(context.Background(), "slack", "slack-app", "", []string{"https://slack.com"}, []byte(canary.ClientSecret("slack-offer")))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Allow("slack", "slack-app", app1, true); err != nil {
		t.Fatal(err)
	}
	offers, err := s.Of(app1).SignIns([]manifest.Manifest{m.Manifest})
	if err != nil {
		t.Fatal(err)
	}
	if len(offers.Offers) != 4 {
		t.Fatal("Slack OAuth authorizations missing")
	}
	for _, row := range offers.Offers {
		if row.Reason != "" || row.App != "shared" {
			t.Fatalf("Slack offer unavailable: %s", row)
		}
	}
	canary.AssertAbsent(t, "Slack offers", []byte(offers.String()))
}

// A product's own Google app offers each of Google's sign-ins. Without an app, or with one entered for another server, none is.
func TestGoogleOffersEachSignInWithTheProductsApp(t *testing.T) {
	s, _, _ := newApps(t)
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	m, ok := ms.Get("google", 1)
	if !ok {
		t.Fatal("Google manifest missing")
	}
	if _, err = s.r.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "first-product", ManagingApp: app1}, {ID: "second-product", ManagingApp: app2}}}, 0); err != nil {
		t.Fatal(err)
	}
	marked := false
	read := func(managingApp, app, reason string) {
		t.Helper()
		offers, err := s.Of(managingApp).SignIns([]manifest.Manifest{m.Manifest})
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, row := range offers.Offers {
			ids = append(ids, row.Authorization)
			if row.App != app || row.Reason != reason || row.ForAgents != (marked && app != "") {
				t.Errorf("want %q %q: %s", app, reason, row)
			}
		}
		slices.Sort(ids)
		if !slices.Equal(ids, []string{"oauth_app", "oauth_calendar_send", "oauth_mail_files"}) {
			t.Errorf("offered %v", ids)
		}
		canary.AssertAbsent(t, "Google offers", []byte(offers.String()))
	}
	set := func(server string) {
		t.Helper()
		if _, err := s.SetSecret(context.Background(), "google", "google-app", app1, []string{server}, []byte(canary.ClientSecret("google-offer"))); err != nil {
			t.Fatal(err)
		}
	}
	read(app1, "", "no_oauth_app")
	set(tokenServer)
	read(app1, "", "app_needs_servers")
	set("https://oauth2.googleapis.com")
	read(app1, "product", "")
	read(app2, "", "no_oauth_app")
	marked = true
	if err := s.MarkForAgents("google", "google-app", true); err != nil {
		t.Fatal(err)
	}
	read(app1, "product", "")
	read(app2, "", "no_oauth_app")
}

func TestBuildingSignInOffersNeverOpensAnAppSecret(t *testing.T) {
	s, _, _ := newApps(t)
	if _, err := s.r.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: app1}}}, 0); err != nil {
		t.Fatal(err)
	}
	m, err := fakes.Manifest("github")
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.Auth.Variants {
		if o := m.Auth.Variants[i].OAuth; o != nil {
			o.TokenURL = tokenServer + "/token"
		}
	}
	m.Fence[brokerlocal.SlotOAuth] = []string{tokenServer + "/token"}
	enter(t, s, "shared", "", canary.ClientSecret("metadata-only"))
	if err := s.Allow("github", "shared", app1, true); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkForAgents("github", "shared", true); err != nil {
		t.Fatal(err)
	}
	s.kw = &changingKeys{KeyWrapper: s.kw, meanwhile: func() { t.Fatal("building offers opened a secret") }}
	offers, err := s.Of(app1).SignIns([]manifest.Manifest{m})
	// GitHub's servers want no app that is marked for agents, so a statement about one says nothing of its accounts.
	if err != nil || len(offers.GetOffers()) == 0 || offers.Offers[0].App != "shared" || offers.Offers[0].ForAgents {
		t.Fatalf("metadata offer: %s, %v", offers, err)
	}
}

// A connector expansion makes the whole app unavailable until its secret is entered for the complete new fence.
func TestSignInOffersRefuseAnAppMissingAnotherTokenServer(t *testing.T) {
	s, _, _ := newApps(t)
	if _, err := s.r.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: app1}}}, 0); err != nil {
		t.Fatal(err)
	}
	m, err := fakes.Manifest("github")
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.Auth.Variants {
		if o := m.Auth.Variants[i].OAuth; o != nil {
			o.TokenURL = tokenServer + "/token"
		}
	}
	m.Fence[brokerlocal.SlotOAuth] = []string{tokenServer + "/token"}
	enter(t, s, "shared", "", canary.ClientSecret("before-expansion"))
	if err := s.Allow("github", "shared", app1, true); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		offers, err := s.Of(app1).SignIns([]manifest.Manifest{m})
		if err != nil {
			t.Fatal(err)
		}
		if len(offers.Offers) == 0 {
			t.Fatal("no offers")
		}
		selected, err := s.Of(app1).ForSignIn("github")
		if err != nil {
			t.Fatal(err)
		}
		fence, err := manifest.ResolveFence(m, nil)
		if err != nil {
			t.Fatal(err)
		}
		refused := state.CheckServers(manifest.Manifest{}, brokerlocal.ConnectionRecord{Fence: fence}, selected) != nil
		if refused != (want != "") {
			t.Fatal("offer disagrees with sign-in's metadata check")
		}
		for _, o := range offers.Offers {
			if o.Reason != want || (o.App != "") != (want == "") {
				t.Fatalf("want reason %q: %s", want, o)
			}
		}
	}
	check("")
	next := m.Auth.Variants[0]
	oauth := *next.OAuth
	next.ID = "oauth_second"
	oauth.TokenURL = "https://new-token.invalid/token"
	next.OAuth = &oauth
	m.Auth.Variants = append(m.Auth.Variants, next)
	m.Fence[brokerlocal.SlotOAuth] = append(m.Fence[brokerlocal.SlotOAuth], oauth.TokenURL)
	check("app_needs_servers")
	if _, err := s.SetSecret(context.Background(), "github", "shared", "", []string{tokenServer, "https://new-token.invalid"}, []byte(canary.ClientSecret("after-expansion"))); err != nil {
		t.Fatal(err)
	}
	check("")
}

func TestSignInOffersDoNotNeedUnrelatedConnectionSettings(t *testing.T) {
	s, _, _ := newApps(t)
	if _, err := s.r.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: app1}}}, 0); err != nil {
		t.Fatal(err)
	}
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	m, ok := ms.Get("gitlab", 1)
	if !ok {
		t.Fatal("no GitLab manifest")
	}
	if _, err := s.SetSecret(context.Background(), "gitlab", "client", app1, []string{"https://gitlab.com"}, []byte(canary.ClientSecret("gitlab-offer"))); err != nil {
		t.Fatal(err)
	}
	out, err := s.Of(app1).SignIns([]manifest.Manifest{m.Manifest})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Offers) != 3 {
		t.Fatal("missing OAuth or sealed authorization")
	}
	for _, row := range out.Offers {
		if row.Authorization == "token" {
			if row.Method != "sealed" || row.App != "" || row.Reason != "destination_not_admitted" {
				t.Fatalf("token needs its own admission, not an OAuth app: %s", row)
			}
			continue
		}
		if row.App != "product" || row.Reason != "" {
			t.Fatalf("fixed OAuth server needs no API host setting: %s", row)
		}
	}
}

func TestSignInOffersIncludeOnlyImplementedSealedMethodsForTheEnrolledProduct(t *testing.T) {
	s, _, _ := newApps(t)
	if _, err := s.r.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: app1}}}, 0); err != nil {
		t.Fatal(err)
	}
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	var manifests []manifest.Manifest
	for _, id := range []string{"telegram", "mail", "mattermost"} {
		m, ok := ms.Get(id, 1)
		if !ok {
			t.Fatalf("missing %s manifest", id)
		}
		manifests = append(manifests, m.Manifest)
	}
	for _, product := range []string{app1, app2} {
		offers, err := s.Of(product).SignIns(manifests)
		if err != nil {
			t.Fatal(err)
		}
		if len(offers.Offers) != 3 {
			t.Fatalf("implemented methods missing: %s", offers)
		}
		row := offers.Offers[0]
		if row.Connector != "telegram" || row.Authorization != "bot_token" || row.Method != "sealed" || row.App != "" || (row.Reason == "") != (product == app1) {
			t.Fatalf("sealed offer: %s", row)
		}
		if product == app2 && row.Reason != "staging_unsupported" {
			t.Fatalf("unlisted product: %s", row)
		}
		mail := offers.Offers[1]
		want := "destination_not_admitted"
		if product == app2 {
			want = "staging_unsupported"
		}
		if mail.Connector != "mail" || mail.Authorization != "password" || mail.Method != "sealed" || mail.Reason != want || mail.App != "" {
			t.Fatalf("mail product/admission binding: %s", mail)
		}
		server := offers.Offers[2]
		if server.Connector != "mattermost" || server.Authorization != "token" || server.Method != "sealed" || server.Reason != want || server.App != "" {
			t.Fatalf("server product/admission binding: %s", server)
		}
	}
	for _, policy := range []struct {
		rules []brokerlocal.SignInServers
		want  string
	}{
		{nil, "destination_not_admitted"},
		{[]brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInPublic}}, ""},
		{[]brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInList, Servers: []string{"submission://mail.example.test:587"}}}, "destination_not_admitted"},
		{[]brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInList, Servers: []string{"imap://mail.example.test:993"}}}, ""},
	} {
		current, err := s.r.HostListNumber()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.r.SetSignInServers(policy.rules, current); err != nil {
			t.Fatal(err)
		}
		offers, err := s.Of(app1).SignIns(manifests[1:2])
		if err != nil {
			t.Fatal(err)
		}
		row := offers.Offers[0]
		if row.Connector != "mail" || row.Authorization != "password" || row.Method != "sealed" || row.Reason != policy.want || len(row.MailProviders) != 7 {
			t.Fatalf("mail offer: %s", row)
		}
	}
	mailWithoutProbe := manifests[1]
	account := *mailWithoutProbe.Account
	account.Probe.Mail = false
	mailWithoutProbe.Account = &account
	unavailable, err := s.Of(app1).SignIns([]manifest.Manifest{mailWithoutProbe})
	if err != nil {
		t.Fatal(err)
	}
	if unavailable.Offers[0].Reason != "staging_unsupported" {
		t.Fatal("a mail method without its identity probe was promised")
	}
	manifests[0].Config = []manifest.ConfigField{{Name: "host"}}
	offers, err := s.Of(app1).SignIns(manifests[:1])
	if err != nil {
		t.Fatal(err)
	}
	if offers.Offers[0].Reason != "staging_unsupported" {
		t.Fatal("an unsupported configurable method was promised")
	}
}
