package managed_test

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// A correct product passes its whole suite on a real gateway with a real pool: its customers connect GitHub on the
// gateway's page, with the host's OAuth app and with one of the product's own, and their accounts work. At Slack the product
// chooses how they sign in, and at Mattermost they paste a token, which nothing of the gateway's ever holds in clear.
func TestProductOnARealGateway(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end processes")
	}
	db := testkit.NewDB(t, os.DirFS(filepath.Join(repoRoot, "gateway/internal/store/migrations")))
	dir, err := os.MkdirTemp("", "ke") // the stores' command sockets need a short path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir = filepath.Join(dir, "s")
	var log bytes.Buffer
	s, err := stack.Start(t.Context(), stack.Config{Root: repoRoot, Dir: dir, DatabaseURL: db.AdminDSN(),
		Bins: stack.Bins{Gateway: bins.Gateway, Broker: bins.Broker}, Connectors: []string{"github", "slack", "mattermost"}, Log: &log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	target, pool, err := s.ManagedTarget(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	host := fakes.GitHubClient
	host.NoExpiry = true
	if err := s.OfferGitHub(t.Context(), pool, target, host, false); err != nil {
		t.Fatal(err)
	}
	measure := func(what string) func() {
		began := time.Now()
		return func() { t.Logf("%s: %s", what, time.Since(began).Round(time.Millisecond)) }
	}
	backup := newStackBackup(t, s, pool, db, dir, measure)
	pt, err := s.ProductTarget(t.Context(), target, pool, backup.save, func() error {
		if err := backup.putBack(); err != nil {
			return err
		}
		return backup.restored()
	})
	if err != nil {
		t.Fatal(err)
	}
	// At a real gateway github.issue.update is an outward action too, and the cases call it without an approval.
	if pt.Ceiling, err = managed.ProductCeiling(`{"permissions": {"outward": "allow"}}`); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		findings, err := managed.Product(t.Context(), pt)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range findings {
			t.Error(f)
		}
	}
	for _, c := range managed.ProductCases {
		pt.Cases = []managed.Case{c}
		done := measure(c.Name)
		check()
		done()
	}

	own := host
	own.ID, own.Secret = "product-github-app", canary.ClientSecret("product-github")
	if err := s.OfferGitHub(t.Context(), pool, target, own, true); err != nil {
		t.Fatal(err)
	}
	pt.Cases = managed.ProductCases[:1]
	check()
	asked := map[string]int{}
	for _, r := range s.Fakes.Requests(fakes.HostOAuth) {
		if q, err := url.ParseQuery(r.Query); err == nil && r.Method == http.MethodGet && r.Path == fakes.OAuthAuthorizePath {
			asked[q.Get("client_id")]++
		}
	}
	if asked[host.ID] == 0 || asked[own.ID] == 0 {
		t.Errorf("people were asked by %v, want both the host's app and the product's own", asked)
	}

	slack := fakes.SlackUserClient
	slack.Scopes = append(slices.Clone(slack.UserScopes), "files:read", "files:write")
	slack.UserScopes, slack.HeldUserScopes = slack.Scopes, []string{"chat:write"}
	if err := s.OfferSlack(t.Context(), pool, target, slack); err != nil {
		t.Fatal(err)
	}
	done := measure("choosing how to sign in")
	findings, err := managed.SignInChoice(t.Context(), target, func() error {
		_, err := pool.Cmd(t.Context(), "", "pool", "managing-app", "allow", target.App.ClientID, "--allow-changes=false")
		return err
	}, func() (n int) {
		for _, r := range s.Fakes.Requests(fakes.HostSlack) {
			if r.Path == "/api/chat.postMessage" {
				n++
			}
		}
		return n
	})
	done()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}

	if err := s.OfferMattermost(t.Context(), pool, target); err != nil {
		t.Fatal(err)
	}
	done = measure("pasting a token")
	findings, err = managed.PastedToken(t.Context(), target, managed.Pasted{Server: fakes.HostMattermost, Token: fakes.MattermostToken})
	done()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}
	for _, token := range []string{fakes.MattermostToken, "no-such-token"} {
		tables, err := s.DB.Holding(t.Context(), token)
		if err != nil {
			t.Fatal(err)
		}
		if len(tables) > 0 {
			t.Errorf("the gateway's database holds a pasted token in %v", tables)
		}
	}
	if tables, err := s.DB.Holding(t.Context(), fakes.HostMattermost); err != nil || len(tables) == 0 {
		t.Errorf("the database doesn't say where the token went, so the search finds nothing at all: %v", err)
	}

	mail, err := s.OfferMail(t.Context(), pool, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mail.Close)
	done = measure("typing a password")
	findings, err = managed.MailPassword(t.Context(), target, managed.Mailbox{Login: mail.Login, Password: mail.Password, IMAP: fakes.HostMail, SMTP: fakes.HostMail})
	done()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}
	for _, password := range []string{mail.Password, managed.WrongPassword} {
		if tables, err := s.DB.Holding(t.Context(), password); err != nil || len(tables) > 0 {
			t.Errorf("the gateway's database holds a typed password in %v, %v", tables, err)
		}
	}
	if tables, err := s.DB.Holding(t.Context(), fakes.HostMail); err != nil || len(tables) == 0 {
		t.Errorf("the database doesn't say where the password went: %v", err)
	}
	if len(mail.Sent()) != 0 {
		t.Error("connecting a mailbox sent mail")
	}
	if s.Gateway.Raced() || pool.Run.Raced() || s.Gateway.Leaked() || pool.Run.Leaked() {
		t.Fatal("gateway or broker raced or leaked a canary")
	}
}
