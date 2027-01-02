package outbound_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	mailtransport "viakelso.com/kelso/broker/internal/mail"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

type mailWorld struct {
	*hostWorld
	mail   *mailtransport.Transport
	srv    *fakes.MailServer
	reg    *pool.Register
	key    *ecdh.PrivateKey
	config map[string]string
	setup  func(*state.Config) verify.Mail
	dialer *netguard.Dialer
	dials  atomic.Int64
	roots  *x509.CertPool
	guard  func(pool.SignInServer) mailtransport.ServerAdmission
}

func stagedMailWorld(t *testing.T, startTLS bool, now func() time.Time) *mailWorld {
	t.Helper()
	return stagedMailWorldOptions(t, fakes.MailOptions{StartTLS: startTLS}, now)
}

func stagedMailWorldOptions(t *testing.T, options fakes.MailOptions, now func() time.Time) *mailWorld {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)
	srv, err := fakes.NewMailServer(func() fakes.MailOptions {
		options.Password = " " + canary.New("staged pässword") + " "
		return options
	}())
	must(t, err)
	t.Cleanup(srv.Close)
	// The usual ports, which lead to the test server's.
	mode, imapPort, smtpPort := "implicit", "993", "465"
	if options.StartTLS {
		mode, imapPort, smtpPort = "starttls", "143", "587"
	}
	behind := map[string]string{"127.0.0.1:" + imapPort: srv.IMAPAddr, "127.0.0.1:" + smtpPort: srv.SMTPAddr}
	w := &mailWorld{hostWorld: &hostWorld{}, srv: srv, key: key, config: map[string]string{"imap_host": "mail.example.test", "imap_port": imapPort, "imap_tls": mode, "smtp_host": "mail.example.test", "smtp_port": smtpPort, "smtp_tls": mode, "login": srv.Login}}
	ms, err := state.EmbeddedManifests()
	must(t, err)
	dialer := &netguard.Dialer{Resolver: netguard.StaticResolver{"mail.example.test": {netip.MustParseAddr("127.0.0.1")}}}
	w.dialer = dialer
	w.roots = srv.CA.Pool
	dialer.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		w.dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, behind[addr])
	}
	w.setup = func(c *state.Config) verify.Mail {
		factory := func(origin string) mailtransport.ServerAdmission {
			server := pool.SignInServer{Register: w.reg, Service: "mail", Origin: origin, Dialer: dialer}
			if w.guard != nil {
				return w.guard(server)
			}
			return server
		}
		mt, err := mailtransport.New(mailtransport.Config{Dialer: dialer, Admission: factory, RootCAs: w.roots, Credentials: c.Store.Credential, Now: now})
		must(t, err)
		t.Cleanup(mt.Close)
		w.mail = mt
		c.HostList = w.reg.HostList
		c.HostListChanges = w.reg.HostListChanges
		c.CheckInputServers = func(ctx context.Context, rec brokerlocal.ConnectionRecord) error {
			for _, entry := range rec.Fence["default"] {
				origin := entry.Scheme + "://" + net.JoinHostPort(entry.Host, strconv.Itoa(int(*entry.Port)))
				if err := factory(origin).Check(ctx); err != nil {
					code := brokerlocal.CodeEndpointUnreachable
					if errors.Is(err, pool.ErrDestinationNotAdmitted) {
						code = "destination_not_admitted"
					}
					return &state.ChangeError{Code: code}
				}
			}
			return nil
		}
		c.Prober = mailtransport.Prober{Mail: mt, Next: c.Prober}
		return mt
	}
	w.world = newWorldHostSealingConfig(t, ms, now, true, func(kw keywrap.KeyWrapper) oauth.HostApps {
		reg, err := pool.OpenRegister(filepath.Join(t.TempDir(), "pool.db"), "brk_pool", true)
		must(t, err)
		t.Cleanup(func() { _ = reg.Close() })
		w.reg = reg
		_, err = reg.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: managingApp}}}, 0)
		must(t, err)
		_, err = reg.SetSignInServers([]brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInList, Servers: []string{"imap://mail.example.test:" + imapPort, "submission://mail.example.test:" + smtpPort}}}, 1)
		must(t, err)
		w.apps = reg.Apps(kw)
		return w.apps.Of(managingApp)
	}, key, w.setup)
	w.mail.SetPermit(w.state.Permit)
	return w
}

func (w *mailWorld) action(t *testing.T, session string, readingOnly bool) *brokerv1.CredentialAction {
	t.Helper()
	return w.actionOwner(t, session, readingOnly, usrA)
}
func (w *mailWorld) actionOwner(t *testing.T, session string, readingOnly bool, owner string) *brokerv1.CredentialAction {
	t.Helper()
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "mail", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: owner, Config: map[string]string{"imap_host": "placeholder.example.test", "login": "not-configured"}})
	must(t, err)
	a := stageAction(rec.ID, session)
	a.StagingBegin.Owner = owner
	a.StagingBegin.Authorization = "password"
	config := map[string]string{}
	for k, v := range w.config {
		config[k] = v
	}
	if readingOnly {
		delete(config, "smtp_host")
		delete(config, "smtp_port")
		delete(config, "smtp_tls")
	}
	a.StagingInput = &brokerv1.StagingInput{TryId: "first", Config: config}
	return a
}

func (w *mailWorld) list(t *testing.T, con string) error {
	t.Helper()
	rec, ok, err := w.state.Record(con)
	must(t, err)
	if !ok {
		t.Fatal("connection disappeared")
	}
	mf, ok := w.state.Manifests().Get("mail", 1)
	if !ok {
		t.Fatal("mail manifest disappeared")
	}
	_, err = w.mail.Exec(w.ctx, verify.MailCall{Manifest: mf, Record: rec, Slot: "default", Verb: mailwire.VerbList, MaxResponseBytes: 1 << 20, Grant: grant.Grant{Act: grant.Action{Consumer: managingApp}}})
	return err
}

func TestSealedMailIsUnusableUntilActivationAndSendsNoMessage(t *testing.T) {
	for _, tlsMode := range []bool{false, true} {
		for _, readingOnly := range []bool{false, true} {
			t.Run(strconv.FormatBool(tlsMode)+"/"+strconv.FormatBool(readingOnly), func(t *testing.T) {
				w := stagedMailWorld(t, tlsMode, nil)
				a := w.action(t, "cse_mail", readingOnly)
				begin := stagedResult(t, w.stagingCall(a), "begun")
				if begin.GetInput().GetAuthorization() != "password" {
					t.Fatalf("wrong entry: %s", begin)
				}
				if err := w.list(t, a.Staging.Connection); err == nil {
					t.Fatal("call found a credential before staging")
				}
				submit := sealInput(t, w.hostWorld, w.key, a, begin, w.srv.Password)
				staged := stagedResult(t, w.stagingCall(submit), "staged")
				if staged.Account == nil || staged.Account.GetSteady() {
					t.Fatal("mail identity was advertised as steady")
				}
				if err := w.list(t, a.Staging.Connection); err == nil {
					t.Fatal("call found the staged password")
				}
				stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
				if err := w.list(t, a.Staging.Connection); err != nil {
					t.Fatalf("activated mail failed: %v", err)
				}
				if len(w.srv.Sent()) != 0 {
					t.Fatal("a test message was sent")
				}
				canary.AssertAbsent(t, "staging result", []byte(staged.String()))
			})
		}
	}
}

// A mail connection is proposed before its person has named a server. It may say nothing else, because nobody confirms it.
func TestMailServersAreChosenWithTheStagedPassword(t *testing.T) {
	w := stagedMailWorld(t, false, nil)
	template, _, err := w.state.Record(w.action(t, "cse_template", true).Staging.Connection)
	must(t, err)
	m, _ := w.state.Manifests().Get("mail", 1)
	open := map[string]string{"imap_host": brokerlocal.ServerNotChosen, "login": brokerlocal.ServerNotChosen}
	propose := func(more map[string]string) (string, string) {
		rec := template
		rec.ID, rec.Config = "con_"+strings.ToLower(rand.Text()), maps.Clone(open)
		maps.Copy(rec.Config, more)
		rec.Fence, err = manifest.ResolveFence(m.Manifest, rec.Config)
		must(t, err)
		raw, err := brokerlocal.Marshal(rec)
		must(t, err)
		return rec.ID, w.state.Apply(w.ctx, &brokerv1.ChangeProposal{ChangeId: "chg_" + rand.Text(), Kind: brokerv1.ChangeProposal_CREATE, ConnectionId: rec.ID, Object: raw}).Code
	}
	for what, more := range map[string]map[string]string{"a server for reading": {"imap_host": "mail.example.test"}, "a server for sending": {"smtp_host": "mail.example.test"},
		"a login": {"login": "somebody"}, "a pinned certificate": {"tls_pin": "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}, "a sender": {"from": "other@example.test"}} {
		if _, code := propose(more); code != brokerlocal.CodeFenceRequiresLocal {
			t.Errorf("%s of the gateway's choice: %q", what, code)
		}
	}
	id, code := propose(nil)
	if code != "" {
		t.Fatalf("without a server: %s", code)
	}
	a := w.action(t, "cse_later", false)
	a.Staging.Connection = id
	a.StagingInput.Config["from"] = "anna@example.test, not an address"
	if r := w.stagingCall(a); r.GetRefusal() != "input_invalid" {
		t.Fatalf("a sender that is no address: %s", r)
	}
	a.StagingInput.TryId, a.StagingInput.Config["from"] = "second", "anna@example.test"
	submit := sealInput(t, w.hostWorld, w.key, a, stagedResult(t, w.stagingCall(a), "begun"), w.srv.Password)
	stagedResult(t, w.stagingCall(submit), "staged")
	stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
	must(t, w.list(t, id))
	rec, _, err := w.state.Record(id)
	must(t, err)
	if got := mailwire.Senders(rec.Config); !slices.Equal(got, []string{"anna@example.test"}) {
		t.Errorf("sends from %q", got)
	}
}
