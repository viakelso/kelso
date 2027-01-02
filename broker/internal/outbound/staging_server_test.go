package outbound_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	pooltest "viakelso.com/kelso/conformance/pool"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

type serverWorld struct {
	*hostWorld
	key                    *ecdh.PrivateKey
	reg                    *pool.Register
	connector, host, token string
	guard                  func(pool.SignInServer) outbound.ServerAdmission
	setup                  func(*state.Config) verify.Mail
	configure              option
}

type testServerAdmission struct{ pool.SignInServer }

func serverAdmissionError(err error) error {
	if err == nil {
		return nil
	}
	code := brokerlocal.CodeEndpointUnreachable
	if errors.Is(err, pool.ErrDestinationNotAdmitted) || errors.Is(err, netguard.ErrBlocked) {
		code = "destination_not_admitted"
	}
	return &state.ChangeError{Code: code}
}
func (s testServerAdmission) Check(ctx context.Context) error {
	return serverAdmissionError(s.SignInServer.Check(ctx))
}
func (s testServerAdmission) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := s.SignInServer.DialContext(ctx, network, address)
	return conn, serverAdmissionError(err)
}

func stagedServerWorld(t *testing.T, connector string, now func() time.Time) *serverWorld {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)
	w := &serverWorld{hostWorld: &hostWorld{}, key: key, connector: connector, host: fakes.HostMattermost, token: fakes.MattermostToken}
	if connector == "gitlab" {
		w.host, w.token = fakes.HostGitLab, fakes.GitLabToken
	}
	ms, err := state.EmbeddedManifests()
	must(t, err)
	var servers func(string, string) outbound.ServerAdmission
	w.setup = func(c *state.Config) verify.Mail {
		c.HostList, c.HostListChanges = w.reg.HostList, w.reg.HostListChanges
		c.CheckInputServers = func(ctx context.Context, rec brokerlocal.ConnectionRecord) error {
			return servers(rec.Connector, "https://"+rec.Config["host"]+":443").Check(ctx)
		}
		return nil
	}
	w.configure = func(c *outbound.Config) {
		servers = func(service, origin string) outbound.ServerAdmission {
			s := pool.SignInServer{Register: w.reg, Service: service, Origin: origin, Dialer: c.Dialer}
			if w.guard != nil {
				return w.guard(s)
			}
			return testServerAdmission{s}
		}
		c.SignInServer = servers
	}
	w.world = newWorldHostSealingConfig(t, ms, now, true, func(kw keywrap.KeyWrapper) oauth.HostApps {
		w.reg, err = pool.OpenRegister(filepath.Join(t.TempDir(), "pool.db"), "brk_pool", true)
		must(t, err)
		t.Cleanup(func() { _ = w.reg.Close() })
		_, err = w.reg.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: managingApp}}}, 0)
		must(t, err)
		w.admission(t, []brokerlocal.SignInServers{{Service: connector, Mode: brokerlocal.SignInList, Servers: []string{"https://" + w.host + ":443"}}})
		w.apps = w.reg.Apps(kw)
		return w.apps.Of(managingApp)
	}, key, w.setup, w.configure)
	return w
}

func (w *serverWorld) admission(t *testing.T, rules []brokerlocal.SignInServers) {
	t.Helper()
	n, err := w.reg.HostListNumber()
	must(t, err)
	_, err = w.reg.SetSignInServers(rules, n)
	must(t, err)
}

func (w *serverWorld) action(t *testing.T, session string) *brokerv1.CredentialAction {
	t.Helper()
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: w.connector, Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA, Config: map[string]string{"host": "placeholder.example.test"}})
	must(t, err)
	a := stageAction(rec.ID, session)
	a.StagingBegin.Authorization = "token"
	a.StagingInput = &brokerv1.StagingInput{TryId: "first", Config: map[string]string{"host": w.host}}
	return a
}

func (w *serverWorld) read(t *testing.T, connection string) error {
	t.Helper()
	rec, ok, err := w.state.Record(connection)
	must(t, err)
	if !ok {
		t.Fatal("connection gone")
	}
	m, _ := w.state.Manifests().Get(w.connector, 1)
	path := "/api/v4/users/me"
	if w.connector == "gitlab" {
		path = "/api/v4/user"
	}
	_, err = w.out.Do(w.ctx, verify.Call{Record: rec, Manifest: m, Slot: "default", Method: "GET", URL: "https://" + w.host + path, Grant: grant.Grant{Act: grant.Action{Consumer: managingApp}}})
	return err
}

func TestServerTokenStagingPinsCandidateAndNeverMakesAProbeLive(t *testing.T) {
	for _, connector := range []string{"mattermost", "gitlab"} {
		t.Run(connector, func(t *testing.T) {
			w := stagedServerWorld(t, connector, nil)
			a := w.action(t, "cse_server")
			begin := stagedResult(t, w.stagingCall(a), "begun")
			if begin.Input.Authorization != "token" {
				t.Fatal("wrong form")
			}
			submit := sealInput(t, w.hostWorld, w.key, a, begin, w.token)
			staged := stagedResult(t, w.stagingCall(submit), "staged")
			if staged.Account == nil || staged.Account.Host != w.host {
				t.Fatalf("account: %s", staged)
			}
			if connector == "mattermost" && !staged.Account.GetSteady() || connector == "gitlab" && staged.Account.Steady != nil {
				t.Fatal("wrong identity promise")
			}
			rec, _, err := w.state.Record(a.Staging.Connection)
			must(t, err)
			if rec.Config["host"] != "placeholder.example.test" {
				t.Fatal("staging changed the live host")
			}
			if err := w.read(t, rec.ID); err == nil {
				t.Fatal("staged token was usable")
			}
			requests := w.env.Requests(w.host)
			want := []string{"/api/v4/users/me"}
			if connector == "gitlab" {
				want = []string{"/api/v4/user", "/api/v4/personal_access_tokens/self"}
			}
			var paths []string
			for _, req := range requests {
				if req.Method != "GET" {
					t.Fatal("probe sent a write")
				}
				paths = append(paths, req.Path)
			}
			if !slices.Equal(paths, want) {
				t.Fatalf("probe paths: %v", paths)
			}
			stagedResult(t, w.stagingCall(submit), "staged")
			if len(w.env.Requests(w.host)) != len(requests) {
				t.Fatal("repeat probed again")
			}
			activate := inputNext(submit, grant.OpStagingActivate)
			stagedResult(t, w.stagingCall(activate), "activated")
			must(t, w.read(t, rec.ID))
			rec, _, err = w.state.Record(rec.ID)
			must(t, err)
			if rec.Config["host"] != w.host {
				t.Fatal("activation lost candidate")
			}
			next := w.action(t, "cse_server_reconnect")
			next.StagingBegin.Reconnect = rec.ID
			resumed := stagedResult(t, w.stagingCall(next), "begun")
			if resumed.Input.SameAccountUnverified != (connector == "gitlab") {
				t.Fatal("wrong reconnect warning")
			}
			next.StagingInput.Config = map[string]string{"host": "another.example.test"}
			next.StagingInput.TryId = "other"
			if got := w.stagingCall(next); got.Refusal != "server_changed" {
				t.Fatalf("reconnect server changed: %s", got)
			}
			must(t, w.read(t, rec.ID))
		})
	}
}

func TestGitLabStagingKeepsVerifiedOrUnknownRightsWithoutGuessing(t *testing.T) {
	for _, tc := range []struct {
		name, token, body string
		status            int
		scopes            []string
		code              string
	}{
		{name: "write", token: fakes.GitLabToken, scopes: []string{"api"}},
		{name: "read", token: fakes.GitLabReadToken, scopes: []string{"read_api"}},
		{name: "old server", status: 404},
		{name: "unreadable", status: 403},
		{name: "fine grained", body: `{"user_id":7001,"scopes":[],"granular_scopes":["read_issue"],"active":true}`},
		{name: "known insufficient", body: `{"user_id":7001,"scopes":["read_user"],"active":true}`, code: "scopes_insufficient"},
		{name: "revoked", body: `{"user_id":7001,"scopes":["api"],"revoked":true}`, code: "token_rejected"},
		{name: "other account metadata", body: `{"user_id":999,"scopes":["api"]}`, code: "probe_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := stagedServerWorld(t, "gitlab", nil)
			a := w.action(t, "cse_rights")
			begin := stagedResult(t, w.stagingCall(a), "begun")
			if tc.body != "" || tc.status != 0 {
				status := tc.status
				if status == 0 {
					status = 200
				}
				w.env.Inject(w.host, fakes.Fault{Path: "/personal_access_tokens/self", Status: status, Body: tc.body})
			}
			token := tc.token
			if token == "" {
				token = w.token
			}
			submit := sealInput(t, w.hostWorld, w.key, a, begin, token)
			if tc.code != "" {
				got := stagedResult(t, w.stagingCall(submit), "retry")
				if got.Code != tc.code || got.Input.TriesLeft != 4 {
					t.Fatalf("failure: %s", got)
				}
				return
			}
			got := stagedResult(t, w.stagingCall(submit), "staged")
			if !slices.Equal(got.Account.Scopes, tc.scopes) || got.Account.NoScopes {
				t.Fatalf("invented rights: %s", got.Account)
			}
			stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
			cred, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
			must(t, err)
			defer cred.Secret.Clear()
			if !slices.Equal(cred.Scopes, tc.scopes) || tc.scopes == nil && cred.Scopes != nil {
				t.Fatal("stored rights changed")
			}
		})
	}
}

func TestServerAdmissionWithdrawalWinsAtPreparationActivationAndUse(t *testing.T) {
	for _, connector := range []string{"mattermost", "gitlab"} {
		for _, when := range []string{"prepare", "staged", "active"} {
			t.Run(connector+"/"+when, func(t *testing.T) {
				w := stagedServerWorld(t, connector, nil)
				a := w.action(t, "cse_withdraw")
				var activate *brokerv1.CredentialAction
				if when != "prepare" {
					begin := stagedResult(t, w.stagingCall(a), "begun")
					submit := sealInput(t, w.hostWorld, w.key, a, begin, w.token)
					stagedResult(t, w.stagingCall(submit), "staged")
					activate = inputNext(submit, grant.OpStagingActivate)
					if when == "active" {
						stagedResult(t, w.stagingCall(activate), "activated")
						must(t, w.read(t, a.Staging.Connection))
					}
				}
				w.admission(t, nil)
				n := len(w.env.Requests(w.host))
				if when == "prepare" {
					if got := w.stagingCall(a); got.Refusal != "destination_not_admitted" {
						t.Fatalf("prepare: %s", got)
					}
				} else if when == "staged" {
					if got := w.stagingCall(activate); got.Refusal != "destination_not_admitted" {
						t.Fatalf("activate: %s", got)
					}
				} else if err := w.read(t, a.Staging.Connection); err == nil {
					t.Fatal("withdrawn token was sent")
				}
				if len(w.env.Requests(w.host)) != n {
					t.Fatal("withdrawal sent a request")
				}
			})
		}
	}
}

func TestServerStageBindsConfigurationAndRedactsProviderFailures(t *testing.T) {
	w := stagedServerWorld(t, "mattermost", nil)
	a := w.action(t, "cse_binding")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	submit := sealInput(t, w.hostWorld, w.key, a, begin, w.token)
	changed := proto.Clone(submit).(*brokerv1.CredentialAction)
	changed.StagingInput.Config = maps.Clone(submit.StagingInput.Config)
	changed.StagingInput.Config["host"] = fakes.HostGitLab
	if got := w.stagingCall(changed); got.Status == brokerv1.ExecResult_OK {
		t.Fatal("seal accepted another server")
	}
	if len(w.env.Requests(w.host)) != 0 {
		t.Fatal("wrong configuration sent the token")
	}
	w.env.Inject(w.host, fakes.Fault{Status: 401, Body: canary.New("provider-failure")})
	got := stagedResult(t, w.stagingCall(submit), "retry")
	if got.Code != "token_rejected" || got.FailureClass != "rejected" || got.Input.TriesLeft != 4 {
		t.Fatalf("retry: %s", got)
	}
	canary.AssertAbsent(t, "answer", []byte(got.String()))
	a.StagingInput.TryId = "corrected"
	begin = stagedResult(t, w.stagingCall(a), "begun")
	stagedResult(t, w.stagingCall(sealInput(t, w.hostWorld, w.key, a, begin, w.token)), "staged")
}

func (w *serverWorld) reopen(t *testing.T, now func() time.Time) {
	t.Helper()
	w.out.CloseIdle()
	must(t, w.st.Close())
	opts := w.storeOptions
	opts.Create = false
	st, err := store.Open(w.ctx, opts)
	must(t, err)
	must(t, st.CatchUp(w.ctx, store.Standing{}, false))
	t.Cleanup(func() { _ = st.Close() })
	cfg := outbound.Config{Dialer: dialer(w.env, nil), RootCAs: w.env.CA.Pool, Now: now}
	w.configure(&cfg)
	out, err := outbound.New(cfg, st)
	must(t, err)
	t.Cleanup(out.CloseIdle)
	ms, err := state.EmbeddedManifests()
	must(t, err)
	c := state.Config{Store: st, Manifests: ms, Workspace: workspace, BrokerID: w.brokerID, Now: now, Sealing: w.key, Prober: out, Signer: w.brokerSigner, Limits: w.limits}
	w.setup(&c)
	s, err := state.New(w.ctx, c)
	must(t, err)
	m, err := oauth.New(oauth.Config{State: s, BrokerID: w.brokerID, Apps: w.apps.Of(managingApp), Now: now, RedirectURI: redirectURI, HTTP: w.env.Client()})
	must(t, err)
	out.SetPermits(s)
	out.SetRefresher(m)
	s.SetRenewer(m.Prepare)
	w.st, w.state, w.out, w.oauth = st, s, out, m
}

func TestServerTokenSessionConformance(t *testing.T) {
	for _, connector := range []string{"mattermost", "gitlab"} {
		t.Run(connector, func(t *testing.T) {
			pooltest.RunSealedStaging(t, func(t *testing.T) pooltest.InputTarget { return serverInputTarget(t, connector, false).InputTarget })
			pooltest.RunConfiguredStaging(t, func(t *testing.T) pooltest.ConfiguredInputTarget { return serverInputTarget(t, connector, true) })
			pooltest.RunServerPin(t, func(t *testing.T) pooltest.ServerPinTarget {
				w := stagedServerWorld(t, connector, nil)
				var connection string
				return pooltest.ServerPinTarget{
					Connect: func() pooltest.InputDecision {
						a := w.action(t, "cse_pin_first")
						connection = a.Staging.Connection
						begin := stagedResult(t, w.stagingCall(a), "begun")
						submit := sealInput(t, w.hostWorld, w.key, a, begin, w.token)
						stagedResult(t, w.stagingCall(submit), "staged")
						r := stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
						return pooltest.InputDecision{Status: r.Status}
					},
					Reconnect: func(changed bool) pooltest.InputDecision {
						session := "cse_pin_same"
						if changed {
							session = "cse_pin_other"
						}
						a := w.action(t, session)
						a.StagingBegin.Reconnect = connection
						if changed {
							a.StagingInput.Config["host"] = "another.example.test"
						}
						frame := w.stagingCall(a)
						if frame.Status != brokerv1.ExecResult_OK {
							return pooltest.InputDecision{Status: "refused", Code: frame.Refusal}
						}
						return pooltest.InputDecision{Status: frame.Staging.Status}
					},
				}
			})
		})
	}
}

func serverInputTarget(t *testing.T, connector string, configurable bool) pooltest.ConfiguredInputTarget {
	t.Helper()
	clock := testkit.NewClock(time.Now())
	w := stagedServerWorld(t, connector, clock.Now)
	a := w.action(t, "cse_server_contract")
	if configurable {
		wrong := fakes.HostMattermost
		if connector == "mattermost" {
			wrong = fakes.HostGitLab
		}
		w.admission(t, []brokerlocal.SignInServers{{Service: connector, Mode: brokerlocal.SignInList, Servers: []string{"https://" + wrong + ":443", "https://" + w.host + ":443"}}})
		a.StagingInput.Config["host"] = wrong
	}
	begun := map[string]*brokerv1.StagingResult{}
	submits := map[string]*brokerv1.CredentialAction{}
	decision := func(r *brokerv1.StagingResult, err error) pooltest.InputDecision {
		if err != nil {
			code := state.Code(err)
			if code == "" {
				code = grant.RefusalCode(err)
			}
			return pooltest.InputDecision{Status: "refused", Code: code}
		}
		return pooltest.InputDecision{Status: r.Status, Code: r.Code, Generation: r.Generation, Deadline: r.DeadlineMs, TriesLeft: r.GetInput().GetTriesLeft(), Number: r.GetInput().GetNumber()}
	}
	return pooltest.ConfiguredInputTarget{InputTarget: pooltest.InputTarget{
		Prepare: func(id string) pooltest.InputDecision {
			a.StagingInput.TryId = id
			r, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(a), a)
			if err == nil {
				begun[id] = r
			}
			return decision(r, err)
		},
		Submit: func(id string, valid bool) pooltest.InputDecision {
			if submits[id] == nil {
				secret := canary.New("mistyped-server-token")
				if valid {
					secret = w.token
				}
				submits[id] = sealInput(t, w.hostWorld, w.key, a, begun[id], secret)
			}
			submit := submits[id]
			return decision(w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(submit), submit))
		},
		Restart: func() { w.reopen(t, clock.Now) }, Advance: func(d time.Duration) { clock.Advance(d) },
		Live: func() bool {
			cred, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
			if err == nil {
				cred.Secret.Clear()
				return true
			}
			return false
		},
	}, CorrectServer: func() { a.StagingInput.Config = map[string]string{"host": w.host} }}
}

type withdrawingServer struct {
	testServerAdmission
	change func()
}

func (s withdrawingServer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := s.testServerAdmission.DialContext(ctx, network, address)
	if err == nil {
		s.change()
	}
	return conn, err
}

func TestServerAdmissionIsCheckedAfterTLSBeforeSendingTheToken(t *testing.T) {
	w := stagedServerWorld(t, "mattermost", nil)
	a := w.action(t, "cse_tls_admission")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	w.guard = func(s pool.SignInServer) outbound.ServerAdmission {
		return withdrawingServer{testServerAdmission{s}, func() {
			w.admission(t, []brokerlocal.SignInServers{{Service: "mattermost", Mode: brokerlocal.SignInPublic}})
		}}
	}
	got := stagedResult(t, w.stagingCall(sealInput(t, w.hostWorld, w.key, a, begin, w.token)), "retry")
	if got.Code != "destination_not_admitted" || got.Input.TriesLeft != 5 {
		t.Fatalf("TLS-boundary refusal: %s", got)
	}
	if len(w.env.Requests(w.host)) != 0 {
		t.Fatal("a token crossed the withdrawn private exception")
	}
}

func TestMattermostSocketCannotKeepAWithdrawnPrivateException(t *testing.T) {
	w := stagedServerWorld(t, "mattermost", nil)
	a := w.action(t, "cse_socket_admission")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	submit := sealInput(t, w.hostWorld, w.key, a, begin, w.token)
	stagedResult(t, w.stagingCall(submit), "staged")
	stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
	rec, _, err := w.state.Record(a.Staging.Connection)
	must(t, err)
	m, _ := w.state.Manifests().Get("mattermost", 1)
	socket, err := w.out.Upgrade(w.ctx, verify.Call{Record: rec, Manifest: m, Slot: "default", Method: "GET", URL: "https://" + w.host + "/api/v4/websocket", Grant: grant.Grant{Act: grant.Action{Consumer: managingApp}}}, true)
	must(t, err)
	defer func() { _ = socket.Conn.Close() }()
	w.admission(t, []brokerlocal.SignInServers{{Service: "mattermost", Mode: brokerlocal.SignInPublic}})
	if _, err := socket.Conn.Write([]byte("never sent")); err == nil {
		t.Fatal("the old private socket remained writable")
	}
	w.admission(t, nil)
	if err := w.state.PermitSlot(w.ctx, rec.ID, "default", []string{managingApp}, appuse.Use{}); err == nil {
		t.Fatal("streamed content ignored withdrawal")
	}
}

func TestOrdinaryGitLabEntryStillAcceptsUnknownRightsWithoutPoolAdmission(t *testing.T) {
	w := stagedServerWorld(t, "gitlab", nil)
	w.admission(t, nil)
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "gitlab", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA, Config: map[string]string{"host": w.host}})
	must(t, err)
	committed, err := w.tokenOrdinary(rec.ID)
	must(t, err)
	if committed.Scopes != nil {
		t.Fatal("ordinary entry invented scopes")
	}
	requests := w.env.Requests(w.host)
	if len(requests) != 1 || requests[0].Path != "/api/v4/user" {
		t.Fatal("ordinary entry changed its probe")
	}
	must(t, w.read(t, rec.ID))
}

func (w *serverWorld) tokenOrdinary(connection string) (state.Committed, error) {
	return w.state.LocalSetCredential(w.ctx, state.Commit{Connection: connection, Slot: "default", Kind: store.KindToken, Secret: []byte(w.token)})
}

func TestServerTokenDestructionForgetsAccessWithoutRevokingSharedTokens(t *testing.T) {
	for _, connector := range []string{"mattermost", "gitlab"} {
		t.Run(connector, func(t *testing.T) {
			w := stagedServerWorld(t, connector, nil)
			a := w.action(t, "cse_forget")
			begin := stagedResult(t, w.stagingCall(a), "begun")
			submit := sealInput(t, w.hostWorld, w.key, a, begin, w.token)
			stagedResult(t, w.stagingCall(submit), "staged")
			activate := inputNext(submit, grant.OpStagingActivate)
			stagedResult(t, w.stagingCall(activate), "activated")
			n := len(w.env.Requests(w.host))
			r := w.credential(t, a.Staging.Connection, usrA, &brokerv1.CredentialAction{Op: state.OpDestroy, Slot: "default", Generation: begin.Generation}, nil)
			if r.Status != brokerv1.ExecResult_OK {
				t.Fatalf("destroy: %s", r.Refusal)
			}
			if len(w.env.Requests(w.host)) != n {
				t.Fatal("destruction sent a provider request")
			}
			got := stagedResult(t, w.stagingCall(activate), "activated")
			if !got.AccessEnded || got.Account != nil {
				t.Fatal("destruction retained account facts")
			}
			if err := w.read(t, a.Staging.Connection); err == nil {
				t.Fatal("destroyed token usable")
			}
		})
	}
}

func TestSealedBearerTokensDoNotInheritTelegramPathRestrictions(t *testing.T) {
	w := stagedServerWorld(t, "gitlab", nil)
	secret := canary.New("opaque-bearer") + "./+="
	w.env.Tokens.Add(secret, fakes.Grant{Service: fakes.ServiceGitLab, Account: fakes.GitLabUsername, Scopes: []string{"api"}, Expires: time.Now().Add(time.Hour)})
	a := w.action(t, "cse_bearer_alphabet")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	stagedResult(t, w.stagingCall(sealInput(t, w.hostWorld, w.key, a, begin, secret)), "staged")
}

func TestServerTokenBlanksAndControlsAreRefusedWithoutSpendingATry(t *testing.T) {
	for _, connector := range []string{"mattermost", "gitlab"} {
		t.Run(connector, func(t *testing.T) {
			w := stagedServerWorld(t, connector, nil)
			a := w.action(t, "cse_token_blanks")
			begin := stagedResult(t, w.stagingCall(a), "begun")
			for b := range byte(0x80) {
				if b > 0x20 && b != 0x7f {
					continue
				}
				t.Run(strconv.Itoa(int(b)), func(t *testing.T) {
					for _, secret := range []string{string(b) + w.token, w.token + string(b), w.token[:8] + string(b) + w.token[8:]} {
						submit := sealInput(t, w.hostWorld, w.key, a, begin, secret)
						_, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(submit), submit)
						if grant.RefusalCode(err) != "input_invalid" {
							t.Fatal("token with a blank or control byte was not refused as input_invalid")
						}
						if len(w.env.Requests(w.host)) != 0 {
							t.Fatal("invalid token reached the service")
						}
					}
				})
			}
			again := stagedResult(t, w.stagingCall(a), "begun")
			if !proto.Equal(begin, again) || again.Input.TriesLeft != 5 {
				t.Fatal("invalid token spent a try or changed its number")
			}
			stagedResult(t, w.stagingCall(sealInput(t, w.hostWorld, w.key, a, again, w.token)), "staged")
		})
	}
}

func TestServerTokenEchoNeverReachesStagingMetadata(t *testing.T) {
	for _, connector := range []string{"mattermost", "gitlab"} {
		for _, padded := range []bool{false, true} {
			t.Run(connector+"/padded="+strconv.FormatBool(padded), func(t *testing.T) {
				w := stagedServerWorld(t, connector, nil)
				var id any = fakes.MattermostUserID
				if connector == "gitlab" {
					id = fakes.GitLabUserID
				}
				body, err := json.Marshal(map[string]any{"id": id, "username": w.token})
				must(t, err)
				w.env.Inject(w.host, fakes.Fault{Status: 200, Body: string(body)})
				a := w.action(t, "cse_token_echo")
				begin := stagedResult(t, w.stagingCall(a), "begun")
				secret := w.token
				if padded {
					secret += " "
				}
				got := w.stagingCall(sealInput(t, w.hostWorld, w.key, a, begin, secret))
				if canary.Contains([]byte(got.String())) {
					t.Fatal("the staging answer contains the echoed token")
				}
				if padded {
					if got.Refusal != "input_invalid" || len(w.env.Requests(w.host)) != 0 {
						t.Fatal("padded token reached the service or was not refused")
					}
				} else if stagedResult(t, got, "staged").Account.Label != "" {
					t.Fatal("echoed token was retained as the account label")
				}
			})
		}
	}
}

func TestGitLabSealedEntryCannotTakeTheDefaultOAuthAuthorization(t *testing.T) {
	w := stagedServerWorld(t, "gitlab", nil)
	a := w.action(t, "cse_explicit_token")
	a.StagingBegin.Authorization = ""
	if got := w.stagingCall(a); got.Refusal != grant.RefusalStagingUnsupported {
		t.Fatalf("default OAuth authorization accepted as typed token: status=%s refusal=%s", got.Status, got.Refusal)
	}
	if len(w.env.Requests(w.host)) != 0 {
		t.Fatal("unsupported method sent a request")
	}
	must(t, w.st.View(func(tx *store.Tx) error {
		_, exists, err := tx.StageOutcome(a.Staging.Session)
		if exists {
			t.Fatal("unsupported sealed entry reserved an OAuth attempt with the typed deadline")
		}
		return err
	}))
}

func TestGitLabUnavailableTokenMetadataLeavesTimeToStageUnknownRights(t *testing.T) {
	w := stagedServerWorld(t, "gitlab", nil)
	a := w.action(t, "cse_optional_metadata")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	submit := sealInput(t, w.hostWorld, w.key, a, begin, w.token)
	started, release := make(chan struct{}, 1), make(chan struct{})
	t.Cleanup(func() { close(release) })
	w.env.Inject(w.host, fakes.Fault{Path: "/personal_access_tokens/self", Status: 200, Started: started, Release: release})
	ctx, cancel := context.WithTimeout(w.ctx, 4*time.Second)
	defer cancel()
	result, err := w.oauth.ExecStaging(ctx, w.stagingUnsigned(submit), submit)
	if err != nil {
		t.Fatalf("optional metadata prevented staging: %v", err)
	}
	select {
	case <-started:
	default:
		t.Fatal("metadata request was never made")
	}
	if result.Status != "staged" || result.Account == nil || result.Account.NoScopes || len(result.Account.Scopes) != 0 {
		t.Fatalf("metadata timeout invented or refused rights: %s", result)
	}
	if ctx.Err() != nil {
		t.Fatal("optional metadata consumed the whole submission deadline")
	}
}

func TestGitLabAdmissionWithdrawnDuringOptionalMetadataStillRefusesStaging(t *testing.T) {
	w := stagedServerWorld(t, "gitlab", nil)
	a := w.action(t, "cse_optional_withdrawal")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	submit := sealInput(t, w.hostWorld, w.key, a, begin, w.token)
	started, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	w.env.Inject(w.host, fakes.Fault{Path: "/personal_access_tokens/self", Status: 200,
		Body: `{"user_id":7001,"scopes":["api"],"active":true}`, Started: started, Release: release})
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	type answer struct {
		result *brokerv1.StagingResult
		err    error
	}
	done := make(chan answer, 1)
	go func() { r, err := w.oauth.ExecStaging(ctx, w.stagingUnsigned(submit), submit); done <- answer{r, err} }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("metadata request did not start")
	}
	w.admission(t, nil)
	unblock()
	select {
	case got := <-done:
		must(t, got.err)
		if got.result.Status != "retry" || got.result.Code != "destination_not_admitted" || got.result.Account != nil {
			t.Fatalf("withdrawn admission was ignored: %s", got.result)
		}
	case <-ctx.Done():
		t.Fatal("staging did not finish after withdrawal")
	}
}

// A gateway proposes the connection before the person has typed their server. Over the tunnel only a personal one in a pool's store
// may leave it open, and until a token is activated it leads nowhere.
func TestServerIsChosenWithTheStagedToken(t *testing.T) {
	w := stagedServerWorld(t, "mattermost", nil)
	local := w.action(t, "cse_template").Staging.Connection
	template, _, err := w.state.Record(local)
	must(t, err)
	m, _ := w.state.Manifests().Get("mattermost", 1)
	propose := func(s *state.State, host, scope string) (string, string) {
		rec := template
		rec.ID, rec.Scope, rec.Config = "con_"+strings.ToLower(rand.Text()), scope, map[string]string{"host": host}
		if scope != brokerlocal.ScopePersonal {
			rec.Owner = ""
		}
		rec.Fence, err = manifest.ResolveFence(m.Manifest, rec.Config)
		must(t, err)
		raw, err := brokerlocal.Marshal(rec)
		must(t, err)
		return rec.ID, s.Apply(w.ctx, &brokerv1.ChangeProposal{ChangeId: "chg_" + rand.Text(), Kind: brokerv1.ChangeProposal_CREATE, ConnectionId: rec.ID, Object: raw}).Code
	}
	for what, p := range map[string][2]string{"a server of the gateway's choice": {w.host, brokerlocal.ScopePersonal},
		"another server that can't exist": {"other.invalid", brokerlocal.ScopePersonal}, "a shared connection": {brokerlocal.ServerNotChosen, brokerlocal.ScopeShared}} {
		if _, code := propose(w.state, p[0], p[1]); code != brokerlocal.CodeFenceRequiresLocal {
			t.Errorf("%s: %q", what, code)
		}
	}
	id, code := propose(w.state, brokerlocal.ServerNotChosen, brokerlocal.ScopePersonal)
	if code != "" {
		t.Fatalf("without a server: %s", code)
	}
	a := stageAction(id, "cse_later")
	a.StagingBegin.Authorization = "token"
	a.StagingInput = &brokerv1.StagingInput{TryId: "unset", Config: map[string]string{"host": brokerlocal.ServerNotChosen}}
	if got := w.stagingCall(a); got.Refusal != "destination_not_admitted" {
		t.Errorf("the open server as the person's: %s", got)
	}
	a.StagingInput = &brokerv1.StagingInput{TryId: "first", Config: map[string]string{"host": w.host}}
	submit := sealInput(t, w.hostWorld, w.key, a, stagedResult(t, w.stagingCall(a), "begun"), w.token)
	stagedResult(t, w.stagingCall(submit), "staged")
	stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
	must(t, w.read(t, id))

	ms, err := state.EmbeddedManifests()
	must(t, err)
	ordinary := newWorldHostSealingConfig(t, ms, nil, false, nil, w.key, nil)
	if _, code := propose(ordinary.state, brokerlocal.ServerNotChosen, brokerlocal.ScopePersonal); code != brokerlocal.CodeFenceRequiresLocal {
		t.Errorf("an ordinary broker: %q", code)
	}
}

// At GitLab a person may sign in again to an account in the other way: the connection stays, and its credential changes.
func TestGitLabChangesBetweenATokenAndOAuth(t *testing.T) {
	w := stagedServerWorld(t, "gitlab", nil)
	_, err := w.apps.SetSecret(w.ctx, "gitlab", fakes.GitLabClient.ID, "", []string{"https://" + fakes.HostGitLab}, []byte(fakes.GitLabClient.Secret))
	must(t, err)
	must(t, w.apps.Allow("gitlab", fakes.GitLabClient.ID, managingApp, true))
	a := w.action(t, "cse_token")
	id := a.Staging.Connection
	paste := func(a *brokerv1.CredentialAction) *brokerv1.StagingResult {
		submit := sealInput(t, w.hostWorld, w.key, a, stagedResult(t, w.stagingCall(a), "begun"), w.token)
		stagedResult(t, w.stagingCall(submit), "staged")
		return stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
	}
	first := paste(a)
	if first.Connection != id {
		t.Fatalf("connected: %s", first)
	}
	// As the gateway does it, each sign-in has a proposed record of its own.
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "gitlab", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA, Config: map[string]string{"host": w.host}})
	must(t, err)
	signIn := stageAction(rec.ID, "cse_oauth")
	signIn.StagingBegin.Authorization, signIn.StagingBegin.Reconnect = "oauth_app", id
	w.stage(signIn)
	if got := stagedResult(t, w.stagingCall(nextStageAction(signIn, grant.OpStagingActivate)), "activated"); got.Connection != id || got.Account.Id != first.Account.Id {
		t.Fatalf("from a token to OAuth: %s", got)
	}
	must(t, w.read(t, id))
	again := w.action(t, "cse_token_again")
	again.StagingBegin.Reconnect = id
	if got := paste(again); got.Connection != id || got.Account.Id != first.Account.Id {
		t.Fatalf("from OAuth to a token: %s", got)
	}
	must(t, w.read(t, id))
}
