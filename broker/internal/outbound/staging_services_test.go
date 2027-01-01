package outbound_test

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/oauth"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func TestManagedOAuthServicesStageActivateAndRenew(t *testing.T) {
	for _, service := range managedOAuthServices {
		for _, variant := range []string{"oauth_app", "oauth_app_read"} {
			t.Run(service.name+"/"+variant, func(t *testing.T) {
				w, a := managedServiceWorld(t, service)
				a.StagingBegin.Authorization = variant
				staged := w.stage(a)
				if staged.Account == nil || !staged.Account.GetSteady() || staged.Account.Id == "" {
					t.Fatal("stage did not establish a stable account")
				}
				if _, err := w.st.Credential(w.ctx, a.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("staging exposed live credential: %v", err)
				}
				activated := stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
				if activated.Account.Id != staged.Account.Id {
					t.Fatal("activation changed account")
				}
				if service.name == "gitlab" {
					expect(t, w.gitlabProject(a.Staging.Connection, fakes.HostGitLab), brokerv1.ExecResult_OK, "")
				} else {
					expect(t, w.call(a.Staging.Connection, "linear.team.list@1", linearTeams(t), "read"), brokerv1.ExecResult_OK, "")
				}
				before, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
				must(t, err)
				old, err := oauth.DecodeTokens(before.SecretUnsent())
				must(t, err)
				defer old.Clear()
				renewed, err := w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", before.Version)
				must(t, err)
				defer renewed.Secret.Clear()
				next, err := oauth.DecodeTokens(renewed.SecretUnsent())
				must(t, err)
				defer next.Clear()
				if string(old.Refresh) == string(next.Refresh) {
					t.Fatal("renewal did not retain the rotated refresh token")
				}
				before.Secret.Clear()
			})
		}
	}
}

type managedOAuthService struct {
	name    string
	client  fakes.Client
	servers []string
}

var managedOAuthServices = []managedOAuthService{
	{"gitlab", fakes.GitLabClient, []string{"https://" + fakes.HostGitLab}},
	{"linear", fakes.LinearClient, []string{"https://" + fakes.HostLinear}},
}

func managedServiceWorld(t *testing.T, service managedOAuthService) (*hostWorld, *brokerv1.CredentialAction) {
	t.Helper()
	ms, err := state.EmbeddedManifests()
	must(t, err)
	w := newHostWorldManifests(t, ms, nil, nil)
	_, err = w.state.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: managingApp}}})
	must(t, err)
	_, err = w.apps.SetSecret(w.ctx, service.name, service.client.ID, "", service.servers, []byte(service.client.Secret))
	must(t, err)
	must(t, w.apps.Allow(service.name, service.client.ID, managingApp, true))
	config := map[string]string{}
	if service.name == "gitlab" {
		config["host"] = fakes.HostGitLab
	}
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: service.name, Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA, Config: config})
	must(t, err)
	return w, stageAction(rec.ID, "cse_service")
}

func TestManagedOAuthServicesDropAndGrantedRights(t *testing.T) {
	for _, service := range managedOAuthServices {
		t.Run(service.name, func(t *testing.T) {
			w, a := managedServiceWorld(t, service)
			scope := "read"
			if service.name == "gitlab" {
				scope = "read_api"
			}
			w.env.OAuth.GrantOnly(service.client.ID, scope)
			if service.name == "gitlab" {
				a.StagingBegin.Authorization = "oauth_app_read"
			}
			out := w.stage(a)
			if !slices.Equal(out.Account.Scopes, []string{scope}) {
				t.Fatalf("granted rights: %v", out.Account.Scopes)
			}
			stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingDrop)), "dropped")
			if _, err := w.st.Credential(w.ctx, a.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("drop retained live credential: %v", err)
			}
			result := w.stagingCall(nextStageAction(a, grant.OpStagingActivate))
			if result.Staging == nil || result.Staging.Status != "dropped" {
				t.Fatal("drop was reversed by activation")
			}
		})
	}
}

func TestManagedOAuthServicesSerializeRenewals(t *testing.T) {
	for _, service := range managedOAuthServices {
		t.Run(service.name, func(t *testing.T) {
			managedRenewalsSerialize(t, service)
		})
	}
}

func managedRenewalsSerialize(t *testing.T, service managedOAuthService) {
	t.Helper()
	w, a := managedServiceWorld(t, service)
	w.stage(a)
	stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
	before, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
	must(t, err)
	defer before.Secret.Clear()
	issued := w.env.OAuth.Issued()
	var wg sync.WaitGroup
	failures := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			c, e := w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", before.Version)
			c.Secret.Clear()
			failures <- e
		})
	}
	wg.Wait()
	close(failures)
	for e := range failures {
		must(t, e)
	}
	if w.env.OAuth.Issued() != issued+1 {
		t.Fatal("simultaneous renewal spent more than one pair")
	}
}

func TestManagedOAuthServicesLostRenewalAnswer(t *testing.T) {
	for _, service := range managedOAuthServices {
		t.Run(service.name, func(t *testing.T) {
			w, a := managedServiceWorld(t, service)
			w.env.OAuth.AccessTTL = 30 * time.Second
			w.stage(a)
			stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
			before, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
			must(t, err)
			defer before.Secret.Clear()
			host := fakes.HostGitLab
			if service.name == "linear" {
				host = fakes.HostLinear
			}
			w.env.Inject(host, fakes.Fault{Path: "/oauth/token", LoseAnswer: true})
			_, err = w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", before.Version)
			if !errors.Is(err, oauth.ErrTransport) {
				t.Fatalf("lost answer: %v", err)
			}
			after, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
			must(t, err)
			defer after.Secret.Clear()
			if after.Version != before.Version {
				t.Fatal("lost answer claimed a committed renewal")
			}
			recovered, err := w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", before.Version)
			defer recovered.Secret.Clear()
			if service.name == "linear" {
				must(t, err)
				if recovered.Version != before.Version+1 {
					t.Fatal("lost answer was not recovered")
				}
				return
			}
			var refused *state.RenewRefused
			if !errors.As(err, &refused) || refused.Code != grant.RefusalOAuthRefreshRejected {
				t.Fatalf("spent refresh did not ask for sign-in: %v", err)
			}
			n := len(w.env.Requests(host))
			_, err = w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", before.Version)
			if !errors.As(err, &refused) || len(w.env.Requests(host)) != n {
				t.Fatal("a refused refresh was sent again")
			}
			if _, err = w.state.Check(w.ctx, a.Staging.Connection, "default"); state.Code(err) != grant.RefusalOAuthRefreshRejected {
				t.Fatalf("health lost sign-in refusal: %v", err)
			}
		})
	}
}

func TestManagedOAuthServicesReconnectKeepsTheAccount(t *testing.T) {
	for _, service := range managedOAuthServices {
		t.Run(service.name, func(t *testing.T) {
			w, a := managedServiceWorld(t, service)
			initial := w.stage(a)
			want := fakes.LinearOrgID + ":" + fakes.LinearAlice
			if service.name == "gitlab" {
				want = strconv.Itoa(fakes.GitLabUserID)
			}
			if initial.Account.Id != want {
				t.Fatalf("wrong durable account identity: %s", initial.Account.Id)
			}
			stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
			same := stageAction(a.Staging.Connection, "cse_same_account")
			same.StagingBegin.Reconnect = a.Staging.Connection
			again := w.stage(same)
			if again.Account.Id != initial.Account.Id || again.Account.Host != initial.Account.Host {
				t.Fatal("same account changed its pin")
			}
			stagedResult(t, w.stagingCall(nextStageAction(same, grant.OpStagingActivate)), "activated")
			client := service.client
			client.Account = fakes.LinearBob
			if service.name == "gitlab" {
				client.Account = fakes.GitLabOtherUser
			}
			w.env.OAuth.Register(client)
			different := stageAction(a.Staging.Connection, "cse_other_account")
			different.StagingBegin.Reconnect = a.Staging.Connection
			begun := stagedResult(t, w.stagingCall(different), "begun")
			code, st := w.consent(begun.Oauth.AuthorizeUrl)
			different.Op, different.Staging.Generation, different.OauthState, different.OauthCode = grant.OpStagingStage, begun.Generation, st, code
			rejected := stagedResult(t, w.stagingCall(different), "dropped")
			if rejected.Code != "other_account" {
				t.Fatalf("different account: %s", rejected.Code)
			}
			live, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
			must(t, err)
			defer live.Secret.Clear()
			if live.Identity.ID != want {
				t.Fatal("refused reconnect replaced the live account")
			}
		})
	}
}

func TestManagedOAuthServicesDefinitiveRenewalRefusal(t *testing.T) {
	for _, service := range managedOAuthServices {
		t.Run(service.name, func(t *testing.T) {
			w, a := managedServiceWorld(t, service)
			w.env.OAuth.AccessTTL = 30 * time.Second
			w.stage(a)
			stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
			host := fakes.HostGitLab
			if service.name == "linear" {
				host = fakes.HostLinear
			}
			w.env.Inject(host, fakes.Fault{Path: "/oauth/token", Status: http.StatusBadRequest, Body: `{"error":"invalid_grant"}`})
			_, err := w.state.Check(w.ctx, a.Staging.Connection, "default")
			if state.Code(err) != grant.RefusalOAuthRefreshRejected {
				t.Fatalf("refusal was not sign-in-again: %v", err)
			}
			n := len(w.env.Requests(host))
			_, err = w.state.Check(w.ctx, a.Staging.Connection, "default")
			if state.Code(err) != grant.RefusalOAuthRefreshRejected || len(w.env.Requests(host)) != n {
				t.Fatal("a definitive refusal was retried as an outage")
			}
		})
	}
}
