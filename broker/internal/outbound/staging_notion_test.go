package outbound_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
)

func managedNotionWorld(t *testing.T) (*hostWorld, *brokerv1.CredentialAction) {
	t.Helper()
	return managedServiceWorld(t, managedOAuthService{"notion", fakes.NotionClient, []string{"https://" + fakes.HostNotion}})
}

func TestManagedNotionStagesJSONAndRenews(t *testing.T) {
	w, a := managedNotionWorld(t)
	begun := stagedResult(t, w.stagingCall(a), "begun")
	authorize, err := url.Parse(begun.Oauth.AuthorizeUrl)
	must(t, err)
	if authorize.Query().Get("owner") != "user" || authorize.Query().Has("scope") {
		t.Fatal("Notion authorization lost owner or invented scopes")
	}
	code, st := w.consent(begun.Oauth.AuthorizeUrl)
	a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = grant.OpStagingStage, begun.Generation, st, code
	staged := stagedResult(t, w.stagingCall(a), "staged")
	if staged.Account == nil || staged.Account.Id != notionPerson || !staged.Account.GetSteady() || len(staged.Account.Scopes) != 0 {
		t.Fatal("Notion did not establish its workspace and person")
	}
	if _, err := w.st.Credential(w.ctx, a.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stage became usable: %v", err)
	}
	stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
	selected := w.notionPage(a.Staging.Connection)
	expect(t, selected, brokerv1.ExecResult_OK, "")
	if selected.Frame.GetHttp().GetStatus() != http.StatusOK {
		t.Fatal("selected page was not readable")
	}
	before, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
	must(t, err)
	defer before.Secret.Clear()
	old, err := oauth.DecodeTokens(before.SecretUnsent())
	must(t, err)
	defer old.Clear()
	renewed, err := w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", before.Version)
	must(t, err)
	defer renewed.Secret.Clear()
	next, err := oauth.DecodeTokens(renewed.SecretUnsent())
	must(t, err)
	defer next.Clear()
	if len(next.Refresh) == 0 || string(next.Refresh) == string(old.Refresh) || renewed.Identity.ID != notionPerson {
		t.Fatal("Notion renewal lost its rotated pair or identity")
	}
	requests := w.notionTokenRequests()
	if len(requests) != 2 {
		t.Fatalf("token requests: %d", len(requests))
	}
	for i, r := range requests {
		var body map[string]string
		must(t, json.Unmarshal(r.Body, &body))
		want := "authorization_code"
		if i == 1 {
			want = "refresh_token"
		}
		if body["grant_type"] != want || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Notion-Version") != fakes.NotionVersion {
			t.Fatal("Notion token request did not use JSON and versioning")
		}
		user, secret, ok := (&http.Request{Header: r.Header}).BasicAuth()
		if !ok || user != fakes.NotionClient.ID || secret != fakes.NotionClient.Secret || body["client_secret"] != "" {
			t.Fatal("Notion token request did not keep client authentication in Basic")
		}
	}
}

func TestManagedNotionRefusesAnUnprovenOwner(t *testing.T) {
	for _, owner := range []any{nil, map[string]any{"type": "workspace", "workspace": true}, map[string]any{"type": "user", "user": map[string]any{}}} {
		t.Run("missing_stable_person", func(t *testing.T) {
			w, a := managedNotionWorld(t)
			body, err := json.Marshal(map[string]any{"object": "user", "id": fakes.NotionBotID, "type": "bot", "bot": map[string]any{"workspace_id": fakes.NotionWorkspaceID, "workspace_name": "Fixture", "owner": owner}})
			must(t, err)
			w.env.Inject(fakes.HostNotion, fakes.Fault{Path: "/users/me", Status: 200, Body: string(body)})
			begun := stagedResult(t, w.stagingCall(a), "begun")
			code, st := w.consent(begun.Oauth.AuthorizeUrl)
			a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = grant.OpStagingStage, begun.Generation, st, code
			rejected := stagedResult(t, w.stagingCall(a), "dropped")
			if rejected.Code != "probe_failed" || rejected.Account != nil {
				t.Fatal("unproven owner became a staged account")
			}
			if _, err := w.st.Credential(w.ctx, a.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("unproven owner became live: %v", err)
			}
		})
	}
}

func TestManagedNotionKeepsPageSelectionAndStableOwner(t *testing.T) {
	w, a := managedNotionWorld(t)
	first := w.stage(a)
	stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
	selected := w.notionPage(a.Staging.Connection)
	expect(t, selected, brokerv1.ExecResult_OK, "")
	if selected.Frame.GetHttp().GetStatus() != http.StatusOK {
		t.Fatal("selected page was not readable")
	}
	hidden := w.call(a.Staging.Connection, "notion.page.get@1", httpReq{method: http.MethodGet, url: "https://" + fakes.HostNotion + "/v1/pages/" + fakes.NotionHidden, header: http.Header{"Accept": {"application/json"}}}, "read")
	if hidden.Frame.GetHttp().GetStatus() != http.StatusNotFound {
		t.Fatal("activation expanded the pages selected at the service")
	}
	client := fakes.NotionClient
	client.Account = fakes.NotionReadBotID
	w.env.OAuth.Register(client)
	same := stageAction(a.Staging.Connection, "cse_notion_same_person")
	same.StagingBegin.Reconnect = a.Staging.Connection
	repeated := w.stage(same)
	if repeated.Account.Id != first.Account.Id {
		t.Fatal("a replacement bot changed the workspace/person identity")
	}
	stagedResult(t, w.stagingCall(nextStageAction(same, grant.OpStagingActivate)), "activated")
	changed := stageAction(a.Staging.Connection, "cse_notion_other_person")
	changed.StagingBegin.Reconnect = a.Staging.Connection
	begun := stagedResult(t, w.stagingCall(changed), "begun")
	code, st := w.consent(begun.Oauth.AuthorizeUrl)
	body, err := json.Marshal(map[string]any{"object": "user", "id": fakes.NotionReadBotID, "type": "bot", "bot": map[string]any{"workspace_id": fakes.NotionWorkspaceID, "workspace_name": "Fixture", "owner": map[string]any{"type": "user", "user": map[string]any{"id": fakes.NotionBob}}}})
	must(t, err)
	w.env.Inject(fakes.HostNotion, fakes.Fault{Path: "/users/me", Status: 200, Body: string(body)})
	changed.Op, changed.Staging.Generation, changed.OauthState, changed.OauthCode = grant.OpStagingStage, begun.Generation, st, code
	refused := stagedResult(t, w.stagingCall(changed), "dropped")
	if refused.Code != "other_account" {
		t.Fatalf("another owner was not refused: %s", refused.Code)
	}
	live, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
	must(t, err)
	defer live.Secret.Clear()
	if live.Identity.ID != notionPerson {
		t.Fatal("refused owner replaced live identity")
	}
}

func TestManagedNotionDropAndLostRenewalAnswer(t *testing.T) {
	for _, drop := range []bool{false, true} {
		t.Run(map[bool]string{false: "lost_refresh_answer", true: "drop"}[drop], func(t *testing.T) {
			w, a := managedNotionWorld(t)
			w.stage(a)
			if drop {
				stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingDrop)), "dropped")
				if _, err := w.st.StagedCredential(w.ctx, a.Staging.Session, a.Staging.Generation); !errors.Is(err, store.ErrRetired) {
					t.Fatalf("drop retained staged credential: %v", err)
				}
				return
			}
			stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
			before, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
			must(t, err)
			defer before.Secret.Clear()
			w.env.Inject(fakes.HostNotion, fakes.Fault{Path: fakes.NotionTokenPath, LoseAnswer: true})
			_, err = w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", before.Version)
			if !errors.Is(err, oauth.ErrTransport) {
				t.Fatalf("lost refresh answer: %v", err)
			}
			after, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
			must(t, err)
			defer after.Secret.Clear()
			if after.Version != before.Version {
				t.Fatal("lost answer claimed a committed replacement")
			}
			_, err = w.oauth.Refresh(w.ctx, a.Staging.Connection, "default", before.Version)
			var refused *state.RenewRefused
			if !errors.As(err, &refused) || refused.Code != grant.RefusalOAuthRefreshRejected {
				t.Fatalf("spent refresh did not ask for sign-in: %v", err)
			}
		})
	}
}

func TestManagedNotionSerializesRenewals(t *testing.T) {
	managedRenewalsSerialize(t, managedOAuthService{"notion", fakes.NotionClient, []string{"https://" + fakes.HostNotion}})
}
