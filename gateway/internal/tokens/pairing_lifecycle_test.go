package tokens_test

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// Approval does not survive the approving person's membership ending before either kind of login is collected.
func TestDeviceCollectionRequiresAnActiveMember(t *testing.T) {
	for _, kind := range []string{"agent", "device"} {
		for _, status := range []string{"disabled", "left"} {
			t.Run(kind+"/"+status, func(t *testing.T) {
				e := setup(t)
				key := tokenstest.NewEd25519()
				var grant core.DeviceAuthorizationGrant
				if kind == "agent" {
					grant = e.pairStart(key, "")
					e.pairApprove(grant, core.AgentPairingChoice{Reach: "personal"})
				} else {
					grant = e.startDevice(key, "ops:read")
					if err := e.approve(e.owner, grant.UserCode); err != nil {
						t.Fatal(err)
					}
				}
				e.exec(`UPDATE users SET status = $3, left_at = CASE WHEN $3 = 'left' THEN now() ELSE NULL END WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(e.owner), status)
				got, err := e.poll(key, grant.DeviceCode)
				if oauthCode(err) != "access_denied" || got.AccessToken != "" {
					t.Fatalf("collection after membership ended: %v; issued a token: %v", err, got.AccessToken != "")
				}
				for _, table := range []string{"agents", "devices", "token_families"} {
					if n := storetest.Count(t, e.db, table); n != 0 {
						t.Errorf("collection left %d rows in %s", n, table)
					}
				}
				e.noLeaks()
			})
		}
	}
}

// An existing own name is refused while the gateway prepares the review, and again if it was taken after that review.
func TestAgentPairingRefusesATakenNameBeforeConfirmation(t *testing.T) {
	e := setup(t)
	grant := e.pairStart(tokenstest.NewEd25519(), "")
	decision := core.DeviceDecision{Verdict: "approve", Pairing: &core.AgentPairingChoice{Reach: "personal"}, StepUp: &core.StepUpAssertion{ChallengeID: "cch_test"}}
	lines, err := e.svc.AgentPairingStepUpDetails(e.ctx, e.web(e.owner), grant.UserCode, decision)
	if err != nil {
		t.Fatal(err)
	}
	e.agent(e.web(e.owner), "worker")
	if _, err := e.svc.AgentPairingStepUpDetails(e.ctx, e.web(e.owner), grant.UserCode, decision); code(err) != problem.Conflict {
		t.Errorf("a taken name reached confirmation: %v", err)
	}
	e.stepUp.Shown = func([32]byte) []string { return lines }
	if _, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), grant.UserCode, decision); code(err) != problem.Conflict {
		t.Errorf("a stale review approved a taken name: %v", err)
	}
	view, err := e.svc.GetDeviceAuthorization(e.ctx, e.web(e.owner), grant.UserCode)
	if err != nil || view.Status != "pending" {
		t.Fatalf("the refused decision changed the request: %v", err)
	}
}

// Handover replaces personal reach with the offered shared reach, and never carries personal accounts into the workspace.
func TestPairedPersonalAgentCanBeHandedOver(t *testing.T) {
	for _, every := range []bool{false, true} {
		name := "named"
		if every {
			name = "every shared"
		}
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			own, shared, other := e.connection("mine", e.owner), e.connection("shared"), e.connection("other")
			key := tokenstest.NewEd25519()
			grant := e.pairStart(key, "")
			e.pairApprove(grant, core.AgentPairingChoice{Reach: "personal"})
			login, err := e.poll(key, grant.DeviceCode)
			if err != nil {
				t.Fatal(err)
			}
			person := e.mustVerify(login.AccessToken, key)
			choice := core.ConnectionChoice{Connections: []string{shared}}
			if every {
				choice = core.ConnectionChoice{EveryShared: true}
			}
			offer := e.offer(e.web(e.owner), core.AgentID(person.ID), choice)
			answer, err := e.accept(offer, "workspace-worker")
			if err != nil {
				t.Fatal(err)
			}
			nextKey := tokenstest.NewEd25519()
			bound, err := e.bind(core.AgentID(person.ID), nextKey, answer.Code)
			if err != nil || len(bound) != 1 {
				t.Fatalf("binding the handed-over agent: %v", err)
			}
			p := e.mustVerify(e.mustRefreshAt(nextKey, bound[0].RefreshTokens["/v1"]).AccessToken, nextKey)
			membership := team.NewMembership(e.st)
			for id, want := range map[string]bool{shared: true, other: every, own: false, e.connection("later-shared"): every, e.connection("later-personal", e.owner): false} {
				visible, err := membership.Visible(e.ctx, p, core.ConnectionID(id))
				if err != nil {
					t.Fatal(err)
				}
				if got := visible && tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(id)); got != want {
					t.Errorf("handed-over reach for %s: got %v, want %v", id, got, want)
				}
			}
			e.noLeaks()
		})
	}
}

// A name taken after approval closes collection as an invalid grant, so the CLI can start another request with its key.
func TestAgentPairingNameTakenAfterApprovalEndsCollection(t *testing.T) {
	e := setup(t)
	key := tokenstest.NewEd25519()
	grant := e.pairStart(key, "")
	e.pairApprove(grant, core.AgentPairingChoice{Reach: "personal"})
	e.agent(e.web(e.owner), "worker")
	if result, err := e.poll(key, grant.DeviceCode); oauthCode(err) != "invalid_grant" || result.AccessToken != "" {
		t.Fatalf("collection with a taken name: %v; issued a token: %v", err, result.AccessToken != "")
	}
	if storetest.Count(t, e.db, "agents") != 1 || storetest.Count(t, e.db, "token_families") != 0 {
		t.Fatal("the failed collection left a second agent or login")
	}
}
