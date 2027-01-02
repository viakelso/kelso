package outbound_test

import (
	"crypto/sha256"
	"net/http"
	"strconv"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// capAccess sets what connections made from now on may do in the store.
func (w *hostWorld) capAccess(access string) {
	w.t.Helper()
	_, err := w.state.LocalEditSettings(w.ctx, func(s *brokerlocal.BrokerSettings) bool { s.CreationCap.Access = access; return true })
	must(w.t, err)
}

// writable is a connection that was made while the cap allowed changes.
func (w *hostWorld) writable() string {
	w.t.Helper()
	c := brokerlocal.DefaultCreationCap()
	c.Access = brokerlocal.AccessReadWrite
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "github", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA, Ceiling: &c})
	must(w.t, err)
	return rec.ID
}

func (w *hostWorld) has(con, access string) {
	w.t.Helper()
	rec, _, err := w.state.Record(con)
	must(w.t, err)
	if rec.Ceiling.Access != access {
		w.t.Errorf("the connection has %s, want %s", rec.Ceiling.Access, access)
	}
}

func (w *hostWorld) connectStaged(con, session string) *brokerv1.StagingResult {
	w.t.Helper()
	a := stageAction(con, session)
	w.stage(a)
	return stagedResult(w.t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
}

// connectAtOnce signs in over the tunnel without staging.
func (w *hostWorld) connectAtOnce(con string) {
	w.t.Helper()
	begun := w.credential(w.t, con, usrA, &brokerv1.CredentialAction{Op: state.OpOAuthBegin, Slot: "default"}, nil)
	if begun.Status != brokerv1.ExecResult_OK {
		w.t.Fatalf("begin: %s", begun)
	}
	code, st := w.consent(begun.GetCredential().AuthorizeUrl)
	sh := sha256.Sum256([]byte(st))
	if r := w.credential(w.t, con, usrA, &brokerv1.CredentialAction{Op: state.OpOAuthComplete, Slot: "default", OauthState: st, OauthCode: code}, sh[:]); r.Status != brokerv1.ExecResult_OK {
		w.t.Fatalf("complete: %s", r)
	}
}

// Who the host named may have what the host gave the connection, whatever the cap is, by either way to sign in.
func TestAnAccountTheHostNamedKeepsTheCeiling(t *testing.T) {
	for _, way := range []string{"staged", "at once"} {
		t.Run(way, func(t *testing.T) {
			w := stagingWorld(t)
			con := w.writable()
			account := strconv.Itoa(fakes.GitHubUserID)
			_, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Account: &account})
			must(t, err)
			if way == "staged" {
				w.connectStaged(con, "cse_named")
			} else {
				w.connectAtOnce(con)
			}
			w.has(con, brokerlocal.AccessReadWrite)
		})
	}
}

// The host closes writing between the connection's creation and its sign-in, or during the sign-in. Either way it goes through and
// ends within the cap, and says so.
func TestASignInAfterTheCapWasNarrowed(t *testing.T) {
	for _, when := range []string{"before it begins", "before it is activated"} {
		t.Run(when, func(t *testing.T) {
			w := stagingWorld(t)
			w.capAccess(brokerlocal.AccessReadWrite)
			con := w.writable()
			if when == "before it begins" {
				w.capAccess(brokerlocal.AccessRead)
			}
			a := stageAction(con, "cse_narrowed")
			w.stage(a)
			w.capAccess(brokerlocal.AccessRead)
			if got := stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated"); !got.Limited {
				t.Error("the result doesn't say that it is limited")
			}
			w.has(con, brokerlocal.AccessRead)
		})
	}
}

// Who disconnected and connects again gets what the host allows now, by either way to sign in. The record with its old ceiling is
// still there, so a gateway in wrong hands could ask for just that one.
func TestADestroyedConnectionComesBackWithinTheCap(t *testing.T) {
	for _, way := range []string{"staged", "at once"} {
		t.Run(way, func(t *testing.T) {
			w := stagingWorld(t)
			w.capAccess(brokerlocal.AccessReadWrite)
			con := w.writable()
			generation := w.connectStaged(con, "cse_before").Generation
			w.has(con, brokerlocal.AccessReadWrite)
			w.capAccess(brokerlocal.AccessRead)
			if r := w.credential(t, con, usrA, &brokerv1.CredentialAction{Op: state.OpDestroy, Slot: "default", Generation: generation}, nil); r.Status != brokerv1.ExecResult_OK {
				t.Fatalf("destroy: %s", r)
			}
			if way == "staged" {
				if got := w.connectStaged(con, "cse_after"); !got.Limited {
					t.Error("the result doesn't say that it is limited")
				}
			} else {
				w.connectAtOnce(con)
			}
			w.has(con, brokerlocal.AccessRead)
		})
	}
}

// A connection that only needs a new sign-in was never disconnected, so a narrower cap takes nothing from it.
func TestAReconnectKeepsTheCeiling(t *testing.T) {
	for _, before := range []string{"works", "expired", "refused"} {
		for _, proposed := range []string{"the same connection", "a new one"} {
			t.Run(before+", "+proposed, func(t *testing.T) {
				w := stagingWorld(t)
				w.capAccess(brokerlocal.AccessReadWrite)
				con := w.writable()
				if before == "expired" {
					w.env.OAuth.AccessTTL = 30 * time.Second // so close to its end that it is renewed before any use
				}
				w.connectStaged(con, "cse_before")
				w.env.OAuth.AccessTTL = time.Hour
				w.capAccess(brokerlocal.AccessRead)
				if before != "works" {
					_, tokens := stored(t, w.world, con)
					w.env.Tokens.Revoke(string(tokens.Access))
					w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: http.StatusBadRequest, Body: `{"error":"invalid_grant"}`})
					if r := w.get(con); r.Frame.GetHttp().GetStatus() == http.StatusOK {
						t.Fatal("the credential still works")
					}
				}
				a := stageAction(con, "cse_after")
				if proposed == "a new one" {
					a = stageAction(w.personal(), "cse_after")
				}
				a.StagingBegin.Reconnect = con
				w.stage(a)
				if got := stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated"); got.Connection != con {
					t.Fatalf("connected as %s", got.Connection)
				}
				w.has(con, brokerlocal.AccessReadWrite)
			})
		}
	}
}

// The fake GitHub's connector downloads nothing, so a cap on the size of files takes nothing away there.
func TestACapOnWhatTheConnectorLacksIsNoLimit(t *testing.T) {
	w := stagingWorld(t)
	w.state.SetGatewayFileProtocol(grant.FileProtocol)
	con := w.personal()
	size := uint64(1 << 20)
	_, err := w.state.LocalEditSettings(w.ctx, func(s *brokerlocal.BrokerSettings) bool { s.CreationCap.MaxFileBytes = &size; return true })
	must(t, err)
	if got := w.connectStaged(con, "cse_size"); got.Limited {
		t.Error("limited, though nothing was taken away")
	}
}
