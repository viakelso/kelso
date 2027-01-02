package opruntime

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A rate group's refusal carries the broker's wait (retry_after_ms) as rate_limited's retry delay, rounded by the
// problem mappers to whole seconds; one without a wait (an older broker) gets DefaultRateRetry; other refusals
// carry none.
func TestRefusalOfCarriesTheBrokersWait(t *testing.T) {
	var ke *kelso.Error
	err := refusalOf(&brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited,
		RetryAfterMs: 1500})
	if !errors.As(err, &ke) || ke.Code != problem.RateLimited || ke.RetryAfter != 1500*time.Millisecond {
		t.Fatalf("rate group refusal: %#v", err)
	}
	err = refusalOf(&brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited})
	if !errors.As(err, &ke) || ke.RetryAfter != DefaultRateRetry {
		t.Fatalf("no wait: %#v (rate_limited always carries one)", err)
	}
	err = refusalOf(&brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCeilingDenied,
		RetryAfterMs: 1500})
	if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.RetryAfter != 0 {
		t.Fatalf("ceiling denied: %#v", err)
	}
}

// An empty credential slot is a refusal that says what to do (an admin fills the slot), never a transient error that
// sends the caller into retries; an MCP call names the connection and its slot.
func TestEmptySlotSaysWhatToDo(t *testing.T) {
	err := refusalOf(&brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCredentialMissing})
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.RetryAfter != 0 ||
		!strings.Contains(ke.Detail, "kelso connections credential") {
		t.Fatalf("empty slot: %#v", err)
	}
	err = emptySlot(err, "notion", "mcp", false)
	if !errors.As(err, &ke) || ke.Refusal != grant.RefusalCredentialMissing ||
		!strings.Contains(ke.Detail, "the mcp credential slot of connection notion is empty") ||
		!strings.Contains(ke.Detail, "kelso connections credential notion --slot mcp") ||
		!strings.Contains(ke.Detail, "kelso connections oauth notion --slot mcp") {
		t.Fatalf("mcp empty slot: %#v", err)
	}
	// Where that sign-in has an OAuth app of its own, the app comes first, and an old connection may lack both places.
	own := emptySlot(refusalOf(&brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCredentialMissing}), "work", "mcp", true)
	for _, want := range []string{"connection work has no sign-in for the service's MCP servers", "kelso connections credential work --slot mcp_app",
		"kelso connections oauth work --slot mcp)", "kelso connections refresh work"} {
		if !errors.As(own, &ke) || ke.Refusal != grant.RefusalCredentialMissing || !strings.Contains(ke.Detail, want) {
			t.Errorf("an app of its own: %#v, want %q", own, want)
		}
	}
	// Where the connection states that its one app is enough, only the connection's own sign-in can be missing.
	m := &manifest.Manifest{ID: "demo", Fence: map[string][]string{"mcp": {"https://mcp.example.com/mcp"}},
		MCP: manifest.MCPServers{{ID: "docs", URL: "https://mcp.example.com/mcp", Client: manifest.MCPClientOwn, OneClient: "one_app"}}}
	for _, c := range []struct {
		config map[string]string
		slot   string
		own    bool
	}{{nil, "mcp", true}, {map[string]string{"one_app": "yes"}, "default", false}} {
		if slot, own := slotToFill(m, &m.MCP[0], c.config), ownApp(&m.MCP[0], c.config); slot != c.slot || own != c.own {
			t.Errorf("%v: fill %s, an app of its own: %v", c.config, slot, own)
		}
		op := manifest.Op{Routes: []manifest.Route{{Tool: &manifest.ToolRoute{Name: "docs/get"}}}}
		for name, got := range map[string][]string{
			"server":    serverSlots(m, "demo/docs", c.config),
			"operation": m.ToolSlots(op, c.config),
		} {
			if !slices.Equal(got, []string{c.slot}) {
				t.Errorf("%v: %s slots %v, want [%s]", c.config, name, got, c.slot)
			}
		}
	}
	// A credential entered for another server: the broker's detail names the servers, in every kind of call.
	const servers = "the credential in slot default was entered for https://a.example.org; the connection would now send it to https://b.example.org; enter it again"
	moved := &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCredentialMoved, RefusalDetail: servers}
	for name, err := range map[string]error{"http": refusalOf(moved), "mail": mailRefusal(moved)} {
		if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != grant.RefusalCredentialMoved ||
			ke.Detail != "Nothing was sent: "+servers+" (an admin: kelso connections credential)" {
			t.Errorf("%s: %#v", name, err)
		}
	}
	if err := mcpRefusal(moved); !errors.As(err, &ke) || ke.Detail != servers+" (an admin: kelso connections credential)" {
		t.Errorf("mcp: %#v", err)
	}
	// A ceiling without room for a background read: the caller learns which setting, and no wait.
	const setting = "the connection's ceiling leaves no room for a background read: its rps must be at least 1"
	noRoom := &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCeilingDenied, RefusalDetail: setting}
	if err := refusalOf(noRoom); !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.RetryAfter != 0 ||
		ke.Refusal != grant.RefusalCeilingDenied || ke.Detail != "Nothing was sent: "+setting {
		t.Errorf("no room: %#v", err)
	}
	// Kept out for long: the caller learns it beside the wait. Without it there is only the wait.
	for _, said := range []string{"no background read of this connection has got through for 3 min", ""} {
		busy := &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited, RetryAfterMs: 2000, RefusalDetail: said}
		if err := marked(refusalOf(busy)); !errors.As(err, &ke) || ke.Code != problem.RateLimited || ke.RetryAfter != 2*time.Second ||
			ke.Refusal != grant.RefusalRateLimited || ke.Detail != said || !errors.Is(err, kit.ErrRateBudget) {
			t.Errorf("busy, %q: %#v", said, err)
		}
	}
	other := &kelso.Error{Code: problem.Transient}
	if got := emptySlot(other, "notion", "mcp", true); !errors.Is(got, other) || got.Error() != other.Error() {
		t.Fatal("another error changed")
	}
}

// Where the one app serves the MCP servers too, a missing sign-in is the connection's own: the refusal names the command that the
// connection's page names, and no second app, slot or token.
func TestAMissingSignInOfTheOneApp(t *testing.T) {
	srv := &manifest.MCP{ID: "own", Client: manifest.MCPClientOwn, OneClient: "one_app"}
	m := &manifest.Manifest{MCP: manifest.MCPServers{*srv}}
	conn := catalog.Connection{Ref: core.ConnectionRef{ID: "con_a", Label: "work"}, Config: map[string]string{"one_app": manifest.OneClientStated}}
	err := (&Runtime{}).mcpRefused(t.Context(), "wsp_a", conn, m, srv, refusal(grant.RefusalCredentialMissing))
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Refusal != grant.RefusalCredentialMissing || !strings.HasSuffix(ke.Detail, "an admin signs in (kelso connections oauth work)") {
		t.Errorf("%v", err)
	}
}

// Nobody in a managed workspace can enter the host's OAuth app, so a refused call sends people to the host. A server with a sign-in
// of its own doesn't use that app, and any other refusal says what it did.
func TestARefusedCallSendsToTheHost(t *testing.T) {
	asked := 0
	r := &Runtime{cfg: Config{HostsApp: func(_ context.Context, wsp core.WorkspaceID, con core.ConnectionID) bool {
		asked++
		return wsp == "wsp_managed" && con == "con_a"
	}}}
	conn := catalog.Connection{Ref: core.ConnectionRef{ID: "con_a", Label: "work"}}
	shared, own := &manifest.MCP{ID: "shared"}, &manifest.MCP{ID: "own", Client: manifest.MCPClientOwn}
	m := &manifest.Manifest{MCP: manifest.MCPServers{*shared, *own}}
	refused := func(code string) *brokerv1.ExecResult {
		return &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: code, RefusalDetail: "entered for a.example"}
	}
	for _, code := range []string{grant.RefusalOAuthClientRejected, grant.RefusalCredentialMoved, grant.RefusalOAuthRefreshRejected} {
		for _, wsp := range []core.WorkspaceID{"wsp_managed", "wsp_ordinary"} {
			toHost := wsp == "wsp_managed" && code != grant.RefusalOAuthRefreshRejected
			for where, got := range map[string]struct {
				err  error
				host bool
			}{
				"a request":                     {r.hostsApp(t.Context(), wsp, "con_a", refusalOf(refused(code))), toHost},
				"a tool":                        {r.mcpRefused(t.Context(), wsp, conn, m, shared, mcpRefusal(refused(code))), toHost},
				"a tool with an app of its own": {r.mcpRefused(t.Context(), wsp, conn, m, own, mcpRefusal(refused(code))), false},
			} {
				var ke *kelso.Error
				if !errors.As(got.err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != code || strings.HasSuffix(ke.Detail, core.HostAppText) != got.host {
					t.Errorf("%s in %s, %s: %#v", code, wsp, where, got.err)
				}
				if sent := strings.HasPrefix(ke.Detail, nothingWasSent); sent != (where == "a request" && code == grant.RefusalCredentialMoved) {
					t.Errorf("%s in %s, %s says that nothing was sent: %v", code, wsp, where, sent)
				}
			}
		}
	}
	asked = 0
	if _ = r.hostsApp(t.Context(), "wsp_managed", "con_a", refusalOf(refused(grant.RefusalCeilingDenied))); asked != 0 {
		t.Error("the database is asked about a refusal that isn't of a credential")
	}
}

// A use the broker doesn't permit has its own code, the reason and who can change it, in every kind of call. What a broker
// says beyond the known reasons isn't passed on.
func TestUseNotPermitted(t *testing.T) {
	for _, why := range []appuse.Reason{appuse.NotAuthorizedForConsumer, appuse.ScopesNotAgreed, appuse.SharedAppOutsideProduct, appuse.AppOfAnotherProduct,
		appuse.AppNotVerified, consents.BrokerStateUnknown, appuse.OwnAppNotEnabled, appuse.OwnAppOutsideProduct, appuse.AppNotAuthorized, "product planner, ask bob@example.org", ""} {
		r := &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalUseNotPermitted, RefusalDetail: string(why)}
		want := consents.Withheld(consents.Refusal(why))
		says, known := want.Detail, want.Reason != ""
		for kind, err := range map[string]error{"http": refusalOf(r), "mail": mailRefusal(r), "mcp": mcpRefusal(r)} {
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != problem.UseNotPermitted || ke.Status() != 403 || ke.Refusal != grant.RefusalUseNotPermitted {
				t.Fatalf("%s, %q: %#v", kind, why, err)
			}
			if known && (ke.Reason != string(why) || ke.Detail != says) || !known && (ke.Reason != "" || strings.Contains(ke.Detail, "planner")) {
				t.Errorf("%s, %q: %q, %q", kind, why, ke.Reason, ke.Detail)
			}
		}
		if strings.HasPrefix(string(why), "product") || why == "" {
			continue
		}
		if !known {
			t.Errorf("nothing says who can change %s", why)
		}
	}
}

// A service's limit on its MCP server is told as one, with the wait, and the runtime doesn't send the request again by itself.
func TestMCPServerLimit(t *testing.T) {
	r := &brokerv1.ExecResult{Status: brokerv1.ExecResult_FAILED, Refusal: grant.RefusalUpstreamError, RetryAfterMs: 1000}
	var ke *kelso.Error
	err := requestFailed(r)
	if !errors.As(err, &ke) || ke.Code != problem.RateLimited || ke.RetryAfter != time.Second {
		t.Errorf("%#v", err)
	}
	if _, again := (&runCtx{}).pace(err, 0, false, new(time.Duration), "x"); again {
		t.Error("sent again")
	}
	if r.RetryAfterMs = 0; kelso.CodeOf(requestFailed(r)) != problem.Transient {
		t.Error("another failure is no limit")
	}
}

// Which refusals say that nothing was sent, in a plain request and in a call of an MCP server. A code that isn't listed
// says nothing, and neither does a listed one with another status than refused.
func TestSentNothing(t *testing.T) {
	const always, notMCP, never = "always", "not in an MCP session", "never"
	for code, want := range map[string]string{
		grant.RefusalGrantInvalid: always, grant.RefusalUnknownKid: always, grant.RefusalWrongAudience: always,
		grant.RefusalGrantExpired: always, grant.RefusalConnectionUnknown: always, grant.RefusalStoreUnavailable: notMCP,
		grant.RefusalCeilingDenied: always, grant.RefusalLocalOnly: always, grant.RefusalRequestMismatch: always,
		grant.RefusalXferMismatch: always, grant.RefusalChangeRequired: always, grant.RefusalStateMismatch: always,
		grant.RefusalEvidenceUnsupported: always, "sender_not_allowed": always,
		grant.RefusalRateLimited: always, grant.RefusalEndpointUnreachable: always,

		grant.RefusalFenceViolation: notMCP, grant.RefusalSSRFBlocked: notMCP, grant.RefusalCredentialMissing: notMCP,
		grant.RefusalCredentialMoved: notMCP, grant.RefusalOAuthRefreshRejected: notMCP,
		grant.RefusalOAuthClientRejected: notMCP, grant.RefusalConflict: notMCP, grant.RefusalUseNotPermitted: notMCP,

		grant.RefusalGrantReplayed: never, grant.RefusalRouteMismatch: never, grant.RefusalUpstreamError: never,
		grant.RefusalResponseTooLarge: never, grant.RefusalAccountMismatch: never, grant.RefusalDefinitionChanged: never,
		grant.RefusalUploadMismatch: never, grant.RefusalSecretInFile: never, grant.RefusalRedirectRefused: never,
		grant.RefusalRedirectLimit: never, grant.RefusalStalled: never, grant.RefusalCanceled: never,
		"auth_failed": never, "tls_required": never, "a_new_code": never, "": never,
	} {
		for _, mcp := range []bool{false, true} {
			r := &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: code}
			if got := sentNothing(r, mcp); got != (want == always || want == notMCP && !mcp) {
				t.Errorf("%q, mcp %v: %v, want %s", code, mcp, got, want)
			}
			for _, st := range []brokerv1.ExecResult_Status{brokerv1.ExecResult_FAILED, brokerv1.ExecResult_UNKNOWN_OUTCOME, brokerv1.ExecResult_OK} {
				if r.Status = st; sentNothing(r, mcp) {
					t.Errorf("%q with status %s", code, st)
				}
			}
		}
	}
	if sentNothing(nil, false) {
		t.Error("no answer")
	}
}

// A read changes nothing, so a refusal in the middle of one stays what it is.
func TestALossSaysNothingOfARead(t *testing.T) {
	refusal := kelso.New(problem.AppStopped, "")
	for kind, want := range map[string]problem.Code{manifest.KindRead: problem.AppStopped, manifest.KindWrite: problem.UnknownOutcome} {
		c := &runCtx{lost: true, op: manifest.Op{Kind: kind}}
		if err := c.afterLoss(refusal, refusal); kelso.CodeOf(err) != want {
			t.Errorf("%s: %v, want %s", kind, err, want)
		}
	}
}
