package tokens_test

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// Device flow: code → owner approves → the poller gets the token once; nobody else does.
func TestDeviceFlow(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	g := e.startDevice(k, "ops:read catalog:read")
	if len(g.UserCode) != 9 || g.UserCode[4] != '-' || strings.ToUpper(g.UserCode) != g.UserCode {
		t.Fatalf("user code %q", g.UserCode)
	}
	if g.VerificationURI != issuer+"/device" || g.ExpiresIn != 600 || g.Interval != 5 {
		t.Fatalf("grant %+v", g)
	}
	if _, err := e.poll(k, g.DeviceCode); oauthCode(err) != "authorization_pending" {
		t.Fatalf("pending: %v", err)
	}
	// The confirm page shows it to a signed-in user.
	da, err := e.svc.GetDeviceAuthorization(e.ctx, e.web(e.owner), strings.ToLower(strings.ReplaceAll(g.UserCode, "-", "")))
	if err != nil || da.ClientID != "kelso-cli" || da.Status != "pending" || strings.Join(da.Scopes, " ") != "catalog:read ops:read" ||
		da.ClientAddress != "192.0.2.10" {
		t.Fatalf("lookup %+v %v", da, err)
	}
	// A token holder (an agent, or a device) can't approve: users with a web session only.
	agentLike := e.web(e.owner)
	agentLike.Family, agentLike.WebSession = "fam_x", ""
	if _, err := e.svc.DecideDeviceAuthorization(e.ctx, agentLike, g.UserCode, core.DeviceDecision{Verdict: "approve", StepUp: &core.StepUpAssertion{ChallengeID: "cch_x"}}); code(err) != problem.InsufficientScope {
		t.Fatalf("token approver: %v", err)
	}
	// Approval needs the step-up.
	if _, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), g.UserCode, core.DeviceDecision{Verdict: "approve"}); code(err) != problem.StepUpRequired {
		t.Fatalf("no step-up: %v", err)
	}
	// Case- and dash-insensitive user code.
	if err := e.approve(e.owner, strings.ToLower(strings.ReplaceAll(g.UserCode, "-", ""))); err != nil {
		t.Fatal(err)
	}
	if _, err := e.poll(k, "wrong-device-code-wrong-device-code-wrongxx"); oauthCode(err) != "expired_token" {
		t.Fatalf("wrong code: %v", err)
	}
	e.clock.Advance(6 * time.Second)
	got, err := e.poll(k, g.DeviceCode)
	if err != nil {
		t.Fatal(err)
	}
	if got.TokenType != "DPoP" || got.RefreshToken == "" || got.ExpiresIn != 600 || got.Scope != "catalog:read ops:read" {
		t.Fatalf("tokens %+v", got)
	}
	p := e.mustVerify(got.AccessToken, k)
	if p.Kind != ids.KindDevice || len(p.Chain.IDs) != 2 || p.Chain.Root() != core.PrincipalID(e.owner) || !p.DPoP ||
		strings.Join(p.Scopes, " ") != "catalog:read ops:read" || p.Level != core.LevelStandard || len(p.Roles) == 0 {
		t.Fatalf("principal %+v", p)
	}
	// Single use.
	e.clock.Advance(6 * time.Second)
	if _, err := e.poll(k, g.DeviceCode); oauthCode(err) != "expired_token" {
		t.Fatalf("second poll: %v", err)
	}
	// Neither the device code nor any token reached the audit log; the approval and the family did.
	e.noLeaks()
	events := map[string]bool{}
	for _, a := range e.audit.Entries() {
		events[a.Event] = true
	}
	if !events["device.approved"] || !events["token.family_created"] {
		t.Fatalf("audit events %v", events)
	}
}

// Codes expire after 10 minutes, can be denied, and starts are rate-limited.
func TestDeviceFlowExpiryDenyAndLimits(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.DeviceMaxOpen, c.DeviceStarts = 2, 3 })
	k := tokenstest.NewEd25519()
	a := e.startDevice(k, "")
	b := e.startDevice(k, "")
	url := issuer + "/oauth2/device_authorization"
	start := func() error {
		_, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{
			ClientID: "kelso-cli", DPoP: e.proof(k, "POST", url, tokenstest.ProofOpts{}), Method: "POST", URL: url,
		})
		return err
	}
	says := func(err error) (text string) {
		if oe := (*core.OAuthError)(nil); errors.As(err, &oe) {
			text = oe.Description
		}
		return text
	}
	again := func(err error) (after time.Duration) {
		if oe := (*core.OAuthError)(nil); errors.As(err, &oe) {
			after = oe.RetryAfter
		}
		return after
	}
	if err := start(); oauthCode(err) != "slow_down" || again(err) != 10*time.Minute || !strings.HasSuffix(says(err), " and not finished") { // until the first code expires
		t.Fatalf("two open at most: %v, again after %v", err, again(err))
	}
	if _, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), b.UserCode, core.DeviceDecision{Verdict: "deny"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.poll(k, b.DeviceCode); oauthCode(err) != "access_denied" {
		t.Fatalf("denied: %v", err)
	}
	third := e.startDevice(k, "")
	if _, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), third.UserCode, core.DeviceDecision{Verdict: "deny"}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(20 * time.Second)
	if err := start(); oauthCode(err) != "slow_down" || again(err) != 40*time.Second || says(err) != "too many sign-ins were started here" {
		t.Fatalf("three starts a minute at most, two of them denied: %v, again after %v", err, again(err))
	}
	e.clock.Advance(10*time.Minute + time.Second)
	if _, err := e.poll(k, a.DeviceCode); oauthCode(err) != "expired_token" {
		t.Fatalf("expired: %v", err)
	}
	if err := e.approve(e.owner, a.UserCode); code(err) != problem.ApprovalClosed {
		t.Fatalf("approving an expired code: %v", err)
	}
	if _, err := e.svc.GetDeviceAuthorization(e.ctx, e.web(e.owner), a.UserCode); code(err) != problem.NotFound {
		t.Fatalf("expired lookup: %v", err)
	}
}

// RFC 8628 §3.5: polling faster than the interval gets slow_down and a longer interval.
func TestDeviceFlowSlowDown(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	g := e.startDevice(k, "")
	if _, err := e.poll(k, g.DeviceCode); oauthCode(err) != "authorization_pending" {
		t.Fatal(err)
	}
	if _, err := e.poll(k, g.DeviceCode); oauthCode(err) != "slow_down" {
		t.Fatalf("fast poll: %v", err)
	}
	e.clock.Advance(6 * time.Second) // the interval is now 10 s
	if _, err := e.poll(k, g.DeviceCode); oauthCode(err) != "slow_down" {
		t.Fatalf("still too fast: %v", err)
	}
	e.clock.Advance(16 * time.Second)
	if _, err := e.poll(k, g.DeviceCode); oauthCode(err) != "authorization_pending" {
		t.Fatalf("slow poll: %v", err)
	}
}

// Two concurrent approvals of one code grant one device; the other is refused.
func TestDeviceFlowConcurrentApprovals(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	g := e.startDevice(k, "")
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = e.approve(e.owner, g.UserCode) }()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch code(err) {
		case "":
			ok++
		case problem.ApprovalClosed:
		default:
			t.Fatalf("unexpected: %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d approvals counted", ok)
	}
	// Concurrent polls redeem it once.
	e.clock.Advance(time.Minute)
	got := make([]error, 6)
	for i := range got {
		wg.Add(1)
		go func() { defer wg.Done(); _, got[i] = e.poll(k, g.DeviceCode) }()
	}
	wg.Wait()
	wins := 0
	for _, err := range got {
		if err == nil {
			wins++
		} else if c := oauthCode(err); c != "expired_token" && c != "slow_down" {
			t.Fatalf("poll: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d redemptions", wins)
	}
}

// A code that expires after approval but before it is collected grants nothing, and nothing is left to revoke, because
// the device principal is created only when the code is redeemed.
func TestDeviceFlowApprovedButNeverCollected(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	g := e.startDevice(k, "")
	if err := e.approve(e.owner, g.UserCode); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(10*time.Minute + time.Second)
	if _, err := e.poll(k, g.DeviceCode); oauthCode(err) != "expired_token" {
		t.Fatalf("collected after expiry: %v", err)
	}
	fams, _, err := e.svc.ListFamilies(e.ctx, e.web(e.owner), core.TokenPage{})
	if err != nil || len(fams) != 0 {
		t.Fatalf("families %v %v", fams, err)
	}
}

// The key that started the flow must redeem it; kelso's own clients can't skip DPoP.
func TestDeviceFlowKeyBinding(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	g := e.startDevice(k, "")
	if err := e.approve(e.owner, g.UserCode); err != nil {
		t.Fatal(err)
	}
	if _, err := e.poll(tokenstest.NewEd25519(), g.DeviceCode); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("other key: %v", err)
	}
	e.clock.Advance(10 * time.Second)
	if _, err := e.poll(nil, g.DeviceCode); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("no proof: %v", err)
	}
	if _, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{ClientID: "kelso-cli"}); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("start without proof: %v", err)
	}
	if _, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{ClientID: "nope"}); oauthCode(err) != "invalid_client" {
		t.Fatalf("unknown client: %v", err)
	}
	e.clock.Advance(10 * time.Second)
	if _, err := e.poll(k, g.DeviceCode); err != nil {
		t.Fatalf("right key: %v", err)
	}
}

// A bearer client (configured for it) gets an unbound token capped at standard; the token is refused with the DPoP
// scheme and accepted with Bearer.
func TestDeviceFlowBearerClient(t *testing.T) {
	e := setup(t, func(c *tokens.Config) {
		c.Clients = append(tokens.DefaultClients(), tokens.Client{ID: "legacy-mcp", Grants: []string{tokens.GrantDeviceCode, tokens.GrantRefreshToken}, AllowBearer: true})
	})
	g, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{ClientID: "legacy-mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.approve(e.owner, g.UserCode); err != nil {
		t.Fatal(err)
	}
	r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantDeviceCode, ClientID: "legacy-mcp", DeviceCode: g.DeviceCode}))
	if err != nil {
		t.Fatal(err)
	}
	if r.TokenType != "Bearer" || r.ExpiresIn > 900 {
		t.Fatalf("%+v", r)
	}
	p, err := e.verify(r.AccessToken, nil, "/v1")
	if err != nil || p.DPoP || p.Level != core.LevelStandard {
		t.Fatalf("bearer verify: %+v %v", p, err)
	}
	if _, err := e.verify(r.AccessToken, tokenstest.NewEd25519(), "/v1"); code(err) != problem.InvalidDPoP {
		t.Fatalf("unbound token with DPoP scheme: %v", err)
	}
}
