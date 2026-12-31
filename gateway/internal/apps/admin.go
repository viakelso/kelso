package apps

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// Limits of a registration.
const (
	maxNameLen      = 64
	maxRedirectURIs = 10
	maxURILen       = 2048
	defaultPage     = 50
	maxPage         = 200
	// maxApprovalMaxAge is the largest approval_max_age the column holds (seconds in an int32); not a policy bound.
	maxApprovalMaxAge = math.MaxInt32 * time.Second
)

// spec is a registration's checked content: what Register writes, or what Change leaves after a patch.
type spec struct {
	name       string
	redirects  []string
	jwks       json.RawMessage // nil when jwksURL is set
	jwksURL    string
	grants     []string
	scopes     []string
	level      core.Level
	automation core.AppAutomation
	floor      core.Taint
	status     string
	signed     bool          // signed_approval_decisions
	maxAge     time.Duration // approval_max_age; 0 is the default
	withoutAt  *time.Time    // when without_agent was stated; nil: it isn't
	withoutBy  string        // by whom
}

// state sets without_agent. Stated again, it keeps who stated it first and when.
func (s *spec) state(on bool, by core.PrincipalID, now time.Time) {
	switch {
	case !on:
		s.withoutAt, s.withoutBy = nil, ""
	case s.withoutAt == nil:
		s.withoutAt, s.withoutBy = &now, string(by)
	}
}

func invalid(detail string) error { return kelso.New(problem.InvalidInput, detail) }

// admin checks that p may administer apps: the admin:apps scope (the API's middleware checks it too), or a host
// command.
func admin(ctx context.Context, p core.Principal) error {
	if ids.Check(ids.PrefixWorkspace, string(p.Workspace)) != nil || p.ID == "" {
		return kelso.New(problem.Unauthenticated, "")
	}
	if viaHost(ctx) || p.HasScope(core.ScopeAdminApps) {
		return nil
	}
	return kelso.New(problem.InsufficientScope, core.ScopeAdminApps)
}

// validName accepts 1–64 printable characters: no control or format characters (bidi overrides among them).
func validName(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > maxNameLen || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// validRedirect accepts an absolute https URI without userinfo or fragment, compared later byte for byte
// (ADR-0031 §1: exact match; no loopback port exception for apps).
func validRedirect(s string) bool {
	if s == "" || len(s) > maxURILen || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == "" &&
		!strings.Contains(s, "#") && u.Opaque == "" && u.Hostname() != ""
}

func validTaint(t core.Taint) bool {
	return t == core.TaintNone || t == core.TaintBase || t == core.TaintHigh
}

// check validates a spec as a whole; the caller has resolved the key source.
func (s *spec) check() error {
	switch {
	case !validName(s.name):
		return invalid("name: 1–64 printable characters")
	case len(s.redirects) == 0 || len(s.redirects) > maxRedirectURIs:
		return invalid("redirect_uris: 1–10")
	case len(s.grants) == 0:
		return invalid("grants: at least one")
	case len(s.scopes) == 0:
		return invalid("scopes: at least one")
	case s.automation != core.AutomationInteractive && s.automation != core.AutomationAutomated:
		return invalid("automation is required: interactive or automated")
	case s.withoutAt != nil && s.automation != core.AutomationInteractive:
		return invalid("without_agent needs automation interactive: automated says that a model may read under the app's token")
	case s.level != core.LevelStandard:
		return invalid("level: an app's ceiling is standard")
	case !validTaint(s.floor):
		return invalid("mint_taint_floor: none, base or high")
	case (s.jwks == nil) == (s.jwksURL == ""):
		return invalid("exactly one of jwks and jwks_url")
	case s.maxAge < 0 || s.maxAge%time.Second != 0 || s.maxAge > maxApprovalMaxAge:
		return invalid("approval_max_age: a positive number of seconds (0 for the default)")
	case slices.Contains(s.scopes, core.ScopeApprovalsDecide) && !s.signed:
		return invalid("scopes: approvals:decide needs signed_approval_decisions on")
	case slices.Contains(s.scopes, core.ScopeApprovalsReadAll) &&
		(!s.signed || !slices.Contains(s.scopes, core.ScopeApprovalsDecide)):
		return invalid("scopes: approvals:read_all needs signed_approval_decisions on and approvals:decide")
	}
	for i, u := range s.redirects {
		if !validRedirect(u) || slices.Contains(s.redirects[:i], u) {
			return invalid("redirect_uris: distinct absolute https URIs without fragment or userinfo")
		}
	}
	for _, g := range s.grants {
		if !slices.Contains(appGrants, g) {
			return invalid("grants: authorization_code, refresh_token or token-exchange (device_code is not open to apps yet)")
		}
	}
	for _, sc := range s.scopes {
		if !slices.Contains(appScopes, sc) {
			return invalid("scopes: " + strings.Join(appScopes, ", ") + " (never http:raw or graphql:raw)")
		}
	}
	if !slices.Contains(s.grants, tokens.GrantAuthorizationCode) {
		return invalid("grants: authorization_code, through which a user connects the app")
	}
	if s.jwks != nil {
		if _, err := tokens.ParseClientJWKS(s.jwks); err != nil {
			return invalid("jwks: public EC P-256 or Ed25519 keys, each with a distinct kid; no symmetric or private keys")
		}
	} else if err := checkJWKSURL(s.jwksURL); err != nil {
		return err
	}
	s.grants, s.scopes = sorted(s.grants), sorted(s.scopes)
	return nil
}

func sorted(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

// fromRow is the spec an app's records hold.
func fromRow(r row) spec {
	s := spec{name: r.App.Name, redirects: slices.Clone(r.App.RedirectUris), grants: slices.Clone(r.Client.Grants),
		scopes: slices.Clone(r.Client.Scopes), level: core.Level(r.Client.MaxLevel), automation: automationOf(r.Client),
		floor: core.Taint(r.Client.MintTaintFloor), status: r.App.Status, signed: r.Client.SignedApprovalDecisions,
		maxAge: maxAgeOf(r.Client), withoutAt: r.Client.WithoutAgentAt}
	if r.Client.WithoutAgentBy != nil {
		s.withoutBy = *r.Client.WithoutAgentBy
	}
	if r.Client.JwksUrl != nil {
		s.jwksURL = *r.Client.JwksUrl
	} else {
		s.jwks = r.Client.Jwks
	}
	return s
}

// fetchCheck fetches a JWKS URL once at registration or change, so a URL that doesn't serve usable keys is refused
// then rather than at the app's first token request.
func (r *Registry) fetchCheck(ctx context.Context, wsp core.WorkspaceID, id core.AppID, u string) (tokens.ClientKeys, error) {
	keys, ok, err := r.keys.get(ctx, cacheKey{wsp: wsp, app: id, url: u}, true)
	if err != nil || !ok {
		return tokens.ClientKeys{}, invalid("jwks_url: no usable key set could be fetched from it")
	}
	return keys, nil
}

// specKeys is the key set a spec registers: its inline JWKS, or fetched, the set fetchCheck got from its URL.
func specKeys(s spec, fetched tokens.ClientKeys) (tokens.ClientKeys, error) {
	if s.jwksURL != "" {
		return fetched, nil
	}
	keys, err := tokens.ParseClientJWKS(s.jwks)
	if err != nil {
		return tokens.ClientKeys{}, invalid("jwks: not a usable key set")
	}
	return keys, nil
}

// actorFields are the audit fields that say who acted and how.
func actorFields(ctx context.Context, p core.Principal, stepUp *core.StepUp, f map[string]any) map[string]any {
	f["actor"] = string(p.ID)
	if viaHost(ctx) {
		f["via"] = "host"
	} else {
		f["via"] = "api"
	}
	if stepUp != nil {
		f["step_up"] = map[string]any{"challenge": stepUp.Assertion.ChallengeID,
			"credential": base64.RawURLEncoding.EncodeToString(stepUp.Assertion.CredentialID)}
	}
	return f
}

// Register implements core.AppRegistry. The API verifies the step-up before calling it (the route is step-up
// only); a host command needs none.
func (r *Registry) Register(ctx context.Context, p core.Principal, reg core.AppRegistration, stepUp *core.StepUp) (core.App, error) {
	if err := admin(ctx, p); err != nil {
		return core.App{}, err
	}
	if !viaHost(ctx) && stepUp == nil {
		return core.App{}, kelso.New(problem.StepUpRequired, "")
	}
	s := spec{name: reg.Name, redirects: slices.Clone(reg.RedirectURIs), jwksURL: reg.JWKSURL,
		grants: slices.Clone(reg.Grants), scopes: slices.Clone(reg.Scopes), level: reg.Level,
		automation: reg.Automation, floor: reg.MintTaintFloor, status: StatusActive,
		signed: reg.SignedApprovalDecisions, maxAge: reg.ApprovalMaxAge}
	if len(reg.JWKS) > 0 {
		s.jwks = slices.Clone(reg.JWKS)
	}
	if s.level == "" {
		s.level = core.LevelStandard
	}
	if slices.Contains(reg.Scopes, core.ScopeAgentsMint) && reg.MintTaintFloor == "" {
		return core.App{}, invalid("mint_taint_floor is required when agents:mint is granted")
	}
	if s.floor == "" {
		s.floor = core.TaintNone
	}
	s.state(reg.WithoutAgent, p.ID, r.now())
	if err := s.check(); err != nil {
		return core.App{}, err
	}
	id := core.AppID(ids.New(ids.PrefixApp))
	var fetched tokens.ClientKeys
	if s.jwksURL != "" {
		var err error
		if fetched, err = r.fetchCheck(ctx, p.Workspace, id, s.jwksURL); err != nil {
			return core.App{}, err
		}
	}
	keys, err := specKeys(s, fetched)
	if err != nil {
		return core.App{}, err
	}
	var logged string
	var out core.App
	err = r.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		now := r.now()
		auto := string(s.automation)
		if err := q.AppInsert(ctx, store.AppInsertParams{WorkspaceID: string(p.Workspace), ID: string(id), Name: s.name,
			ClientID: string(id), RedirectUris: s.redirects, JwksUrl: strOrNil(s.jwksURL), CreatedAt: now}); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if err := q.AppInsertClient(ctx, store.AppInsertClientParams{WorkspaceID: string(p.Workspace), AppID: string(id),
			Jwks: s.jwks, JwksUrl: strOrNil(s.jwksURL), Grants: s.grants, Scopes: s.scopes, MaxLevel: string(s.level),
			Automation: &auto, MintTaintFloor: string(s.floor), ChangedBy: string(p.ID), CreatedAt: now,
			SignedApprovalDecisions: s.signed, ApprovalMaxAge: maxAgeColumn(s.maxAge), WithoutAgentAt: s.withoutAt,
			WithoutAgentBy: strOrNil(s.withoutBy)}); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		a, err := get(ctx, q, p.Workspace, id, lockNone)
		if err != nil {
			return err
		}
		out = a.view()
		if err := r.audit(ctx, q, p.Workspace, core.AuditAdmin, core.EventAppRegistered, actorFields(ctx, p, stepUp, map[string]any{
			"app": string(id), "name": s.name, "automation": string(s.automation), "mint_taint_floor": string(s.floor),
			"scopes": s.scopes, "grants": s.grants, "redirect_uris": s.redirects, "jwks_url": s.jwksURL,
			"signed_approval_decisions": s.signed, "approval_max_age": maxAgeSeconds(s.maxAge), "without_agent": s.withoutAt != nil,
		})); err != nil {
			return err
		}
		logged, err = r.logKeys(ctx, q, p.Workspace, a, s.jwksURL, keys)
		return err
	})
	if err != nil {
		return core.App{}, err
	}
	if s.jwksURL != "" {
		r.keys.setLogged(cacheKey{wsp: p.Workspace, app: id, url: s.jwksURL}, logged)
	}
	return out, nil
}

// maxAgeColumn is approval_max_age as stored: NULL for the default.
func maxAgeColumn(d time.Duration) *int32 {
	if d <= 0 {
		return nil
	}
	v := int32(d / time.Second) // #nosec G115 -- check bounds it by maxApprovalMaxAge
	return &v
}

// maxAgeSeconds is the approval_max_age in force, in seconds, as entries and the API show it.
func maxAgeSeconds(d time.Duration) int64 {
	return int64(core.AppClient{ApprovalMaxAge: d}.MaxAge() / time.Second)
}

func strOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// apply returns the spec after patch. Granting agents:mint without mint_taint_floor in the same patch is refused:
// the admin must look at the floor when the scope arrives. by and now are recorded with a new without_agent.
func apply(old spec, patch core.AppPatch, by core.PrincipalID, now time.Time) (spec, error) {
	s := old
	s.redirects, s.grants, s.scopes = slices.Clone(old.redirects), slices.Clone(old.grants), slices.Clone(old.scopes)
	if patch.Name != nil {
		s.name = *patch.Name
	}
	if patch.RedirectURIs != nil {
		s.redirects = slices.Clone(patch.RedirectURIs)
	}
	switch {
	case len(patch.JWKS) > 0 && patch.JWKSURL != nil && *patch.JWKSURL != "":
		return spec{}, invalid("exactly one of jwks and jwks_url")
	case len(patch.JWKS) > 0:
		s.jwks, s.jwksURL = slices.Clone(patch.JWKS), ""
	case patch.JWKSURL != nil:
		s.jwks, s.jwksURL = nil, *patch.JWKSURL
	}
	if patch.Grants != nil {
		s.grants = slices.Clone(patch.Grants)
	}
	if patch.Scopes != nil {
		s.scopes = slices.Clone(patch.Scopes)
		if slices.Contains(s.scopes, core.ScopeAgentsMint) && !slices.Contains(old.scopes, core.ScopeAgentsMint) &&
			patch.MintTaintFloor == nil {
			return spec{}, invalid("mint_taint_floor is required when agents:mint is granted")
		}
	}
	if patch.Level != nil {
		s.level = *patch.Level
	}
	if patch.Automation != nil {
		s.automation = *patch.Automation
	}
	if patch.MintTaintFloor != nil {
		s.floor = *patch.MintTaintFloor
	}
	if patch.SignedApprovalDecisions != nil {
		s.signed = *patch.SignedApprovalDecisions
	}
	if patch.ApprovalMaxAge != nil {
		s.maxAge = *patch.ApprovalMaxAge
	}
	if patch.WithoutAgent != nil {
		s.state(*patch.WithoutAgent, by, now)
	}
	if patch.Status != nil {
		if *patch.Status != StatusActive && *patch.Status != StatusDisabled {
			return spec{}, invalid("status: active or disabled")
		}
		s.status = *patch.Status
	}
	return s, s.check()
}

// widening lists why new widens old (ADR-0031 §1, 23 Taint): each reason is a code, never a value; and each widening
// item with its value, as the change's step-up shows it: a scope, grant or redirect URI added, the setting turned on.
// What the change also narrows isn't listed: it needs no step-up.
func widening(old, s spec) core.Widening {
	var w core.Widening
	add := func(reason string, lines ...string) {
		w.Widening = true
		if !slices.Contains(w.Reasons, reason) {
			w.Reasons = append(w.Reasons, reason)
		}
		for _, l := range lines {
			w.Lines = append(w.Lines, WideningLine+l)
		}
	}
	if old.automation == core.AutomationAutomated && s.automation == core.AutomationInteractive {
		add("automation: automated to interactive", "automation: automated → interactive")
	}
	if taintBelow(s.floor, old.floor) {
		add("mint_taint_floor lowered", "mint_taint_floor lowered: "+string(old.floor)+" → "+string(s.floor))
	}
	added := func(reason, what string, now, before []string) {
		for _, x := range now {
			if !slices.Contains(before, x) {
				add(reason, what+" added: "+x)
			}
		}
	}
	added("scopes added", "scope", s.scopes, old.scopes)
	added("grants added", "grant", s.grants, old.grants)
	added("redirect_uris added", "redirect URI", s.redirects, old.redirects)
	if !slices.Equal(s.jwks, old.jwks) || s.jwksURL != old.jwksURL {
		if s.jwksURL != "" {
			add("keys changed", "keys changed: now those served at "+s.jwksURL)
		} else {
			add("keys changed", "keys changed: now the jwks this change sets")
		}
	}
	if s.level != old.level && old.level == core.LevelStandard {
		add("level raised", "level raised: "+string(old.level)+" → "+string(s.level))
	}
	if old.status == StatusDisabled && s.status == StatusActive {
		add("re-enabled", "re-enabled: disabled → active")
	}
	if s.signed && !old.signed {
		add("signed_approval_decisions turned on", "signed_approval_decisions turned on")
	}
	if a, b := maxAgeSeconds(old.maxAge), maxAgeSeconds(s.maxAge); b > a {
		add("approval_max_age raised", fmt.Sprintf("approval_max_age raised: %ds → %ds", a, b))
	}
	if s.withoutAt != nil && old.withoutAt == nil {
		add("without_agent turned on", "without_agent turned on: no AI agent or model is behind the app")
	}
	return w
}

// WideningLine starts each line a step-up over an app's change shows for what the change widens (core.Widening.Lines).
const WideningLine = "Widens the app: "

func taintRank(t core.Taint) int {
	return map[core.Taint]int{core.TaintNone: 0, core.TaintBase: 1, core.TaintHigh: 2}[t]
}

func taintBelow(a, b core.Taint) bool { return taintRank(a) < taintRank(b) }

// Changed implements core.AppRegistry.
func (r *Registry) Changed(ctx context.Context, p core.Principal, id core.AppID, patch core.AppPatch) (core.Widening, error) {
	if err := admin(ctx, p); err != nil {
		return core.Widening{}, err
	}
	var w core.Widening
	err := r.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		a, err := get(ctx, q, p.Workspace, id, lockNone)
		if err != nil {
			return err
		}
		old := fromRow(a)
		s, err := apply(old, patch, p.ID, r.now())
		if err != nil {
			return err
		}
		w = widening(old, s)
		return nil
	})
	return w, err
}

// ChangeStepUpDetails is what a passkey signs, beyond the summary, for a change of app id by patch: each item it
// widens, with its value, as core.Widening.Lines names it. The summary lists the new values whole (a scope list, the
// setting); these lines say which of them the change adds. A change that only narrows has none, and needs no step-up.
// The step-up is checked against them again when it is used and when the change applies (Change).
func (r *Registry) ChangeStepUpDetails(ctx context.Context, p core.Principal, id core.AppID, patch core.AppPatch) ([]string, error) {
	w, err := r.Changed(ctx, p, id, patch)
	if err != nil {
		return nil, err
	}
	return w.Lines, nil
}

// Change implements core.AppRegistry. ifMatch, when set, must be the app's current ETag (conflict otherwise). A
// widening needs a step-up the API verified (stepUp non-nil), or a host command; a narrowing needs neither.
// Disabling through a change is Disable's revocation as well.
func (r *Registry) Change(ctx context.Context, p core.Principal, id core.AppID, patch core.AppPatch, ifMatch string, stepUp *core.StepUp) (core.App, error) {
	if err := admin(ctx, p); err != nil {
		return core.App{}, err
	}
	// A new JWKS URL is fetched before the transaction: fetching inside it would hold the row lock on the network.
	// The app must exist and the change be allowed (a new key source is a widening: step-up) before anything is
	// fetched; the transaction checks both again, with the ETag.
	var fetched tokens.ClientKeys
	if patch.JWKSURL != nil && *patch.JWKSURL != "" {
		if err := checkJWKSURL(*patch.JWKSURL); err != nil {
			return core.App{}, err
		}
		w, err := r.Changed(ctx, p, id, patch)
		if err != nil {
			return core.App{}, err
		}
		if w.Widening && stepUp == nil && !viaHost(ctx) {
			return core.App{}, kelso.New(problem.StepUpRequired, strings.Join(w.Reasons, "; "))
		}
		if fetched, err = r.fetchCheck(ctx, p.Workspace, id, *patch.JWKSURL); err != nil {
			return core.App{}, err
		}
	}
	var (
		out      core.App
		disabled bool
		roots    []core.PrincipalID
	)
	err := r.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		a, err := get(ctx, q, p.Workspace, id, lockUpdate)
		if err != nil {
			return err
		}
		if ifMatch != "" && ifMatch != a.etag() {
			return kelso.New(problem.Conflict, "the app changed; fetch it again")
		}
		old := fromRow(a)
		s, err := apply(old, patch, p.ID, r.now())
		if err != nil {
			return err
		}
		w := widening(old, s)
		if w.Widening && stepUp == nil && !viaHost(ctx) {
			return kelso.New(problem.StepUpRequired, strings.Join(w.Reasons, "; "))
		}
		// What the step-up showed the change widen (ChangeStepUpDetails) is still what it widens, under the lock.
		if err := core.ShownMatches(ctx, w.Lines); err != nil {
			return err
		}
		if err := r.write(ctx, q, p, id, s); err != nil {
			return err
		}
		switch {
		case old.status == StatusActive && s.status == StatusDisabled:
			disabled = true
			if roots, err = r.endApp(ctx, q, p.Workspace, id, "app disabled"); err != nil {
				return err
			}
		case s.status == StatusDisabled:
			// Already disabled: the families ended with the first disable, but its watches and subscriptions are
			// ended again, so a retry after a failed cleanup completes it.
			disabled = true
			rs, err := q.AppFamilyRoots(ctx, string(p.Workspace), (*string)(&id))
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			for _, rt := range rs {
				if rt != nil {
					roots = append(roots, core.PrincipalID(*rt))
				}
			}
		}
		if a, err = get(ctx, q, p.Workspace, id, lockNone); err != nil {
			return err
		}
		out = a.view()
		f := map[string]any{"app": string(id), "automation": string(s.automation), "mint_taint_floor": string(s.floor),
			"status": s.status, "scopes": s.scopes, "grants": s.grants, "redirect_uris": s.redirects, "jwks_url": s.jwksURL,
			"signed_approval_decisions": s.signed, "approval_max_age": maxAgeSeconds(s.maxAge),
			"without_agent": s.withoutAt != nil, "changes": changes(old, s)}
		if w.Widening {
			f["widening"] = w.Reasons
		}
		if err := r.audit(ctx, q, p.Workspace, core.AuditAdmin, core.EventAppChanged, actorFields(ctx, p, stepUp, f)); err != nil {
			return err
		}
		// Keys the change set: inline, or fetched from a URL it named. A URL it kept is logged at its next fetch.
		if s.jwksURL == "" || fetched.Len() > 0 {
			keys, err := specKeys(s, fetched)
			if err != nil {
				return err
			}
			_, err = r.logKeys(ctx, q, p.Workspace, a, s.jwksURL, keys)
			return err
		}
		return nil
	})
	if err != nil {
		return core.App{}, err
	}
	r.keys.forget(p.Workspace, id)
	if disabled {
		if err := r.endChains(ctx, p.Workspace, id, roots, core.PauseRevoked); err != nil {
			return core.App{}, err
		}
	}
	return out, nil
}

// changes names the fields a change touched.
func changes(old, s spec) []string {
	var out []string
	add := func(changed bool, name string) {
		if changed {
			out = append(out, name)
		}
	}
	add(old.name != s.name, "name")
	add(!slices.Equal(old.redirects, s.redirects), "redirect_uris")
	add(!slices.Equal(old.jwks, s.jwks) || old.jwksURL != s.jwksURL, "keys")
	add(!slices.Equal(old.grants, s.grants), "grants")
	add(!slices.Equal(old.scopes, s.scopes), "scopes")
	add(old.level != s.level, "level")
	add(old.automation != s.automation, "automation")
	add(old.floor != s.floor, "mint_taint_floor")
	add(old.status != s.status, "status")
	add(old.signed != s.signed, "signed_approval_decisions")
	add(maxAgeSeconds(old.maxAge) != maxAgeSeconds(s.maxAge), "approval_max_age")
	add((old.withoutAt != nil) != (s.withoutAt != nil), "without_agent")
	return out
}

// write stores a spec over an app's records; changed_by becomes p.
func (r *Registry) write(ctx context.Context, q *store.Queries, p core.Principal, id core.AppID, s spec) error {
	auto := string(s.automation)
	if err := q.AppUpdate(ctx, store.AppUpdateParams{WorkspaceID: string(p.Workspace), ID: string(id), Name: s.name,
		RedirectUris: s.redirects, JwksUrl: strOrNil(s.jwksURL), Status: s.status}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if err := q.AppUpdateClient(ctx, store.AppUpdateClientParams{WorkspaceID: string(p.Workspace), AppID: string(id),
		Jwks: s.jwks, JwksUrl: strOrNil(s.jwksURL), Grants: s.grants, Scopes: s.scopes, MaxLevel: string(s.level),
		Automation: &auto, MintTaintFloor: string(s.floor), ChangedBy: string(p.ID), UpdatedAt: r.now(),
		SignedApprovalDecisions: s.signed, ApprovalMaxAge: maxAgeColumn(s.maxAge), WithoutAgentAt: s.withoutAt,
		WithoutAgentBy: strOrNil(s.withoutBy)}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

// Disable implements core.AppRegistry: the app's status becomes disabled, every consent to it goes, every family
// issued to it ends (with the agents it minted), and its subscriptions are deleted with their keys and watches. The families end in the commit; the watches and subscriptions after it, through ports that keep their own
// state. A disable of a disabled app repeats that second step, so after a failure (internal) the caller retries.
func (r *Registry) Disable(ctx context.Context, p core.Principal, id core.AppID) error {
	st := StatusDisabled
	_, err := r.Change(ctx, p, id, core.AppPatch{Status: &st}, "", nil)
	return err
}

// CleansChains says whether the registry ends an app's watches and subscriptions when it revokes or disables:
// false when it was built without those ports (a host command, or a build without the event pipeline).
func (r *Registry) CleansChains() bool { return r.cfg.Watches != nil && r.cfg.Subscriptions != nil }

// Get implements core.AppRegistry.
func (r *Registry) Get(ctx context.Context, p core.Principal, id core.AppID) (core.App, error) {
	if err := admin(ctx, p); err != nil {
		return core.App{}, err
	}
	var out core.App
	err := r.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		a, err := get(ctx, q, p.Workspace, id, lockNone)
		out = a.view()
		return err
	})
	return out, err
}

// List implements core.AppRegistry: apps in id order; the cursor is opaque.
func (r *Registry) List(ctx context.Context, p core.Principal, limit int, cursor string) (core.AppPage, error) {
	if err := admin(ctx, p); err != nil {
		return core.AppPage{}, err
	}
	switch {
	case limit <= 0:
		limit = defaultPage
	case limit > maxPage:
		limit = maxPage
	}
	after := ""
	if cursor != "" {
		b, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil || ids.Check(ids.PrefixApp, string(b)) != nil {
			return core.AppPage{}, kelso.New(problem.CursorInvalid, "")
		}
		after = string(b)
	}
	var out core.AppPage
	err := r.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		rows, err := q.AppList(ctx, string(p.Workspace), after, int32(limit+1)) // #nosec G115 -- limit ≤ maxPage
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		out.Complete = len(rows) <= limit
		if !out.Complete {
			rows = rows[:limit]
		}
		out.Items = make([]core.App, len(rows))
		for i, g := range rows {
			out.Items[i] = row{App: g.App, Client: g.OauthClient}.view()
		}
		if !out.Complete {
			out.Next = base64.RawURLEncoding.EncodeToString([]byte(rows[len(rows)-1].App.ID))
		}
		return nil
	})
	return out, err
}
