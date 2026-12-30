package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
)

// Client authentications at the token endpoint.
const (
	ClientSecretBasic = "client_secret_basic"
	PrivateKeyJWT     = "private_key_jwt"
)

// Settings are a provider's settings (identity_providers.settings).
type Settings struct {
	ACRValues []string `json:"acr_values,omitempty"` // requested
	// ExtraScopes are scopes the authorization request asks for beside openid (and offline_access), on sign-in, link
	// and confirmation alike: a provider that serves several organisations may take one to pick the organisation's
	// login page, branding and identity providers.
	ExtraScopes         []string `json:"extra_scopes,omitempty"`
	ACRAny              []string `json:"acr_any,omitempty"` // accepted
	AMRAny              []string `json:"amr_any,omitempty"` // accepted
	SkewS               int      `json:"skew_s"`
	AllowPrivateNetwork bool     `json:"allow_private_network,omitempty"`
	SigninPromptLogin   bool     `json:"signin_prompt_login,omitempty"`
	RecheckIntervalS    int      `json:"recheck_interval_s"`
	// ReauthIntervalS is how long a token family or web session of a linked user lasts without a provider refresh
	// token before it needs a fresh upstream sign-in (ADR-0026 §6, default 7 days).
	ReauthIntervalS int  `json:"reauth_interval_s"`
	OfflineAccess   bool `json:"offline_access,omitempty"`
	// ClientJWK is the public half of the private_key_jwt client key, for the admin to register at the provider.
	ClientJWK json.RawMessage `json:"client_jwk,omitempty"`
	// EventsJWT accepts deprovisioning events that are Security Event Tokens signed by a key of the provider's JWKS
	// (ADR-0027 §8).
	EventsJWT bool `json:"events_jwt,omitempty"`
	// EventsSubjectPtr is the RFC 6901 JSON pointer to the subject in a deprovisioning event; empty means
	// DefaultEventsSubject (EventsSubject).
	EventsSubjectPtr string `json:"events_subject,omitempty"`
	// EventsTypePtr is the JSON pointer to a JSON event's type, for the audit; empty means DefaultEventsType
	// (EventsType).
	EventsTypePtr string `json:"events_type,omitempty"`
}

// Skew returns the allowed clock skew.
func (s Settings) Skew() time.Duration { return time.Duration(s.SkewS) * time.Second }

// RecheckInterval returns how often the backstop asks the provider.
func (s Settings) RecheckInterval() time.Duration {
	return time.Duration(s.RecheckIntervalS) * time.Second
}

// ReauthInterval returns how long a linked user without a refresh token goes without a fresh sign-in.
func (s Settings) ReauthInterval() time.Duration {
	return time.Duration(s.ReauthIntervalS) * time.Second
}

// Warnings are what an admin should know the cost of (shown, never refused): a client secret not set yet, intervals
// below ShortInterval, and what the change that returned p did to existing links.
func (p Provider) Warnings() []string {
	w := slices.Clone(p.changed)
	if !p.SecretSet {
		w = append(w, "the client secret isn't set: sign-in through this provider answers provider_secret_missing "+
			"until a step-up change sets client_secret")
	}
	if p.Settings.RecheckInterval() < ShortInterval {
		w = append(w, "recheck_interval_seconds is under an hour: each linked user costs a refresh at the provider "+
			"that often (rate limits), and with refresh-token rotation several gateways asking may look like reuse")
	}
	if p.Settings.ReauthInterval() < ShortInterval {
		w = append(w, "reauth_interval_seconds is under an hour: without a refresh token, sessions and CLI tokens "+
			"need a sign-in at the provider that often")
	}
	return w
}

// changeWarnings are what a change from cur to next silently does to existing links: a new client at the same issuer
// keeps them, which is right for public subjects, but a provider with pairwise subjects names everyone anew, so no
// link matches until each is linked again.
func changeWarnings(cur, next Provider) []string {
	if cur.ID != "" && cur.Issuer == next.Issuer && cur.ClientID != next.ClientID {
		return []string{"client_id changed at the same issuer: links are kept, but a provider with pairwise subjects " +
			"gives every user a new subject, so they must link again"}
	}
	return nil
}

// Provider is a workspace's identity provider as the relying party uses it. The client secret or key stays sealed
// in sealed until a token request opens it.
type Provider struct {
	ID          core.IdentityProviderID
	DisplayName string
	Issuer      string
	ClientID    string
	ClientAuth  string
	Hosts       []string
	Settings    Settings
	SecretSet   bool
	// EventsSecretSet: the shared secret of signed deprovisioning events is set (write-only).
	EventsSecretSet bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
	sealed          sealed
	eventsSecret    sealed
	changed         []string // what the change that returned it did to existing links (changeWarnings)
}

// ETag is the provider's version for If-Match: its last change.
func (p Provider) ETag() string { return `"` + strconv.FormatInt(p.UpdatedAt.UnixMicro(), 10) + `"` }

func providerOf(r store.IdentityProvider) (Provider, error) {
	p := Provider{ID: core.IdentityProviderID(r.ID), DisplayName: r.DisplayName, Issuer: r.Issuer, ClientID: r.ClientID,
		ClientAuth: r.ClientAuth, Hosts: slices.Clone(r.AllowedHosts), SecretSet: r.SecretEnc != nil,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	if err := json.Unmarshal(r.Settings, &p.Settings); err != nil {
		return Provider{}, internal("provider settings", err)
	}
	if r.SecretEnc != nil && r.SecretKref != nil {
		p.sealed = sealed{enc: r.SecretEnc, w: keys.Wrapped{DEK: r.SecretWdek, KeyRef: *r.SecretKref}}
	}
	p.eventsSecret, p.EventsSecretSet = eventsSecretOf(r)
	return p, nil
}

// provider loads the workspace's provider id; not_found when it has none by that id.
func (s *Service) provider(ctx context.Context, id core.IdentityProviderID) (Provider, error) {
	if ids.Check(ids.PrefixIdentityProvider, string(id)) != nil {
		return Provider{}, kelso.New(problem.NotFound, "identity provider")
	}
	var p Provider
	err := s.tx(ctx, func(q *store.Queries) error {
		r, err := q.UpstreamProviderGet(ctx, s.wsp(), string(id))
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "identity provider")
		}
		if err != nil {
			return internal("get provider", err)
		}
		p, err = providerOf(r)
		return err
	})
	return p, err
}

// Provider returns the workspace's provider id.
func (s *Service) Provider(ctx context.Context, id core.IdentityProviderID) (Provider, error) {
	return s.provider(ctx, id)
}

// Providers lists the workspace's providers (at most one).
func (s *Service) Providers(ctx context.Context) ([]Provider, error) {
	var out []Provider
	err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.UpstreamProviderList(ctx, s.wsp())
		if err != nil {
			return internal("list providers", err)
		}
		for _, r := range rows {
			p, err := providerOf(r)
			if err != nil {
				return err
			}
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

// only returns the workspace's one provider, or the one named; a workspace without a provider has no upstream
// sign-in (not_found).
func (s *Service) only(ctx context.Context, id core.IdentityProviderID) (Provider, error) {
	if id != "" {
		return s.provider(ctx, id)
	}
	ps, err := s.Providers(ctx)
	if err != nil {
		return Provider{}, err
	}
	switch len(ps) {
	case 0:
		return Provider{}, kelso.New(problem.NotFound, "the workspace has no identity provider")
	case 1:
		return ps[0], nil
	}
	return Provider{}, kelso.New(problem.InvalidInput, "idp is required: the workspace has several providers")
}

// ProviderInput is a provider as an admin or the host command gives it. Nil fields keep the current value on a
// change (and take the default on creation).
type ProviderInput struct {
	DisplayName  *string
	Issuer       string
	ClientID     string
	ClientAuth   string
	ClientSecret *string // write-only
	// ClientKey is a private_key_jwt key the admin imports (PEM, write-only) instead of the one kelso makes: some
	// providers take only keys they generate. ClientKeyID is the kid its assertions name (default: the provider id).
	ClientKey           *string
	ClientKeyID         *string
	ACRValues           *[]string
	ExtraScopes         *[]string
	ACRAny              *[]string
	AMRAny              *[]string
	SkewSeconds         *int
	AllowPrivateNetwork *bool
	SigninPromptLogin   *bool
	RecheckSeconds      *int
	ReauthSeconds       *int
	OfflineAccess       *bool
	// EventsSecret is the shared secret of the provider's signed deprovisioning events (write-only; "" removes it),
	// EventsJWT accepts Security Event Tokens signed by the provider's keys, EventsSubject is the JSON pointer to the
	// subject in an event and EventsType the one to a JSON event's type ("" for their defaults) (ADR-0027 §8).
	EventsSecret  *string
	EventsJWT     *bool
	EventsSubject *string
	EventsType    *string
	// AcceptHosts is the new host list of a changed discovery document, accepted as a widening. On creation (the
	// host's path) it binds the provider to the hosts the operator confirmed: a document naming others is refused.
	AcceptHosts []string
}

// ChangeOptions say who changes a provider and how.
type ChangeOptions struct {
	By core.UserID
	// StepUp: the change came with a verified step-up (a widening needs one).
	StepUp bool
	// Host: the change is the host command's (kelso-gateway admin upstream set): host access is the root of trust,
	// so issuer and client may change whatever the confirmation method.
	Host bool
	// IfMatch is the provider's ETag the caller saw; empty skips the check (the host command).
	IfMatch string
	// Principal is the API's caller, who asks a second owner or admin for a weakening (heldWeakening).
	Principal core.Principal
}

func cleanList(l *[]string, what string) ([]string, error) {
	if l == nil {
		return nil, nil
	}
	var out []string
	for _, v := range *l {
		if !printable(v, 1, 256) {
			return nil, kelso.New(problem.InvalidInput, what)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

// cleanScopes validates extra scopes: each an RFC 6749 §3.3 scope token (printable ASCII without space, '"' and
// '\'), at most 256 characters, and neither openid nor offline_access, which kelso asks for itself (offline_access by
// its own setting). Duplicates are dropped.
func cleanScopes(l []string) ([]string, error) {
	out := []string{}
	for _, v := range l {
		ok := v != "" && len(v) <= 256 && v != "openid" && v != "offline_access"
		for i := 0; ok && i < len(v); i++ {
			ok = v[i] > 0x20 && v[i] < 0x7f && v[i] != '"' && v[i] != '\\'
		}
		if !ok {
			return nil, kelso.New(problem.InvalidInput,
				"extra_scopes: each a scope token (no spaces), other than openid and offline_access")
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// printable reports valid UTF-8 of lo..hi characters without control or format characters.
func printable(s string, lo, hi int) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n < lo || n > hi {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// apply applies in to cur (a zero Provider on creation) and validates the result.
func apply(cur Provider, in ProviderInput) (Provider, error) {
	p := cur
	p.Settings.ClientJWK = slices.Clone(cur.Settings.ClientJWK)
	if in.DisplayName != nil {
		p.DisplayName = strings.TrimSpace(*in.DisplayName)
	}
	p.Issuer, p.ClientID, p.ClientAuth = in.Issuer, in.ClientID, in.ClientAuth
	if _, err := issuerHost(p.Issuer); err != nil || len(p.Issuer) > 2048 {
		return Provider{}, kelso.New(problem.InvalidInput, "issuer must be an https URL without query or fragment")
	}
	if !printable(p.ClientID, 1, 512) {
		return Provider{}, kelso.New(problem.InvalidInput, "client_id")
	}
	if p.ClientAuth != ClientSecretBasic && p.ClientAuth != PrivateKeyJWT {
		return Provider{}, kelso.New(problem.InvalidInput, "client_auth must be client_secret_basic or private_key_jwt")
	}
	if p.DisplayName == "" {
		p.DisplayName = p.Issuer
		if h, err := issuerHost(p.Issuer); err == nil {
			p.DisplayName = h
		}
	}
	if !printable(p.DisplayName, 1, 64) {
		return Provider{}, kelso.New(problem.InvalidInput, "display_name")
	}
	var err error
	if in.ACRValues != nil {
		if p.Settings.ACRValues, err = cleanList(in.ACRValues, "acr_values"); err != nil {
			return Provider{}, err
		}
	}
	if in.ExtraScopes != nil {
		if p.Settings.ExtraScopes, err = cleanScopes(*in.ExtraScopes); err != nil {
			return Provider{}, err
		}
	}
	if in.ACRAny != nil {
		if p.Settings.ACRAny, err = cleanList(in.ACRAny, "acr_any"); err != nil {
			return Provider{}, err
		}
	}
	if in.AMRAny != nil {
		if p.Settings.AMRAny, err = cleanList(in.AMRAny, "amr_any"); err != nil {
			return Provider{}, err
		}
	}
	if in.SkewSeconds != nil {
		p.Settings.SkewS = *in.SkewSeconds
	} else if cur.ID == "" {
		p.Settings.SkewS = int(DefaultSkew / time.Second)
	}
	if p.Settings.SkewS < 0 || time.Duration(p.Settings.SkewS)*time.Second > MaxSkew {
		return Provider{}, kelso.New(problem.InvalidInput, "skew_seconds must be 0 to 120")
	}
	if in.RecheckSeconds != nil {
		p.Settings.RecheckIntervalS = *in.RecheckSeconds
	} else if cur.ID == "" {
		p.Settings.RecheckIntervalS = int(DefaultRecheckInterval / time.Second)
	}
	if p.Settings.RecheckIntervalS <= 0 {
		return Provider{}, kelso.New(problem.InvalidInput, "recheck_interval_seconds must be positive")
	}
	if in.ReauthSeconds != nil {
		p.Settings.ReauthIntervalS = *in.ReauthSeconds
	} else if cur.ID == "" {
		p.Settings.ReauthIntervalS = int(DefaultReauthInterval / time.Second)
	}
	if p.Settings.ReauthIntervalS <= 0 {
		return Provider{}, kelso.New(problem.InvalidInput, "reauth_interval_seconds must be positive")
	}
	if in.AllowPrivateNetwork != nil {
		p.Settings.AllowPrivateNetwork = *in.AllowPrivateNetwork
	}
	if in.SigninPromptLogin != nil {
		p.Settings.SigninPromptLogin = *in.SigninPromptLogin
	}
	if in.OfflineAccess != nil {
		p.Settings.OfflineAccess = *in.OfflineAccess
	}
	if in.EventsJWT != nil {
		p.Settings.EventsJWT = *in.EventsJWT
	}
	if in.EventsSubject != nil {
		if *in.EventsSubject != "" && !validPointer(*in.EventsSubject) {
			return Provider{}, kelso.New(problem.InvalidInput, "events_subject is a JSON pointer, such as /sub")
		}
		p.Settings.EventsSubjectPtr = *in.EventsSubject
		if p.Settings.EventsSubjectPtr == DefaultEventsSubject {
			p.Settings.EventsSubjectPtr = ""
		}
	}
	if in.EventsType != nil {
		if *in.EventsType != "" && !validPointer(*in.EventsType) {
			return Provider{}, kelso.New(problem.InvalidInput, "events_type is a JSON pointer, such as /type")
		}
		p.Settings.EventsTypePtr = *in.EventsType
		if p.Settings.EventsTypePtr == DefaultEventsType {
			p.Settings.EventsTypePtr = ""
		}
	}
	if in.EventsSecret != nil && *in.EventsSecret != "" && !printable(*in.EventsSecret, 16, 1024) {
		return Provider{}, kelso.New(problem.InvalidInput, "events_secret is 16 to 1024 characters")
	}
	if in.ClientSecret != nil && (p.ClientAuth != ClientSecretBasic || !printable(*in.ClientSecret, 1, 1024)) {
		return Provider{}, kelso.New(problem.InvalidInput, "client_secret is for client_secret_basic, 1 to 1024 characters")
	}
	if in.ClientKey != nil && (p.ClientAuth != PrivateKeyJWT || len(*in.ClientKey) > maxClientKeyBytes) {
		return Provider{}, kelso.New(problem.InvalidInput, "client_key is a PEM private key for private_key_jwt")
	}
	if in.ClientKeyID != nil && (in.ClientKey == nil || !printable(*in.ClientKeyID, 1, 256)) {
		return Provider{}, kelso.New(problem.InvalidInput, "client_key_id goes with client_key, 1 to 256 characters")
	}
	return p, nil
}

// acceptsMore reports whether an accepted-values list next accepts a value cur doesn't: an empty list accepts
// anything, so emptying a list widens and starting one narrows.
func acceptsMore(cur, next []string) bool {
	return len(cur) != 0 && (len(next) == 0 || !subset(next, cur))
}

// widens reports why a change to cur widens who or what can sign in (ADR-0027 §4): a new issuer, client or client
// authentication, a weaker claim requirement, private addresses allowed, a larger skew, prompt=login off, longer
// intervals, other extra scopes, or new hosts. An empty list is a narrowing (or nothing).
func widens(cur, next Provider, hostsAdded bool) []string {
	var why []string
	add := func(c bool, s string) {
		if c {
			why = append(why, s)
		}
	}
	add(next.Issuer != cur.Issuer, "issuer")
	// A scope can pick whom the provider signs in (an organisation): kelso can't tell a narrower one.
	add(!slices.Equal(sortedCopy(cur.Settings.ExtraScopes), sortedCopy(next.Settings.ExtraScopes)), "extra_scopes")
	add(next.ClientID != cur.ClientID, "client_id")
	add(next.ClientAuth != cur.ClientAuth, "client_auth")
	add(acceptsMore(cur.Settings.ACRAny, next.Settings.ACRAny), "acr_any")
	add(acceptsMore(cur.Settings.AMRAny, next.Settings.AMRAny), "amr_any")
	add(next.Settings.AllowPrivateNetwork && !cur.Settings.AllowPrivateNetwork, "allow_private_network")
	add(next.Settings.SkewS > cur.Settings.SkewS, "skew_seconds")
	add(cur.Settings.SigninPromptLogin && !next.Settings.SigninPromptLogin, "signin_prompt_login")
	add(next.Settings.RecheckIntervalS > cur.Settings.RecheckIntervalS, "recheck_interval_seconds")
	add(next.Settings.ReauthIntervalS > cur.Settings.ReauthIntervalS, "reauth_interval_seconds")
	add(hostsAdded, "accept_hosts")
	return why
}

func sortedCopy(l []string) []string {
	c := slices.Clone(l)
	slices.Sort(c)
	return c
}

// sealed is a secret sealed under the workspace data key.
type sealed struct {
	enc []byte
	w   keys.Wrapped
}

func secretAAD(wsp core.WorkspaceID, idp core.IdentityProviderID) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "identity_providers", string(idp), "secret", "1")
}

func (s *Service) seal(ctx context.Context, aad, pt []byte) (sealed, error) {
	dek, w, err := s.cfg.Keys.NewDEK(ctx, s.cfg.Workspace, aad)
	if err != nil {
		return sealed{}, internal("new data key", err)
	}
	defer clear(dek)
	ct, err := aead.SealWithKey(dek, pt, aad)
	if err != nil {
		return sealed{}, internal("seal", err)
	}
	return sealed{enc: ct, w: w}, nil
}

func (s *Service) open(ctx context.Context, aad []byte, sl sealed) ([]byte, error) {
	if len(sl.enc) == 0 || len(sl.w.DEK) == 0 || sl.w.KeyRef == "" {
		return nil, internal("open", errors.New("nothing sealed"))
	}
	dek, err := s.cfg.Keys.OpenDEK(ctx, s.cfg.Workspace, sl.w, aad)
	if err != nil {
		return nil, internal("open data key", err)
	}
	defer clear(dek)
	pt, err := aead.OpenWithKey(dek, sl.enc, aad)
	if err != nil {
		return nil, internal("open", err)
	}
	return pt, nil
}

func settingsJSON(st Settings) (json.RawMessage, error) {
	b, err := json.Marshal(st)
	if err != nil {
		return nil, internal("settings", err)
	}
	return b, nil
}

func secretColumns(sl *sealed) ([]byte, []byte, *string) {
	if sl == nil {
		return nil, nil, nil
	}
	kref := sl.w.KeyRef
	return sl.enc, sl.w.DEK, &kref
}

// Create adds the workspace's provider: it fetches and validates the discovery document and pins its hosts. A workspace
// holds at most one provider: a second answers conflict. The client secret (client_secret_basic) is sealed under the
// workspace key; for private_key_jwt a client key is made and its public JWK returned. settings.idp_changed records it.
// Through the API the addition is held for a second owner or admin (holdChange; host_only with one): removing a
// provider and adding a weaker one would otherwise make the changes Update holds.
func (s *Service) Create(ctx context.Context, in ProviderInput, o ChangeOptions) (Provider, error) {
	if !o.StepUp && !o.Host {
		return Provider{}, kelso.New(problem.StepUpRequired, "adding an identity provider needs a step-up")
	}
	p, err := apply(Provider{}, in)
	if err != nil {
		return Provider{}, err
	}
	if existing, err := s.Providers(ctx); err != nil {
		return Provider{}, err
	} else if len(existing) > 0 {
		return Provider{}, kelso.New(problem.Conflict, "the workspace already has an identity provider")
	}
	doc, err := s.fetchDiscovery(ctx, p.Issuer, p.Settings.AllowPrivateNetwork)
	if err != nil {
		return Provider{}, err
	}
	if len(in.AcceptHosts) > 0 && !sameSet(in.AcceptHosts, doc.Hosts) {
		// The hosts an operator confirmed (a preview) are not the document's now: nothing is added.
		return Provider{}, kelso.New(problem.InvalidInput, "accept_hosts must list the discovery document's hosts: "+strings.Join(doc.Hosts, ", "))
	}
	p.Hosts = doc.Hosts
	if !o.Host {
		// Removing a provider and adding a weaker one is the change Update holds (ADR-0027 §4).
		return Provider{}, s.holdChange(ctx, heldCreate, Provider{}, p, in, nil, doc, o)
	}
	if p.ClientAuth == ClientSecretBasic && in.ClientSecret == nil {
		return Provider{}, kelso.New(problem.InvalidInput, "client_secret is required for client_secret_basic")
	}
	p.ID = core.IdentityProviderID(ids.New(ids.PrefixIdentityProvider))
	sl, err := s.sealCredential(ctx, &p, in, doc)
	if err != nil {
		return Provider{}, err
	}
	settings, err := settingsJSON(p.Settings)
	if err != nil {
		return Provider{}, err
	}
	now := s.now()
	enc, wdek, kref := secretColumns(sl)
	err = s.tx(ctx, func(q *store.Queries) error {
		if n, err := q.UpstreamProviderList(ctx, s.wsp()); err != nil {
			return internal("list providers", err)
		} else if len(n) > 0 {
			return kelso.New(problem.Conflict, "the workspace already has an identity provider")
		}
		r, err := q.UpstreamProviderInsert(ctx, store.UpstreamProviderInsertParams{
			WorkspaceID: s.wsp(), ID: string(p.ID), DisplayName: p.DisplayName, Issuer: p.Issuer, ClientID: p.ClientID,
			ClientAuth: p.ClientAuth, SecretEnc: enc, SecretWdek: wdek, SecretKref: kref, AllowedHosts: p.Hosts,
			Settings: settings, CreatedBy: string(o.By), Now: now,
		})
		if store.IsUniqueViolation(err) {
			return kelso.New(problem.Conflict, "a provider with this issuer exists")
		}
		if err != nil {
			return internal("insert provider", err)
		}
		if in.EventsSecret != nil {
			if err := s.setEventsSecret(ctx, q, p.ID, *in.EventsSecret); err != nil {
				return err
			}
			if r, err = q.UpstreamProviderGet(ctx, s.wsp(), string(p.ID)); err != nil {
				return internal("get provider", err)
			}
		}
		if p, err = providerOf(r); err != nil {
			return err
		}
		return s.audit(ctx, q, core.AuditAdmin, audit.EventSettingsIdPChanged, s.idpFields(p, o, "added", nil))
	})
	if err != nil {
		return Provider{}, err
	}
	s.forget(p.ID)
	return p, nil
}

// setEventsSecret seals and sets the provider's events secret in q's transaction; "" removes it.
func (s *Service) setEventsSecret(ctx context.Context, q *store.Queries, id core.IdentityProviderID, secret string) error {
	var sl *sealed
	if secret != "" {
		var err error
		if sl, err = s.sealEventsSecret(store.Join(ctx, q), id, secret); err != nil {
			return err
		}
	}
	enc, wdek, kref := secretColumns(sl)
	if _, err := q.UpstreamProviderSetEventsSecret(ctx, store.UpstreamProviderSetEventsSecretParams{Enc: enc, Wdek: wdek,
		Kref: kref, WorkspaceID: s.wsp(), ID: string(id)}); err != nil {
		return internal("set events secret", err)
	}
	return nil
}

// sealCredential seals the client secret, or the private_key_jwt key: the one the admin imports, or one kelso makes
// of a type the provider takes (doc) when the provider has none yet; nil when nothing changes.
func (s *Service) sealCredential(ctx context.Context, p *Provider, in ProviderInput, doc Discovery) (*sealed, error) {
	var der []byte
	var err error
	switch {
	case p.ClientAuth == ClientSecretBasic && in.ClientSecret != nil:
		p.Settings.ClientJWK = nil
		sl, err := s.seal(ctx, secretAAD(s.cfg.Workspace, p.ID), []byte(*in.ClientSecret))
		return &sl, err
	case p.ClientAuth == PrivateKeyJWT && in.ClientKey != nil:
		kid := string(p.ID)
		if in.ClientKeyID != nil {
			kid = *in.ClientKeyID
		}
		if der, p.Settings.ClientJWK, err = importClientKey(*in.ClientKey, kid, doc.TokenAuthAlgs); err != nil {
			return nil, err
		}
	case p.ClientAuth == PrivateKeyJWT && (len(p.Settings.ClientJWK) == 0 || !p.SecretSet):
		alg, err := clientKeyAlg(doc.TokenAuthAlgs)
		if err != nil {
			return nil, err
		}
		if der, p.Settings.ClientJWK, err = newClientKey(alg, string(p.ID)); err != nil {
			return nil, internal("client key", err)
		}
	default:
		return nil, nil
	}
	defer clear(der)
	sl, err := s.seal(ctx, secretAAD(s.cfg.Workspace, p.ID), der)
	return &sl, err
}

func (s *Service) idpFields(p Provider, o ChangeOptions, change string, why []string) map[string]any {
	f := map[string]any{"idp": string(p.ID), "iss": p.Issuer, "client_id": p.ClientID, "client_auth": p.ClientAuth,
		"hosts": p.Hosts, "change": change, "via": "api"}
	if o.Host {
		f["via"] = "host"
	}
	if o.By != "" {
		f["user"] = string(o.By)
	}
	if len(why) > 0 {
		f["widening"] = why
	}
	return f
}

// Update changes a provider. The discovery document is fetched again: a host it names outside the pinned list is
// refused (upstream_hosts_changed, logged) unless AcceptHosts lists the document's hosts exactly, which pins them.
// Issuer and client are host-only while confirmations may be made at the provider (upstream or per_person;
// host_only). A new issuer removes every link (it is a new root of trust, ADR-0026). A widening needs a step-up, and
// one that weakens what the provider must prove, or names a new issuer or client, is held for a second owner or admin
// (holdChange, core.HeldError).
func (s *Service) Update(ctx context.Context, id core.IdentityProviderID, in ProviderInput, o ChangeOptions) (Provider, error) {
	cur, err := s.provider(ctx, id)
	if err != nil {
		return Provider{}, err
	}
	if o.IfMatch != "" && o.IfMatch != cur.ETag() {
		return Provider{}, kelso.New(problem.Conflict, "the provider changed; reload it")
	}
	next, err := apply(cur, in)
	if err != nil {
		return Provider{}, err
	}
	newIssuer := next.Issuer != cur.Issuer
	if (newIssuer || next.ClientID != cur.ClientID || next.ClientAuth != cur.ClientAuth) && !o.Host {
		m, err := s.cfg.Confirmer.Method(ctx, s.cfg.Workspace)
		if err != nil {
			return Provider{}, err
		}
		if m != core.ConfirmPasskey {
			return Provider{}, kelso.New(problem.HostOnly,
				"issuer and client change only with kelso-gateway admin upstream set while confirmations use the provider")
		}
	}
	doc, err := s.fetchDiscovery(ctx, next.Issuer, next.Settings.AllowPrivateNetwork)
	if err != nil {
		return Provider{}, err
	}
	hostsAdded := !subset(doc.Hosts, cur.Hosts)
	accepted := false
	switch {
	case newIssuer:
		next.Hosts = doc.Hosts // a new provider in all but its id: its hosts are pinned as on creation
	case !hostsAdded:
		next.Hosts = doc.Hosts // a narrower list (or the same)
	case sameSet(in.AcceptHosts, doc.Hosts):
		next.Hosts, accepted = doc.Hosts, true
	default:
		s.logHostsChanged(ctx, cur, doc.Hosts)
		return Provider{}, kelso.New(problem.UpstreamHostsChanged,
			"the discovery document names hosts that aren't pinned; accept them with accept_hosts: "+strings.Join(doc.Hosts, ", "))
	}
	if len(in.AcceptHosts) > 0 && !accepted && !sameSet(in.AcceptHosts, next.Hosts) {
		return Provider{}, kelso.New(problem.InvalidInput, "accept_hosts must list the discovery document's hosts: "+strings.Join(doc.Hosts, ", "))
	}
	why := widens(cur, next, hostsAdded && !newIssuer)
	if in.ClientSecret != nil {
		why = append(why, "client_secret")
	}
	if in.ClientKey != nil {
		why = append(why, "client_key")
	}
	// Whoever holds the events secret, or the provider's keys once JWS events are on, can end people's sessions.
	if in.EventsSecret != nil && *in.EventsSecret != "" {
		why = append(why, "events_secret")
	}
	if next.Settings.EventsJWT && !cur.Settings.EventsJWT {
		why = append(why, "events_jwt")
	}
	// Where the subject is read picks whom an event ends.
	if next.Settings.EventsSubject() != cur.Settings.EventsSubject() {
		why = append(why, "events_subject")
	}
	if len(why) > 0 && !o.StepUp && !o.Host {
		return Provider{}, kelso.New(problem.StepUpRequired, "this change widens sign-in: "+strings.Join(why, ", "))
	}
	if len(heldOf(why)) > 0 && !o.Host {
		if newIssuer {
			// Refused now rather than once approved: through the API, never anyone's last way in.
			if _, err := s.refuseStranding(ctx, id, "the provider's issuer"); err != nil {
				return Provider{}, err
			}
		}
		return Provider{}, s.holdChange(ctx, heldUpdate, cur, next, in, why, doc, o)
	}
	if next.ClientAuth != cur.ClientAuth {
		next.SecretSet = false
	}
	sl, err := s.sealCredential(ctx, &next, in, doc)
	if err != nil {
		return Provider{}, err
	}
	if next.ClientAuth == ClientSecretBasic && sl == nil && cur.ClientAuth != ClientSecretBasic {
		return Provider{}, kelso.New(problem.InvalidInput, "client_secret is required for client_secret_basic")
	}
	settings, err := settingsJSON(next.Settings)
	if err != nil {
		return Provider{}, err
	}
	enc, wdek, kref := secretColumns(sl)
	// As removing the provider: through the API, never anyone's last way in. The host may (its warning names who needs
	// an enrol code after).
	var safe unstranded
	if newIssuer && !o.Host {
		if safe, err = s.refuseStranding(ctx, id, "the provider's issuer"); err != nil {
			return Provider{}, err
		}
	}
	err = s.tx(ctx, func(q *store.Queries) error {
		locked, err := q.UpstreamProviderLock(ctx, s.wsp(), string(id))
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "identity provider")
		}
		if err != nil {
			return internal("lock provider", err)
		}
		if !locked.UpdatedAt.Equal(cur.UpdatedAt) {
			return kelso.New(problem.Conflict, "the provider changed; reload it")
		}
		if newIssuer {
			linked, err := s.linkedUsers(ctx, q, id)
			if err != nil {
				return err
			}
			if !o.Host {
				if err := safe.cover(linked); err != nil {
					return err
				}
			}
			if err := q.UpstreamForgetLinks(ctx, s.wsp(), string(id)); err != nil {
				return internal("forget links", err)
			}
			if err := s.endAdmitted(ctx, q, linked, "upstream_issuer_changed"); err != nil {
				return err
			}
			if err := q.UpstreamForgetKeys(ctx, s.wsp(), string(id)); err != nil {
				return internal("forget keys", err)
			}
		}
		r, err := q.UpstreamProviderUpdate(ctx, store.UpstreamProviderUpdateParams{
			DisplayName: next.DisplayName, Issuer: next.Issuer, ClientID: next.ClientID, ClientAuth: next.ClientAuth,
			AllowedHosts: next.Hosts, Settings: settings, SetSecret: sl != nil, SecretEnc: enc, SecretWdek: wdek,
			SecretKref: kref, Now: s.now(), WorkspaceID: s.wsp(), ID: string(id),
		})
		if store.IsUniqueViolation(err) {
			return kelso.New(problem.Conflict, "a provider with this issuer exists")
		}
		if err != nil {
			return internal("update provider", err)
		}
		if in.EventsSecret != nil {
			if err := s.setEventsSecret(ctx, q, id, *in.EventsSecret); err != nil {
				return err
			}
			if r, err = q.UpstreamProviderGet(ctx, s.wsp(), string(id)); err != nil {
				return internal("get provider", err)
			}
		}
		if next, err = providerOf(r); err != nil {
			return err
		}
		if accepted {
			if err := s.audit(ctx, q, core.AuditAdmin, audit.EventUpstreamHostsChanged, map[string]any{
				"idp": string(id), "iss": next.Issuer, "hosts": next.Hosts, "pinned": cur.Hosts, "result": "accepted",
				"user": string(o.By)}); err != nil {
				return err
			}
		}
		change := "changed"
		if newIssuer {
			change = "issuer_changed"
		}
		return s.audit(ctx, q, core.AuditAdmin, audit.EventSettingsIdPChanged, s.idpFields(next, o, change, why))
	})
	if err != nil {
		return Provider{}, err
	}
	s.forget(id)
	next.changed = changeWarnings(cur, next)
	return next, nil
}

func sameSet(a, b []string) bool {
	return len(a) > 0 && subset(a, b) && subset(b, a)
}

// Delete removes a provider with its links, keys, requests and logout tokens. It is refused while the confirmation
// method is upstream (the method would have nothing to confirm with) and while it is a linked user's last way in
// (no passkey reaches the workspace for them). Sessions the provider admitted end at their next request (their grant
// names a provider that is gone).
func (s *Service) Delete(ctx context.Context, id core.IdentityProviderID, o ChangeOptions) error {
	if !o.StepUp && !o.Host {
		return kelso.New(problem.StepUpRequired, "removing an identity provider needs a step-up")
	}
	p, err := s.provider(ctx, id)
	if err != nil {
		return err
	}
	m, err := s.cfg.Confirmer.Method(ctx, s.cfg.Workspace)
	if err != nil {
		return err
	}
	// Under per_person a removal moves everyone to their passkey (ADR-0027 §1); only upstream has nothing else.
	if m == core.ConfirmUpstream {
		return kelso.New(problem.Conflict, "confirmations use this provider; change the confirmation method first")
	}
	safe, err := s.refuseStranding(ctx, id, "the provider")
	if err != nil {
		return err
	}
	// Under the provider's row lock: a link inserted meanwhile (its foreign key shares the row) waits, so the
	// linked users checked here are the ones whose links are removed.
	err = s.tx(ctx, func(q *store.Queries) error {
		if _, err := q.UpstreamProviderLock(ctx, s.wsp(), string(id)); err != nil {
			if store.IsNotFound(err) {
				return kelso.New(problem.NotFound, "identity provider")
			}
			return internal("lock provider", err)
		}
		linked, err := s.linkedUsers(ctx, q, id)
		if err != nil {
			return err
		}
		if err := safe.cover(linked); err != nil {
			return err
		}
		if err := s.endAdmitted(ctx, q, linked, "upstream_removed"); err != nil {
			return err
		}
		for _, f := range []func(context.Context, string, string) error{q.UpstreamForgetLinks, q.UpstreamForgetKeys,
			q.UpstreamForgetRequests, q.UpstreamForgetSessions, q.UpstreamForgetEvents} {
			if err := f(ctx, s.wsp(), string(id)); err != nil {
				return internal("forget provider", err)
			}
		}
		idp := string(id)
		if err := q.UpstreamForgetChallenges(ctx, s.wsp(), &idp); err != nil {
			return internal("forget challenges", err)
		}
		n, err := q.UpstreamProviderDelete(ctx, s.wsp(), string(id))
		if err != nil {
			return internal("delete provider", err)
		}
		if n == 0 {
			return kelso.New(problem.NotFound, "identity provider")
		}
		return s.audit(ctx, q, core.AuditAdmin, audit.EventSettingsIdPChanged, s.idpFields(p, o, "removed", nil))
	})
	if err != nil {
		return err
	}
	s.forget(id)
	return nil
}

// stranded lists the users among linked whose links are their only way in: no account passkey reaches the workspace
// for them (an idp passkey follows the links, CheckPasskey).
func (s *Service) stranded(ctx context.Context, linked []string) ([]string, error) {
	var out []string
	for _, u := range linked {
		ok, err := s.hasPasskey(ctx, core.UserID(u))
		if err != nil {
			return nil, err
		}
		if !ok {
			out = append(out, u)
		}
	}
	return out, nil
}

// unstranded are users found to have another way in than their links at a provider.
type unstranded []string

// cover refuses (conflict) when linked, read under the provider's lock, holds a user who wasn't asked about.
func (u unstranded) cover(linked []string) error {
	for _, l := range linked {
		if !slices.Contains(u, l) {
			return kelso.New(problem.Conflict, "someone linked the provider meanwhile; try again")
		}
	}
	return nil
}

// refuseStranding refuses a change of what that removes the links at provider id while they are someone's only way in.
// Passkeys are on the identity side, so it runs before the change's transaction, which passes the users linked by then
// to cover.
func (s *Service) refuseStranding(ctx context.Context, id core.IdentityProviderID, what string) (unstranded, error) {
	var linked []string
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		linked, err = s.linkedUsers(ctx, q, id)
		return err
	}); err != nil {
		return nil, err
	}
	left, err := s.stranded(ctx, linked)
	if err != nil || len(left) == 0 {
		return linked, err
	}
	return nil, kelso.New(problem.Conflict, what+" is the only way in for "+strings.Join(left, ", ")+
		"; they need an account passkey first")
}

// linkedUsers lists the users with a link at provider id.
func (s *Service) linkedUsers(ctx context.Context, q *store.Queries, id core.IdentityProviderID) ([]string, error) {
	rows, err := q.UpstreamLinkUsersForProvider(ctx, s.wsp(), string(id))
	if err != nil {
		return nil, internal("list linked users", err)
	}
	return rows, nil
}

// hasPasskey reports whether user has an account passkey that reaches the workspace: a way in besides the links.
func (s *Service) hasPasskey(ctx context.Context, user core.UserID) (bool, error) {
	if s.cfg.Passkeys == nil {
		return false, nil
	}
	pks, err := s.cfg.Passkeys.ForUser(ctx, s.cfg.Workspace, user)
	if kelso.CodeOf(err) == problem.NotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, pk := range pks {
		// An idp passkey holds the provider's authority (CheckPasskey): only an account passkey is another way in.
		if pk.Provenance == core.ProvenanceAccount {
			return true, nil
		}
	}
	return false, nil
}

// forget drops what is cached for a provider (its discovery document and key set).
func (s *Service) forget(id core.IdentityProviderID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.disc, id)
	delete(s.jwks, id)
	delete(s.changed, id)
	s.checks = map[core.UserID]checked{}
}

// Test fetches the provider's discovery document and key set as the relying party would, for the host command and
// the admin's check: the hosts and the keys it would use. Nothing is changed.
func (s *Service) Test(ctx context.Context, id core.IdentityProviderID) (Discovery, []string, error) {
	p, err := s.provider(ctx, id)
	if err != nil {
		return Discovery{}, nil, err
	}
	s.forget(id)
	doc, err := s.discovery(ctx, p)
	if err != nil {
		return Discovery{}, nil, err
	}
	ks, err := s.fetchKeys(ctx, p, doc)
	if err != nil {
		return Discovery{}, nil, err
	}
	var kids []string
	for _, k := range ks {
		kids = append(kids, k.Thumbprint())
	}
	return doc, kids, nil
}
