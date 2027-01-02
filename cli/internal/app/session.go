package app

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/gwtrust"
	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/cli/internal/resolve"
	"viakelso.com/kelso/pkg/gatewayid"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// session is the signed-in state of one run.
type session struct {
	store  config.Store
	cfg    *config.Config
	tokens *config.TokenFile
	ks     config.Keystore
	client *kelso.Client
	// hc is the HTTP client behind client (identity-verified for https), for unauthenticated requests.
	hc *http.Client
	// trust verifies every connection to an https gateway against the pinned identity; nil for a plain-http
	// development gateway on loopback.
	trust *gwtrust.Trust
	// pinnedAtOpen is cfg.GatewayIdentity when the session opened.
	pinnedAtOpen string
}

// isHTTPS reports whether the gateway URL is https (everything else validGatewayURL accepts is loopback http).
func isHTTPS(gw string) bool {
	u, err := url.Parse(gw)
	return err == nil && u.Scheme == "https"
}

// gatewayClient returns the HTTP client for gw: for https, one whose every connection is checked by t against the
// policy (06 Gateway identity and TLS); for loopback http, the plain client and a nil Trust.
func (inv *invocation) gatewayClient(gw string, p gwtrust.Policy) (*http.Client, *gwtrust.Trust, error) {
	base := inv.httpClient()
	if !isHTTPS(gw) {
		return base, nil, nil
	}
	if p.Now == nil {
		p.Now = inv.env.Now
	}
	t, err := gwtrust.New(gw, base, p)
	if err != nil {
		return nil, nil, err
	}
	return t.Client(base.Timeout), t, nil
}

// pinnedPolicy is the policy for a signed-in config: the pinned identity. A verified rotation is saved as the new
// pin by persistRotation after the command (broker pins stay; their join_gid is checked at each use).
func (inv *invocation) pinnedPolicy(cfg *config.Config) (gwtrust.Policy, error) {
	if cfg.GatewayIdentity == "" {
		return gwtrust.Policy{}, clierr.New("no_gateway_pin", clierr.ExitDenied, "the gateway identity is not pinned",
			"run `kelso login` to pin it (compare the kelso-gw: fingerprint with the gateway operator)")
	}
	gid, err := gatewayid.ParseFingerprint(cfg.GatewayIdentity)
	if err != nil {
		return gwtrust.Policy{}, clierr.New("config", clierr.ExitOther, "config.json has an invalid gateway_identity", "run `kelso login --gateway-identity kelso-gw:…`")
	}
	return gwtrust.Policy{Pinned: gid, BindingOnly: cfg.TLSBindingOnly}, nil
}

// persistRotation saves the identity a verified rotation chain moved the pin to during this run. It runs after the
// command, never from inside the dialer, re-reads config.json (the command may have saved broker pins) and changes
// the pin only if it is still the one this run started with.
func (inv *invocation) persistRotation() {
	s := inv.sess
	if s == nil || s.trust == nil {
		return
	}
	c, ok := s.trust.Rotated()
	if !ok {
		return
	}
	fp := gatewayid.Fingerprint(c.GID)
	cfg, err := s.store.Load()
	if err != nil || cfg.GatewayIdentity != s.pinnedAtOpen {
		return
	}
	cfg.GatewayIdentity = fp
	if err := s.store.Save(cfg); err != nil {
		inv.note("warning: could not save the new gateway identity: %v", err)
		return
	}
	inv.note("The gateway rotated its identity key through a verified chain: %s → %s (now pinned)", s.pinnedAtOpen, fp)
}

func (inv *invocation) httpClient() *http.Client {
	if inv.env.HTTPClient != nil {
		return inv.env.HTTPClient
	}
	return &http.Client{Timeout: 2 * time.Minute}
}

// configStore is the state directory of the profile this command runs as (24 Choosing the profile).
func (inv *invocation) configStore() (config.Store, error) {
	r, err := inv.resolveLocal()
	if err != nil {
		return config.Store{}, err
	}
	return config.Store{Dir: r.Client.Dir}, nil
}

// ownConfig is this CLI's own configuration and its directory: empty ones where nobody has signed in, as on many machines that only
// run an agent.
func (inv *invocation) ownConfig(ctx context.Context) (*config.Config, string, error) {
	if _, err := inv.resolverFor(false).Resolve(ctx, inv.resolveInputs()); errors.Is(err, profile.ErrNoProfile) {
		return &config.Config{}, "", nil
	}
	st, err := inv.configStore()
	if err != nil {
		return nil, "", err
	}
	own, err := st.Load()
	if err != nil {
		return nil, "", configError(err)
	}
	return own, st.Dir, nil
}

func (inv *invocation) runCtx() context.Context {
	if inv.ctx != nil {
		return inv.ctx
	}
	return context.Background()
}

func (inv *invocation) keystore(s config.Store) config.Keystore {
	if inv.env.Keystore != nil {
		return inv.env.Keystore
	}
	return config.ChooseKeystore(s, inv.env.Getenv)
}

// open resolves the profile, loads its config and DPoP key and builds the SDK client. It fails with a hint when not
// signed in.
func (inv *invocation) open() (*session, error) {
	if inv.sess != nil {
		return inv.sess, nil
	}
	r, err := inv.resolveLocal()
	if err != nil {
		return nil, err
	}
	s, err := inv.openResolved(r)
	if err != nil {
		return nil, err
	}
	inv.sess = s
	return s, nil
}

// openResolved opens the session of a resolved profile: a child renews from its parent; a named login profile
// whose family has ended fails with reauth_required; a KELSO_CONFIG_DIR directory outside profiles/ is a login of its
// own.
func (inv *invocation) openResolved(r resolve.Resolved) (*session, error) {
	if inv.sess != nil && inv.sess.store.Dir == r.Client.Dir {
		return inv.sess, nil
	}
	if r.Rule != resolve.RuleConfigDir && r.Profile.Kind == resolve.KindChild {
		return inv.openChild(r)
	}
	var ended func(context.Context, *kelso.Tokens) (*kelso.Tokens, error)
	if r.Rule != resolve.RuleConfigDir {
		name := r.Profile.Name
		ended = func(_ context.Context, cur *kelso.Tokens) (*kelso.Tokens, error) {
			if cur == nil {
				return nil, nil // never signed in: "not signed in"
			}
			return nil, reauthRequired(name)
		}
	}
	return inv.openStoreWith(config.Store{Dir: r.Client.Dir}, nil, ended)
}

// openStoreWith builds the session of one state directory; cfg nil loads its config.json; ended is called when its
// tokens can't be used (profileTokens).
func (inv *invocation) openStoreWith(st config.Store, cfg *config.Config, ended func(context.Context, *kelso.Tokens) (*kelso.Tokens, error)) (*session, error) {
	if cfg == nil {
		c, err := st.Load()
		if err != nil {
			return nil, configError(err)
		}
		cfg = c
	}
	gw := cfg.Gateway
	if v := inv.env.Getenv("KELSO_GATEWAY"); v != "" && gw == "" {
		gw = v
	}
	if gw == "" {
		return nil, clierr.New("unauthenticated", clierr.ExitDenied, "no gateway configured", "run `kelso login --gateway https://…`")
	}
	ks := inv.keystore(st)
	key, err := ks.Load()
	if err != nil {
		return nil, clierr.New("unauthenticated", clierr.ExitDenied, "no DPoP key", "run `kelso login`")
	}
	tokens := st.Tokens()
	var hc *http.Client
	var trust *gwtrust.Trust
	if isHTTPS(gw) {
		p, err := inv.pinnedPolicy(cfg)
		if err != nil {
			return nil, err
		}
		if hc, trust, err = inv.gatewayClient(gw, p); err != nil {
			return nil, err
		}
	} else {
		hc = inv.httpClient()
	}
	if inv.proposing() {
		hc = proposeClient(hc, st.Dir, gw)
	}
	var store kelso.TokenStore = tokens
	if ended != nil {
		store = &profileTokens{TokenFile: tokens, ended: ended}
	}
	c, err := kelso.New(kelso.Config{
		BaseURL: gw, HTTPClient: hc, Key: key, Tokens: store, ClientID: cfg.ClientID,
		Now: inv.env.Now, UserAgent: "kelso-cli/" + Version, ClientName: "cli",
	})
	if err != nil {
		return nil, clierr.New("config", clierr.ExitOther, err.Error(), "check the gateway URL in `kelso config show`")
	}
	return &session{store: st, cfg: cfg, tokens: tokens, ks: ks, client: c, hc: hc, trust: trust, pinnedAtOpen: cfg.GatewayIdentity}, nil
}

func configError(err error) error {
	if errors.Is(err, config.ErrPermissions) {
		return clierr.New("config", clierr.ExitDenied, err.Error(), "")
	}
	return clierr.New("config", clierr.ExitOther, err.Error(), "")
}

// knownSecrets returns the tokens on disk, so error output can mask them even if a server echoes one.
func (s *session) knownSecrets() []string {
	t, err := s.tokens.Load(context.Background())
	if err != nil || t == nil {
		return nil
	}
	out := []string{t.Refresh}
	for _, a := range t.Access {
		out = append(out, a.Token)
	}
	for _, a := range t.Top {
		out = append(out, a.Token)
	}
	return out
}

func (s *session) api() *api.ClientWithResponses { return s.client.API() }

// admin is the API with the top-level token of `kelso login --admin` while it lasts, for the requests that need it
// (admin areas, deciding approvals); every other request runs as the login itself (the device).
func (s *session) admin() *api.ClientWithResponses { return s.client.AdminAPI() }

// check turns a generated-client response into an error unless its status is one of ok. r is the generated
// *XxxResponse (nil when err is set); its HTTPResponse and Body fields are read only after err is checked.
func check(r any, err error, ok ...int) error {
	if err != nil {
		return err
	}
	resp, body := responseOf(r) //nolint:bodyclose // the generated client has read and closed the body
	if resp == nil {
		return errors.New("no response from the gateway")
	}
	for _, s := range ok {
		if resp.StatusCode == s {
			return nil
		}
	}
	return kelso.ProblemFrom(resp, body)
}

// responseOf reads the HTTPResponse and Body fields every generated response type has.
func responseOf(r any) (*http.Response, []byte) {
	v := reflect.ValueOf(r)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return nil, nil
	}
	v = v.Elem()
	var resp *http.Response
	var body []byte
	if f := v.FieldByName("HTTPResponse"); f.IsValid() && f.CanInterface() {
		resp, _ = f.Interface().(*http.Response)
	}
	if f := v.FieldByName("Body"); f.IsValid() && f.CanInterface() {
		body, _ = f.Interface().([]byte)
	}
	return resp, body
}

// trimBase strips a trailing slash from a gateway URL.
func trimBase(s string) string { return strings.TrimRight(s, "/") }
