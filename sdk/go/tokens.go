package kelso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Tokens is what a signed-in client keeps: one refresh token for its family and one DPoP-bound access token per
// resource ("<gateway>/v1", "<gateway>/mcp"), because the gateway never accepts a token issued for another resource
// (05 MCP specifics).
type Tokens struct {
	Refresh string                 `json:"refresh_token,omitempty"`
	Access  map[string]AccessToken `json:"access,omitempty"`
	Session string                 `json:"session,omitempty"` // work session id, if the gateway reported one
	// Exchanged holds, per resource, the refresh token of a family exchanged from this one for a resource the
	// login's own family doesn't serve (a /v1 login's /mcp family, 05 Resource exchange).
	Exchanged map[string]string `json:"exchanged,omitempty"`
	// Top holds, per resource, the short top-level access token of `kelso login --admin` (05 Access levels). It
	// never replaces the login's own token: only requests made through Client.AdminAPI or AdminHTTPClient use it.
	Top map[string]AccessToken `json:"top,omitempty"`
	// TopRefresh holds, per resource, the refresh token of a top-level session longer than its access tokens (the
	// length chosen at the consent, `kelso login --admin --ttl`). The gateway refreshes it, with this client's key
	// only, until the session ends.
	TopRefresh map[string]string `json:"top_refresh,omitempty"`
	// LoginRenewal notes a renewal of Refresh that Client.KeepLogin started and that has no answer yet. A
	// store must keep it: without it a restart or another process could use a spent token again.
	LoginRenewal *LoginRenewal `json:"login_renewal,omitempty"`
}

// LoginRenewal is a started renewal of the login's own refresh token.
type LoginRenewal struct {
	Token   string    `json:"token"` // the SHA-256 of the refresh token it was started with; it says nothing about another one
	Started time.Time `json:"started"`
	GivenUp bool      `json:"given_up,omitempty"` // the token is never sent again, whatever the clock says
	Told    bool      `json:"told,omitempty"`     // the user was told (Client.KeepLogin)
}

// repeatWindow is how long after its start a renewal may be sent. The gateway repeats a lost answer for 30 seconds; the
// rest is for the request's own time.
const repeatWindow = 20 * time.Second

func tokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// AccessToken is one access token and its expiry.
type AccessToken struct {
	Token  string    `json:"token"`
	Type   string    `json:"type"`
	Expiry time.Time `json:"expiry"`
	Scope  string    `json:"scope,omitempty"`
}

// valid reports whether the token can still be used at now, with a safety margin for clock skew and latency.
func (a AccessToken) valid(now time.Time) bool {
	return a.Token != "" && now.Add(30*time.Second).Before(a.Expiry)
}

// TokenStore persists Tokens. Update must be atomic across every process sharing the store: it loads the current
// tokens under an exclusive lock, calls fn and saves what fn returns. A refresh rotates the refresh token and reuse
// of an old one revokes the whole family (05 Refresh tokens), so two processes refreshing at once must not both use
// the same refresh token; Update is where that is prevented.
//
// Both must stop waiting for the lock when ctx ends, and return its error: Client.KeepLogin's stop relies on it. Once fn has
// run, Update saves its result even if ctx has ended meanwhile, since fn may have used up a refresh token.
type TokenStore interface {
	Load(ctx context.Context) (*Tokens, error)
	Update(ctx context.Context, fn func(*Tokens) (*Tokens, error)) error
}

// ErrSignedOut is returned when there are no tokens, or the refresh token was refused; the user signs in again.
var ErrSignedOut = errors.New("kelso: not signed in")

// ErrSessionEnded is the ErrSignedOut of a client whose work session is over, such as an agent that made no request for
// a day. Signing in again doesn't bring it back: a person gives the agent a new login, or connects the app again.
var ErrSessionEnded = fmt.Errorf("%w: its work session has ended", ErrSignedOut)

// ErrLoginLost is the ErrSignedOut of a client whose exchanged tokens go on (`kelso mcp`) while the login's own refresh
// token is no longer used: a renewal was refused for good, or its answer was lost and the token may be used up. The user
// signs in again for everything else. Agents started with the login go on too.
var ErrLoginLost = fmt.Errorf("%w: the login couldn't be renewed", ErrSignedOut)

// signedOut is the error for a refresh token the gateway refused for good.
func signedOut(e *OAuthError) error {
	if e.Cause == "session_ended" {
		return ErrSessionEnded
	}
	return ErrSignedOut
}

// MemoryTokenStore is a TokenStore for one process (tests, short-lived programs).
type MemoryTokenStore struct {
	once sync.Once
	held chan struct{} // the lock: full while somebody holds it, so that waiting for it can end with a context
	t    *Tokens
}

// NewMemoryTokenStore returns a store holding t (which may be nil).
func NewMemoryTokenStore(t *Tokens) *MemoryTokenStore { return &MemoryTokenStore{t: t.clone()} }

// Load returns a copy of the stored tokens, or ErrSignedOut.
func (m *MemoryTokenStore) Load(ctx context.Context) (*Tokens, error) {
	if err := m.lock(ctx); err != nil {
		return nil, err
	}
	defer m.unlock()
	if m.t == nil {
		return nil, ErrSignedOut
	}
	return m.t.clone(), nil
}

func (m *MemoryTokenStore) lock(ctx context.Context) error {
	m.once.Do(func() { m.held = make(chan struct{}, 1) })
	select {
	case m.held <- struct{}{}: // a free lock is taken whatever ctx says
		return nil
	default:
	}
	select {
	case m.held <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *MemoryTokenStore) unlock() { <-m.held }

// Update applies fn under the store's lock.
func (m *MemoryTokenStore) Update(ctx context.Context, fn func(*Tokens) (*Tokens, error)) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.unlock()
	nt, err := fn(m.t.clone())
	if err != nil {
		return err
	}
	m.t = nt.clone()
	return nil
}

func (t *Tokens) setAccess(resource string, a AccessToken) {
	if t.Access == nil {
		t.Access = map[string]AccessToken{}
	}
	t.Access[resource] = a
}

// loginDue reports whether the login's own refresh token was last renewed more than loginRenewal ago, by the access tokens
// that came with it.
func (t *Tokens) loginDue(now time.Time) bool {
	if t == nil || t.Refresh == "" || len(t.Exchanged) == 0 {
		return false
	}
	for resource, a := range t.Access {
		if _, exchanged := t.Exchanged[resource]; !exchanged && now.Before(a.Expiry.Add(loginRenewal)) {
			return false
		}
	}
	return true
}

func (t *Tokens) clone() *Tokens {
	if t == nil {
		return nil
	}
	c := *t
	c.Access = make(map[string]AccessToken, len(t.Access))
	for k, v := range t.Access {
		c.Access[k] = v
	}
	if t.Top != nil {
		c.Top = make(map[string]AccessToken, len(t.Top))
		for k, v := range t.Top {
			c.Top[k] = v
		}
	}
	if t.TopRefresh != nil {
		c.TopRefresh = make(map[string]string, len(t.TopRefresh))
		for k, v := range t.TopRefresh {
			c.TopRefresh[k] = v
		}
	}
	if t.LoginRenewal != nil {
		n := *t.LoginRenewal
		c.LoginRenewal = &n
	}
	if t.Exchanged != nil {
		c.Exchanged = make(map[string]string, len(t.Exchanged))
		for k, v := range t.Exchanged {
			c.Exchanged[k] = v
		}
	}
	return &c
}
