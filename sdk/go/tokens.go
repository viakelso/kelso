package kelso

import (
	"context"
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
type TokenStore interface {
	Load(ctx context.Context) (*Tokens, error)
	Update(ctx context.Context, fn func(*Tokens) (*Tokens, error)) error
}

// ErrSignedOut is returned when there are no tokens, or the refresh token was refused; the user signs in again.
var ErrSignedOut = errors.New("kelso: not signed in")

// ErrSessionEnded is the ErrSignedOut of a client whose work session is over, such as an agent that made no request for
// a day. Signing in again doesn't bring it back: a person gives the agent a new login, or connects the app again.
var ErrSessionEnded = fmt.Errorf("%w: its work session has ended", ErrSignedOut)

// signedOut is the error for a refresh token the gateway refused for good.
func signedOut(e *OAuthError) error {
	if e.Cause == "session_ended" {
		return ErrSessionEnded
	}
	return ErrSignedOut
}

// MemoryTokenStore is a TokenStore for one process (tests, short-lived programs).
type MemoryTokenStore struct {
	mu sync.Mutex
	t  *Tokens
}

// NewMemoryTokenStore returns a store holding t (which may be nil).
func NewMemoryTokenStore(t *Tokens) *MemoryTokenStore { return &MemoryTokenStore{t: t.clone()} }

// Load returns a copy of the stored tokens, or ErrSignedOut.
func (m *MemoryTokenStore) Load(context.Context) (*Tokens, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.t == nil {
		return nil, ErrSignedOut
	}
	return m.t.clone(), nil
}

// Update applies fn under the store's lock.
func (m *MemoryTokenStore) Update(_ context.Context, fn func(*Tokens) (*Tokens, error)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	if t.Exchanged != nil {
		c.Exchanged = make(map[string]string, len(t.Exchanged))
		for k, v := range t.Exchanged {
			c.Exchanged[k] = v
		}
	}
	return &c
}
