package oauth

import (
	"errors"
	"fmt"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// Tokens is the secret of a store.KindOAuth2 credential: the access token the broker injects and, when the server
// issued one, the refresh token it renews it with. It is stored dCBOR-encoded as the credential's secret, so the
// store's envelope encryption covers both tokens and its version check covers a rotated refresh token.
type Tokens struct {
	// IssuedHere is written only after this broker exchanged the code for this connection; older and pasted tokens lack it.
	IssuedHere bool   `cbor:"issued_here,omitempty"`
	Access     []byte `cbor:"at"`
	Refresh    []byte `cbor:"rt,omitempty"`
	Type       string `cbor:"tt,omitempty"` // token_type as the server named it; display only
	// Client is set for an MCP server's own sign-in (mcp.go): the client and token endpoint the tokens renew at.
	// Such tokens are injected only into the MCP server's requests.
	Client *Client `cbor:"cl,omitempty"`
	// Redirect is the redirect URI of the authorization request, kept for a service whose renewals must name it again
	// (OAuth.RefreshRedirectURI): the gateway's own can change after the sign-in.
	Redirect string `cbor:"ru,omitempty"`
}

// String never prints a token.
func (t Tokens) String() string { return "oauth.Tokens{…}" }

// GoString never prints a token.
func (t Tokens) GoString() string { return t.String() }

// Clear zeroes the token bytes.
func (t Tokens) Clear() {
	clear(t.Access)
	clear(t.Refresh)
	if t.Client != nil {
		clear(t.Client.Secret)
	}
}

// ErrTokens is returned for a credential secret that is not a valid token bundle. It carries no secret.
var ErrTokens = errors.New("oauth: stored tokens do not decode")

// EncodeTokens returns the credential secret for t. The access token must be set.
func EncodeTokens(t Tokens) ([]byte, error) {
	if len(t.Access) == 0 {
		return nil, fmt.Errorf("%w: no access token", ErrTokens)
	}
	n := len(t.Access) + len(t.Refresh) + len(t.Type) + len(t.Redirect)
	if c := t.Client; c != nil {
		n += len(c.TokenURL) + len(c.ID) + len(c.Secret) + len(c.Auth) + len(c.Resource) + 32
	}
	if n > store.MaxSecretBytes-64 {
		return nil, fmt.Errorf("%w: tokens too large", ErrTokens)
	}
	return dcbor.Marshal(t)
}

// DecodeTokens decodes a store.KindOAuth2 secret.
func DecodeTokens(b []byte) (Tokens, error) {
	var t Tokens
	if err := dcbor.Unmarshal(b, &t); err != nil || len(t.Access) == 0 {
		return Tokens{}, ErrTokens
	}
	return t, nil
}

// OwnClient reports whether an OAuth credential's secret holds an MCP server's own sign-in (Tokens.Client).
func OwnClient(c store.Credential) bool {
	if c.Kind != store.KindOAuth2 {
		return false
	}
	t, err := DecodeTokens(c.SecretUnsent())
	if err != nil {
		return false
	}
	defer t.Clear()
	return t.Client != nil
}

// AccessToken returns the value the broker injects for a stored credential in a request to server: the secret itself for a
// token (store.KindToken), the access token for OAuth tokens (store.KindOAuth2). The "app" kind is never injected.
func AccessToken(c store.Credential, server string) ([]byte, error) {
	secret, err := c.SecretFor(server)
	if err != nil {
		return nil, err
	}
	switch c.Kind {
	case store.KindToken:
		if len(secret) == 0 {
			return nil, ErrTokens
		}
		return secret, nil
	case store.KindOAuth2:
		t, err := DecodeTokens(secret)
		if err != nil {
			return nil, err
		}
		clear(t.Refresh)
		return t.Access, nil
	default:
		return nil, fmt.Errorf("oauth: a %q credential is never injected", c.Kind)
	}
}
