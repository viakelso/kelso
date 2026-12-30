package store

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// Secret is the plaintext of a credential. It can't be read from the credential directly: Credential.SecretFor hands it
// out for one server and refuses one it wasn't entered for, so a request that skips the comparison has nothing to send.
//
// Printing it with fmt never shows the plaintext, with any verb. In a private field of another struct fmt can't call
// Format and prints what is inside; so that is a function, of which it prints the address. A pointer wouldn't do: for a
// verb that doesn't fit, such as %s, fmt follows it.
type Secret struct{ plaintext func() []byte }

// NewSecret wraps a plaintext. It keeps b, which the caller goes on owning.
func NewSecret(b []byte) Secret { return Secret{plaintext: func() []byte { return b }} }

// Empty reports whether there is no plaintext.
func (s Secret) Empty() bool { return s.plaintext == nil || len(s.plaintext()) == 0 }

// Clear zeroes the plaintext.
func (s Secret) Clear() {
	if s.plaintext != nil {
		clear(s.plaintext())
	}
}

// String never prints the secret.
func (s Secret) String() string { return "secret{…}" }

// Format never prints the secret, whatever the verb.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// SecretFor returns the plaintext to be sent to server, an origin as brokerlocal.FenceEntry.Server writes it. Everything
// that sends a stored credential gets it here, for the server the request itself names. A credential a person typed (a
// token, a password, an OAuth app's secret) goes only to the servers it was entered for; any other is a *Moved. A
// sign-in's tokens are the service's own answer, with no such list: the fence alone bounds them.
func (c Credential) SecretFor(server string) ([]byte, error) {
	if c.Kind != KindOAuth2 && !slices.Contains(c.Servers, server) {
		return nil, &Moved{Slot: c.Slot, For: c.Servers, New: []string{server}}
	}
	return c.SecretUnsent(), nil
}

// SecretUnsent returns the plaintext for a use that sends it nowhere: finding it in an answer, renewing a sign-in, storing
// it again. TestWhoReadsSecrets lists every caller.
func (c Credential) SecretUnsent() []byte {
	if c.Secret.plaintext == nil {
		return nil
	}
	return c.Secret.plaintext()
}

// Moved is why a stored credential isn't used: it would go to a server it wasn't entered for. It names servers from the
// broker's own records, never the credential, so a refusal may carry it (refusal_detail).
type Moved struct {
	Slot string
	For  []string // the servers it was entered for; empty when none are recorded
	New  []string // the servers it would go to that aren't among them
}

func (m *Moved) Error() string {
	was := "has no recorded server"
	if len(m.For) > 0 {
		was = "was entered for " + serverList(m.For)
	}
	return "the credential in slot " + m.Slot + " " + was + "; the connection would now send it to " + serverList(m.New) +
		"; enter it again"
}

// serverList names at most two servers, each cut short, so that a Moved fits in a refusal_detail
// (grant.MaxRefusalDetail).
func serverList(servers []string) string {
	const most, longest = 2, 45
	var out []string
	for _, s := range servers[:min(most, len(servers))] {
		if len(s) > longest {
			s = s[:longest] + "..."
		}
		out = append(out, s)
	}
	l := strings.Join(out, " and ")
	if n := len(servers) - most; n > 0 {
		l += fmt.Sprintf(" and %d more", n)
	}
	return l
}
