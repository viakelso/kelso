package brokerlocal

// AppCredential is the plaintext of a credential sealed for the "app" slot over the tunnel (06 OAuth apps): the
// OAuth app's client id together with its client secret, so the pair is authenticated by the seal (bound to workspace,
// broker, connection and slot) and the gateway can't pair a secret with another client id. Deterministic CBOR,
// api/cddl/broker-local.cddl app-credential. A token slot's plaintext is the bare secret.
type AppCredential struct {
	ClientID string `cbor:"client_id"`
	Secret   []byte `cbor:"secret"`
}

// Bounds of an app credential.
const (
	MaxClientIDBytes  = 256
	MaxAppSecretBytes = 4096
)

// ValidClientID reports whether s can be an OAuth client id: 1 to MaxClientIDBytes printable ASCII characters
// without spaces (RFC 6749 client_id is VSCHAR; this is the subset every provider uses).
func ValidClientID(s string) bool {
	if s == "" || len(s) > MaxClientIDBytes {
		return false
	}
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// MarshalAppCredential encodes an app credential for sealing.
func MarshalAppCredential(a AppCredential) ([]byte, error) {
	if err := validAppCredential(a); err != nil {
		return nil, err
	}
	return Marshal(a)
}

// DecodeAppCredential decodes and checks an opened app-slot plaintext.
func DecodeAppCredential(b []byte) (AppCredential, error) {
	var a AppCredential
	if err := decodeStrict(b, &a); err != nil {
		return AppCredential{}, err
	}
	if err := validAppCredential(a); err != nil {
		clear(a.Secret)
		return AppCredential{}, err
	}
	return a, nil
}

func validAppCredential(a AppCredential) error {
	switch {
	case !ValidClientID(a.ClientID):
		return invalid("client_id", "1 to %d printable characters without spaces", MaxClientIDBytes)
	case len(a.Secret) == 0 || len(a.Secret) > MaxAppSecretBytes:
		return invalid("secret", "1 to %d bytes", MaxAppSecretBytes)
	}
	return nil
}
