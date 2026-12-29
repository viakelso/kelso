package brokerlocal_test

import (
	"bytes"
	"testing"

	"viakelso.com/kelso/pkg/brokerlocal"
)

func TestAppCredentialRoundTripAndBounds(t *testing.T) {
	b, err := brokerlocal.MarshalAppCredential(brokerlocal.AppCredential{ClientID: "Iv1.abc", Secret: []byte("s3cret")})
	if err != nil {
		t.Fatal(err)
	}
	a, err := brokerlocal.DecodeAppCredential(b)
	if err != nil || a.ClientID != "Iv1.abc" || !bytes.Equal(a.Secret, []byte("s3cret")) {
		t.Fatalf("%+v %v", a, err)
	}
	for _, bad := range []brokerlocal.AppCredential{
		{ClientID: "", Secret: []byte("s")},
		{ClientID: "has space", Secret: []byte("s")},
		{ClientID: "x", Secret: nil},
		{ClientID: string(bytes.Repeat([]byte("a"), brokerlocal.MaxClientIDBytes+1)), Secret: []byte("s")},
		{ClientID: "x", Secret: bytes.Repeat([]byte("a"), brokerlocal.MaxAppSecretBytes+1)},
	} {
		if _, err := brokerlocal.MarshalAppCredential(bad); err == nil {
			t.Errorf("accepted %q (%d-byte secret)", bad.ClientID, len(bad.Secret))
		}
	}
	// A bare secret (a token slot's plaintext) is not an app credential, and nor is one with another field.
	if _, err := brokerlocal.DecodeAppCredential([]byte("s3cret")); err == nil {
		t.Fatal("decoded a bare secret")
	}
	extra, _ := brokerlocal.Marshal(map[string]any{"client_id": "x", "secret": []byte("s"), "scope": "x"})
	if _, err := brokerlocal.DecodeAppCredential(extra); err == nil {
		t.Fatal("decoded an unknown field")
	}
}
