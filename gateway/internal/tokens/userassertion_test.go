package tokens_test

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/tokens"
)

// The runtime must enforce the profile's published vectors, including exact refusal fields and both key algorithms.
func TestUserAssertionProfileVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../api/testvectors/user-assertion.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Client, Issuer string
		Now            int64
		Keys           []map[string]string
		Cases          []struct {
			Name, Protected, Payload, Signature, Detail string
			Valid                                       bool
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": f.Keys})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := tokens.ParseClientJWKS(jwks)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			a, err := tokens.ParseUserAssertion(c.Protected + "." + c.Payload + "." + c.Signature)
			if err == nil {
				err = a.Verify(keys, f.Client, f.Issuer, time.Unix(f.Now, 0))
			}
			if c.Valid {
				if err != nil {
					t.Fatal(err)
				}
				if a.Workspace == "" || a.External == "" || len(a.Scopes) == 0 {
					t.Fatal("verified claims missing")
				}
			} else if err == nil || err.Error() != c.Detail {
				t.Fatalf("refusal %v, want %s", err, c.Detail)
			}
		})
	}
}

// Untrusted compact assertions must fail without panicking, including duplicated and non-object JSON members.
func FuzzUserAssertion(f *testing.F) {
	f.Add("")
	f.Add("e30.e30.eA")
	f.Fuzz(func(t *testing.T, raw string) {
		a, err := tokens.ParseUserAssertion(raw)
		if err == nil {
			_ = a.Verify(tokens.ClientKeys{}, "app_test", "https://gateway.test", time.Unix(1, 0))
		}
	})
}
