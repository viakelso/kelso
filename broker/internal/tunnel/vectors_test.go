package tunnel_test

import (
	"encoding/json"
	"os"
	"testing"

	"viakelso.com/kelso/broker/internal/tunnel"
)

// TestJoinTokenVectors runs api/testvectors/jointoken.json, shared with the gateway's join token issuance.
func TestJoinTokenVectors(t *testing.T) {
	b, err := os.ReadFile("../../../api/testvectors/jointoken.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Name        string `json:"name"`
			Token       string `json:"token"`
			JoinTokenID string `json:"join_token_id"`
			Error       string `json:"error"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range f.Vectors {
		id, err := tunnel.JoinTokenID(v.Token)
		switch {
		case v.Error != "" && err == nil:
			t.Errorf("%s: accepted as %q", v.Name, id)
		case v.Error == "" && (err != nil || id != v.JoinTokenID):
			t.Errorf("%s: %q, %v; want %q", v.Name, id, err, v.JoinTokenID)
		}
	}
}
