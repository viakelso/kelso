package kelso

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Agent pairing starts with the agent's own proof and no personal access token. Metadata survives form encoding.
func TestAgentPairingStartsWithItsOwnKey(t *testing.T) {
	a := newAS(t)
	c := newClient(t, a, NewMemoryTokenStore(nil))
	transport := c.oauth.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	seen := false
	c.oauth.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/oauth2/device_authorization" {
			seen = true
			if r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") == "" {
				t.Error("pairing borrowed a personal token or omitted its own proof")
			}
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			for field, want := range map[string]string{"agent_name": "triage", "agent_machine": `my "laptop"`, "agent_connection": "con_example", "scope": "ops:read ops:write catalog:read approvals:wait"} {
				if r.Form.Get(field) != want {
					t.Errorf("pairing changed %s", field)
				}
			}
			r.Body = io.NopCloser(strings.NewReader(r.PostForm.Encode()))
		}
		return transport.RoundTrip(r)
	})
	if _, err := c.StartAgentPairing(t.Context(), "triage", `my "laptop"`, "con_example"); err != nil {
		t.Fatal(err)
	}
	if !seen {
		t.Fatal("no pairing request")
	}
}

// Older gateways must not turn an agent pairing request into a personal device login by ignoring the new fields.
func TestAgentPairingRefusesADeviceOnlyGateway(t *testing.T) {
	a := newAS(t)
	store := NewMemoryTokenStore(nil)
	c := newClient(t, a, store)
	transport := c.oauth.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	c.oauth.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		response, err := transport.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		if r.URL.Path == "/oauth2/device_authorization" {
			var body map[string]any
			if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			delete(body, "agent_pairing")
			encoded, _ := json.Marshal(body)
			response.Body = io.NopCloser(strings.NewReader(string(encoded)))
			response.ContentLength = int64(len(encoded))
		}
		return response, nil
	})
	if _, err := c.StartAgentPairing(t.Context(), "triage", "laptop", ""); err == nil {
		t.Fatal("device-only gateway accepted as agent pairing")
	}
	if _, err := store.Load(t.Context()); !errors.Is(err, ErrSignedOut) {
		t.Fatal("a personal login was collected")
	}
}
