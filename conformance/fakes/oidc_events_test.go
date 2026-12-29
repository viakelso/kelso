package fakes

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The provider's deprovisioning events, as Zitadel's Actions v2 send them: the JSON event signed with the target's
// key in ZITADEL-Signature, or a JWS of it; sent directly or through the control handler.
func TestOIDCEvents(t *testing.T) {
	o := StartOIDC(t, OIDCOptions{})
	at := time.Unix(1_800_000_000, 0)
	body, sig, err := o.EventBody(OIDCEvent{Type: "user.deactivated", Subject: "alice", Secret: "k", At: at})
	if err != nil {
		t.Fatal(err)
	}
	var ev map[string]any
	if err := json.Unmarshal(body, &ev); err != nil || ev["aggregateID"] != "alice" || ev["event_type"] != "user.deactivated" {
		t.Fatalf("event %s %v", body, err)
	}
	if sig != SignEvent(at, body, []byte("k")) || !strings.HasPrefix(sig, "t=1800000000,v1=") {
		t.Fatalf("signature %s", sig)
	}
	jws, sig, err := o.EventBody(OIDCEvent{URL: "https://rp.example/events", Subject: "alice", JWT: true, At: at})
	if err != nil || sig != "" || strings.Count(string(jws), ".") != 2 {
		t.Fatalf("jws %s %q %v", jws, sig, err)
	}
	header, _ := base64.RawURLEncoding.DecodeString(strings.Split(string(jws), ".")[0])
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(string(jws), ".")[1])
	var set struct {
		Iss    string                    `json:"iss"`
		Aud    string                    `json:"aud"`
		Iat    int64                     `json:"iat"`
		Jti    string                    `json:"jti"`
		SubID  map[string]string         `json:"sub_id"`
		Events map[string]map[string]any `json:"events"`
	}
	if !bytes.Contains(header, []byte(`"typ":"secevent+jwt"`)) || json.Unmarshal(payload, &set) != nil ||
		set.Iss != o.Issuer || set.Aud != "https://rp.example/events" || set.Iat != 1_800_000_000 || set.Jti == "" ||
		set.SubID["sub"] != "alice" || set.Events[SETAccountDisabled] == nil {
		t.Fatalf("a Security Event Token: %s %s", header, payload)
	}

	var got http.Header
	var gotBody []byte
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotBody = r.Header, nil
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer rp.Close()
	ctl := httptest.NewServer(o.ControlHandler())
	defer ctl.Close()
	req, _ := json.Marshal(OIDCControlEvent{OIDCEvent: OIDCEvent{URL: rp.URL, Type: "user.removed", Subject: "bob", Secret: "k"}})
	res, err := http.Post(ctl.URL+"/event", "application/json", bytes.NewReader(req))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]int
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || out["status"] != http.StatusNoContent {
		t.Fatalf("control /event: %v %v", out, err)
	}
	if !strings.Contains(string(gotBody), `"aggregateID":"bob"`) || got.Get("Content-Type") != "application/json" ||
		!strings.HasPrefix(got.Get("ZITADEL-Signature"), "t=") {
		t.Fatalf("delivered %v %s", got, gotBody)
	}
}
