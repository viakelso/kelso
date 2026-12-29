package fakes

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// SETAccountDisabled is the event type the fake's Security Event Tokens carry (the OpenID RISC account-disabled
// event).
const SETAccountDisabled = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"

// OIDCEvent is a deprovisioning event the provider sends to a relying party (ADR-0027 §8). As JSON it is shaped as
// Zitadel's Actions v2 send an event execution to a target with the JSON payload type: the user's id at
// aggregateID, the event's type at event_type. Secret signs the body as Zitadel signs a target's calls
// (ZITADEL-Signature: t=<unix>,v1=<hex HMAC-SHA256 of "<t>.<body>">). JWT sends a Security Event Token (RFC 8417)
// signed by the provider's current key instead: typ secevent+jwt, iss the issuer, aud the events URL, iat, jti,
// the subject at sub_id (an iss_sub subject identifier, as the Shared Signals Framework sends it) and one event of
// Type (an event type URI; default SETAccountDisabled). Typ, Audience, Issuer, Omit and EventValue change the
// token, to make one a relying party must refuse.
type OIDCEvent struct {
	URL     string `json:"url"`     // the relying party's events URL
	Type    string `json:"type"`    // event_type, such as user.deactivated, user.removed or user.locked
	Subject string `json:"subject"` // the user's subject (aggregateID; sub_id.sub in a token)
	Secret  string `json:"secret"`  // the target's signing key; empty: no signature header
	JWT     bool   `json:"jwt"`     // a Security Event Token signed by the provider's key
	// At is the event's time and the signature's (zero: the provider's clock).
	At time.Time `json:"at,omitzero"`
	// For a token: its typ ("" secevent+jwt, "-" none), aud ("" URL), iss ("" the issuer), the claims to leave out
	// (such as iat, jti or events), and the event's value (nil: an empty object).
	Typ        string   `json:"typ,omitempty"`
	Audience   string   `json:"audience,omitempty"`
	Issuer     string   `json:"issuer,omitempty"`
	Omit       []string `json:"omit,omitempty"`
	EventValue any      `json:"event_value,omitempty"`
}

// EventBody is the event's body as SendEvent sends it, and its signature header ("" without a secret).
func (o *OIDC) EventBody(e OIDCEvent) (body []byte, signature string, err error) {
	o.mu.Lock()
	at := e.At
	if at.IsZero() {
		at = o.now()
	}
	key := o.keys[0]
	o.mu.Unlock()
	if e.JWT {
		iss, aud, typ := o.Issuer, e.URL, "secevent+jwt"
		if e.Issuer != "" {
			iss = e.Issuer
		}
		if e.Audience != "" {
			aud = e.Audience
		}
		switch e.Typ {
		case "":
		case "-":
			typ = ""
		default:
			typ = e.Typ
		}
		kind := e.Type
		if kind == "" || !strings.Contains(kind, ":") {
			kind = SETAccountDisabled
		}
		cl := map[string]any{"iss": iss, "aud": aud, "iat": at.Unix(), "jti": randToken(12),
			"sub_id": map[string]any{"format": "iss_sub", "iss": o.Issuer, "sub": e.Subject}}
		var value any = map[string]any{}
		if e.EventValue != nil {
			value = e.EventValue
		}
		cl["events"] = map[string]any{kind: value}
		for _, c := range e.Omit {
			delete(cl, c)
		}
		s, err := jwsES256Typ(cl, key, typ)
		if err != nil {
			return nil, "", err
		}
		body = []byte(s)
	} else {
		ev := map[string]any{"aggregateID": e.Subject, "aggregateType": "user", "resourceOwner": "org-fake",
			"instanceID": "instance-fake", "version": "v2", "sequence": at.UnixNano(), "event_type": e.Type,
			"created_at": at.UTC().Format(time.RFC3339Nano), "userID": "admin-fake", "event_payload": map[string]any{}}
		if body, err = json.Marshal(ev); err != nil {
			return nil, "", err
		}
	}
	if e.Secret != "" {
		signature = SignEvent(at, body, []byte(e.Secret))
	}
	return body, signature, nil
}

// SignEvent is a ZITADEL-Signature value of body under secret at t: t=<unix>,v1=<hex HMAC-SHA256 of "<t>.<body>">.
func SignEvent(t time.Time, body, secret []byte) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ts + "."))
	m.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

// SendEvent posts the event with client (nil: the default client) and returns the answer's status.
func (o *OIDC) SendEvent(ctx context.Context, client *http.Client, e OIDCEvent) (int, error) {
	if e.URL == "" || e.Subject == "" || (e.Type == "" && !e.JWT) {
		return 0, errors.New("fakes: an event names its url, type and subject")
	}
	body, sig, err := o.EventBody(e)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json") // Zitadel sends every payload type as application/json
	if sig != "" {
		req.Header.Set("ZITADEL-Signature", sig)
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
