package audittest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
)

// Upstream confirmations (ADR-0027) in a test log: a provider key and the entries the gateway writes for it
// (upstream.key_seen, upstream.linked, settings.idp_changed, settings.confirmations_changed), and approval.decided
// entries whose evidence is an upstream confirmation, alone or with a passkey assertion. Test keys only.

// Defaults of the test provider.
const (
	Issuer   = "https://idp.test"
	ClientID = "kelso-test-client"
	IdP      = "idp_testprovider00000000000"
	JWKSURI  = "https://idp.test/jwks"
)

// Provider is a test OpenID provider's Ed25519 signing key.
type Provider struct {
	Kid  string
	priv ed25519.PrivateKey
	JWK  json.RawMessage
}

// NewProvider returns a provider with a fresh key named kid.
func NewProvider(t testing.TB, kid string) Provider {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, _ := json.Marshal(map[string]string{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64u(pub)})
	return Provider{Kid: kid, priv: priv, JWK: jwk}
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Thumbprint is the key's RFC 7638 thumbprint.
func (p Provider) Thumbprint(t testing.TB) string {
	t.Helper()
	k, err := evidence.ParseUpstreamKey(p.JWK)
	if err != nil {
		t.Fatal(err)
	}
	return k.Thumbprint()
}

// JWKS is the provider's published key set holding its key.
func (p Provider) JWKS() []byte {
	b, _ := json.Marshal(map[string]any{"keys": []json.RawMessage{p.JWK}})
	return b
}

// KeySeen appends the upstream.key_seen entry of the provider's key.
func (p Provider) KeySeen(t testing.TB, l *Log) tlog.Record {
	t.Helper()
	return l.Append(map[string]any{"kind": tlog.KindAuth, "event": "upstream.key_seen", "idp": IdP, "iss": Issuer,
		"kid": p.Kid, "jwk": p.JWK, "thumbprint": p.Thumbprint(t), "jwks_uri": JWKSURI})
}

// Link appends the upstream.linked entry of user's link (Issuer, sub).
func Link(l *Log, user, sub string) tlog.Record {
	return l.Append(map[string]any{"kind": tlog.KindAuth, "event": "upstream.linked", "user": user, "idp": IdP,
		"iss": Issuer, "sub": sub})
}

// Unlink appends the upstream.unlinked entry of user's link.
func Unlink(l *Log, user, sub string) tlog.Record {
	return l.Append(map[string]any{"kind": tlog.KindAuth, "event": "upstream.unlinked", "user": user, "idp": IdP,
		"iss": Issuer, "sub": sub})
}

// IdPChanged appends the settings.idp_changed entry that records the provider's client.
func IdPChanged(l *Log, client string) tlog.Record {
	return l.Append(map[string]any{"kind": tlog.KindAdmin, "event": "settings.idp_changed", "idp": IdP, "iss": Issuer,
		"client_id": client})
}

// ConfirmationsChanged appends the settings.confirmations_changed entry with the method and floor passkey setting.
func ConfirmationsChanged(l *Log, method, floorPasskey string) tlog.Record {
	return l.Append(map[string]any{"kind": tlog.KindAdmin, "event": "settings.confirmations_changed", "method": method,
		"floor_passkey": floorPasskey})
}

// Clock is the log's time: the next entry is 1.5 s later.
func (l *Log) Clock() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.clock
}

// UpstreamStatement is an approval statement built at iat.
func UpstreamStatement(t testing.TB, workspace, approval string, iat time.Time) []byte {
	t.Helper()
	return encodeStatement(t, statementAt(workspace, approval, iat, false))
}

// FloorStatement is an approval statement of a floor action (floor: true), built at iat.
func FloorStatement(t testing.TB, workspace, approval string, iat time.Time) []byte {
	t.Helper()
	return encodeStatement(t, statementAt(workspace, approval, iat, true))
}

// BatchStatement is a batch of plain statements for the approvals, built at iat.
func BatchStatement(t testing.TB, workspace string, iat time.Time, approvals ...string) []byte {
	t.Helper()
	b := evidence.Batch{V: evidence.Version}
	for _, a := range approvals {
		b.Items = append(b.Items, statementAt(workspace, a, iat, false))
	}
	st, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func statementAt(workspace, approval string, iat time.Time, floor bool) evidence.Statement {
	h := sha256.Sum256([]byte("h"))
	at := uint64(iat.Unix()) // #nosec G115 -- a test time after the epoch
	return evidence.Statement{
		V: evidence.Version, Wsp: workspace, Aid: approval, Nonce: bytes.Repeat([]byte{2}, 16), Iat: at, Exp: at + 300,
		Brk: "brk_x", Con: "con_x", Op: "github.issue.comment.create@1", Eff: []string{"outward"}, Root: "usr_alice",
		Ch: h[:], DH: h[:], Bind: map[string]string{}, N: 1, Floor: floor, Dec: evidence.DecisionApprove,
	}
}

func encodeStatement(t testing.TB, s evidence.Statement) []byte {
	t.Helper()
	st, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// Claims are an ID token's claims; Token fills the zero ones for a good confirmation of st under cid.
type Claims struct {
	Iss      string   `json:"iss,omitempty"`
	Sub      string   `json:"sub,omitempty"`
	Aud      string   `json:"aud,omitempty"`
	Nonce    string   `json:"nonce,omitempty"`
	Exp      int64    `json:"exp,omitempty"`
	Iat      int64    `json:"iat,omitempty"`
	AuthTime int64    `json:"auth_time,omitempty"`
	AMR      []string `json:"amr,omitempty"`
}

// Token signs an ID token confirming st under the challenge cid, signed in at authTime; c overrides claims.
func (p Provider) Token(st []byte, cid, sub string, authTime time.Time, c Claims) string {
	if c.Iss == "" {
		c.Iss = Issuer
	}
	if c.Sub == "" {
		c.Sub = sub
	}
	if c.Aud == "" {
		c.Aud = ClientID
	}
	if c.Nonce == "" {
		c.Nonce = evidence.UpstreamNonce(evidence.UpstreamPurposeApproval, cid, evidence.Challenge(st))
	}
	if c.AuthTime == 0 {
		c.AuthTime = authTime.Unix()
	}
	if c.Iat == 0 {
		c.Iat = authTime.Unix() + 1
	}
	if c.Exp == 0 {
		c.Exp = authTime.Unix() + 600
	}
	if c.AMR == nil {
		c.AMR = []string{"hwk"}
	}
	hb, _ := json.Marshal(map[string]string{"alg": evidence.JWSEdDSA, "kid": p.Kid, "typ": "JWT"})
	cb, _ := json.Marshal(c)
	input := b64u(hb) + "." + b64u(cb)
	return input + "." + b64u(ed25519.Sign(p.priv, []byte(input)))
}

// UpstreamEvidence is the upstream evidence of who over st with the token idt.
func UpstreamEvidence(st []byte, who, cid, sub, idt string) evidence.UpstreamEvidence {
	return evidence.UpstreamEvidence{V: evidence.UpstreamVersion, Kind: evidence.KindUpstream, ST: st, Who: who,
		CID: cid, Iss: Issuer, Sub: sub, IDT: idt}
}

// EncodeSet encodes a decision's evidence set.
func EncodeSet(t testing.TB, set evidence.DecisionEvidence) []byte {
	t.Helper()
	b, err := set.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// UpstreamDecision is what an upstream approval.decided entry records beyond the common members.
type UpstreamDecision struct {
	Challenge string
	Created   time.Time // the challenge's creation; zero leaves it out
	Floor     bool
	Cred      string // the passkey credential of a dual evidence, as entries carry it
}

// DecideUpstream appends an approval.decided entry for approval by user with the evidence set ev over st.
func DecideUpstream(l *Log, approval, user string, st, ev []byte, d UpstreamDecision) tlog.Record {
	f := map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": approval,
		"decider": user, "decision": "approve", "statement": st, "evidence": ev, "challenge": d.Challenge, "floor": d.Floor}
	if !d.Created.IsZero() {
		f["challenge_created_at"] = d.Created.UTC().Format(time.RFC3339Nano)
	}
	if d.Cred != "" {
		f["credential_id"] = d.Cred
	}
	return l.Append(f)
}

// AssertEvidence is p's WebAuthn evidence over st naming who, decoded.
func (p Passkey) AssertEvidence(t testing.TB, st []byte, who string) evidence.Evidence {
	t.Helper()
	ev, err := evidence.DecodeEvidence(p.Assert(t, st, who))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}
