package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestUpstreamNonceDerivation(t *testing.T) {
	bound := bytes.Repeat([]byte{0xab}, 32)
	got := UpstreamNonce("approval", "cch_1", bound)
	// SHA-256("kelso-upstream-confirm-v1" ‖ 00000008 "approval" ‖ 00000005 "cch_1" ‖ bound), base64url.
	pre := append([]byte(UpstreamNonceTag), 0, 0, 0, 8)
	pre = append(pre, "approval"...)
	pre = append(pre, 0, 0, 0, 5)
	pre = append(pre, "cch_1"...)
	pre = append(pre, bound...)
	if want := sha256b64(pre); got != want {
		t.Fatalf("nonce %s, want %s", got, want)
	}
	// The length prefixes keep purpose and challenge apart.
	if UpstreamNonce("approvalc", "ch_1", bound) == got || UpstreamNonce("approval", "cch_1", bound[:31]) == got {
		t.Fatal("nonce collides across fields")
	}
}

func TestVerifyUpstreamValid(t *testing.T) {
	st, _ := sampleStatement().Encode()
	for _, alg := range UpstreamAlgorithms {
		t.Run(alg, func(t *testing.T) {
			p := newProvider(t, alg)
			ev := upstreamEv(st, nil, p.sign(t, nil, goodClaims(st, testCID)))
			v, err := VerifyUpstream(ev, p.key(t), goodLink(), tDecided, tChallenge)
			if err != nil {
				t.Fatal(err)
			}
			if v.Statement.Aid != "apr_01" || v.Who != testWho || v.Subject != testSub || v.Alg != alg || v.Thumbprint == "" {
				t.Fatalf("unexpected result %+v", v)
			}
		})
	}
}

func TestVerifyUpstreamBatchItem(t *testing.T) {
	bt, _ := batchStatements().Encode()
	p := edProvider()
	ev := upstreamEv(bt, ptr(1), p.sign(t, nil, goodClaims(bt, testCID)))
	v, err := VerifyUpstream(ev, p.key(t), goodLink(), tDecided, tChallenge)
	if err != nil || !v.InBatch || v.Statement.Aid != "apr_02" {
		t.Fatalf("batch item: %v %+v", err, v)
	}
	ev.I = ptr(2)
	if _, err := VerifyUpstream(ev, p.key(t), goodLink(), tDecided, tChallenge); UpstreamReasonOf(err) != ReasonStatement {
		t.Fatalf("index out of range: %v", err)
	}
}

// A decision verifies at its own time, whatever the verifier's clock says: a year later nothing changes.
func TestVerifyUpstreamYearOld(t *testing.T) {
	st, _ := sampleStatement().Encode()
	p := edProvider()
	ev := upstreamEv(st, nil, p.sign(t, nil, goodClaims(st, testCID)))
	if time.Since(tDecided) < 365*24*time.Hour {
		t.Skip("the sample decision isn't a year old yet")
	}
	if _, err := VerifyUpstream(ev, p.key(t), goodLink(), tDecided, tChallenge); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyUpstreamRefusals(t *testing.T) {
	st, _ := sampleStatement().Encode()
	other := sampleStatement()
	other.Aid = "apr_99"
	ost, _ := other.Encode()
	p := edProvider()
	es := newProvider(t, JWSES256)
	_, ipriv, _ := ed25519.GenerateKey(rand.Reader)
	impostor := provider{alg: JWSEdDSA, kid: p.kid, priv: ipriv}
	good := func() tokenClaims { return goodClaims(st, testCID) }
	type tc struct {
		name    string
		ev      func() UpstreamEvidence
		key     UpstreamKey
		link    UpstreamLink
		decided time.Time
		reason  UpstreamReason
	}
	with := func(mut func(*tokenClaims)) func() UpstreamEvidence {
		return func() UpstreamEvidence {
			c := good()
			mut(&c)
			return upstreamEv(st, nil, p.sign(t, nil, c))
		}
	}
	hdr := func(h map[string]any) func() UpstreamEvidence {
		return func() UpstreamEvidence { return upstreamEv(st, nil, p.sign(t, h, good())) }
	}
	tampered := func() UpstreamEvidence {
		idt := p.sign(t, nil, good())
		parts := strings.Split(idt, ".")
		c := good()
		c.Sub = "subject-2"
		cb, _ := json.Marshal(c)
		parts[1] = base64.RawURLEncoding.EncodeToString(cb)
		return upstreamEv(st, nil, strings.Join(parts, "."))
	}
	cases := []tc{
		{name: "tampered idt", ev: tampered, reason: ReasonSignature},
		{name: "nonce for another statement", ev: with(func(c *tokenClaims) {
			c.Nonce = UpstreamNonce(UpstreamPurposeApproval, testCID, Challenge(ost))
		}), reason: ReasonNonce},
		{name: "nonce for another challenge", ev: with(func(c *tokenClaims) {
			c.Nonce = UpstreamNonce(UpstreamPurposeApproval, "cch_other", Challenge(st))
		}), reason: ReasonNonce},
		{name: "nonce for another purpose", ev: with(func(c *tokenClaims) {
			c.Nonce = UpstreamNonce("step_up", testCID, Challenge(st))
		}), reason: ReasonNonce},
		{name: "evidence moved to another statement", ev: func() UpstreamEvidence {
			return upstreamEv(ost, nil, p.sign(t, nil, good()))
		}, reason: ReasonNonce},
		{name: "auth_time before the challenge", ev: with(func(c *tokenClaims) {
			c.AuthTime = tChallenge.Add(-UpstreamMaxSkew - time.Second).Unix()
			c.Iat = c.AuthTime + 1
		}), reason: ReasonAuthTimeChallenge},
		{name: "auth_time missing", ev: with(func(c *tokenClaims) { c.AuthTime = 0 }), reason: ReasonAuthTimeMissing},
		{name: "auth_time after the token", ev: with(func(c *tokenClaims) { c.AuthTime = c.Iat + int64(UpstreamMaxSkew/time.Second) + 1 }),
			reason: ReasonAuthTimeFuture},
		{name: "unlinked sub", ev: with(func(c *tokenClaims) { c.Sub = "subject-2" }), reason: ReasonSubject},
		{name: "evidence names another sub", ev: func() UpstreamEvidence {
			e := upstreamEv(st, nil, p.sign(t, nil, good()))
			e.Sub = "subject-2"
			return e
		}, reason: ReasonSubject},
		{name: "other issuer", ev: with(func(c *tokenClaims) { c.Iss = "https://evil.example" }), reason: ReasonIssuer},
		{name: "other audience", ev: with(func(c *tokenClaims) { c.Aud = "other-client" }), reason: ReasonAudience},
		{name: "azp of another client", ev: with(func(c *tokenClaims) { c.Azp = "other-client" }), reason: ReasonAudience},
		{name: "several audiences without azp", ev: with(func(c *tokenClaims) { c.Aud = []string{testClient, "other"} }),
			reason: ReasonAudience},
		{name: "expired at the decision", ev: with(func(c *tokenClaims) { c.Exp = tDecided.Add(-UpstreamMaxSkew - time.Second).Unix() }),
			reason: ReasonExpired},
		{name: "no exp", ev: with(func(c *tokenClaims) { c.Exp = 0 }), reason: ReasonExpired},
		{name: "issued after the decision", ev: with(func(c *tokenClaims) { c.Iat = tDecided.Add(UpstreamMaxSkew + time.Second).Unix() }),
			reason: ReasonIssuedAt},
		{name: "alg none", ev: hdr(map[string]any{"alg": "none"}), reason: ReasonAlg},
		{name: "alg HS256", ev: hdr(map[string]any{"alg": "HS256"}), reason: ReasonAlg},
		{name: "alg that doesn't fit the key", ev: hdr(map[string]any{"alg": JWSES256}), reason: ReasonAlg},
		{name: "crit header", ev: hdr(map[string]any{"crit": []string{"exp"}}), reason: ReasonFormat},
		{name: "kid of another key", ev: hdr(map[string]any{"kid": "ed-2"}), reason: ReasonKey},
		{name: "signed by another key with the same kid", ev: func() UpstreamEvidence {
			return upstreamEv(st, nil, impostor.sign(t, nil, good()))
		}, reason: ReasonSignature},
		{name: "ES256 token checked with an Ed25519 key", ev: func() UpstreamEvidence {
			return upstreamEv(st, nil, es.sign(t, map[string]any{"kid": p.kid}, good()))
		}, reason: ReasonAlg},
		{name: "not a statement", ev: func() UpstreamEvidence { return upstreamEv([]byte{0xa0}, nil, p.sign(t, nil, good())) },
			reason: ReasonStatement},
		{name: "not a JWS", ev: func() UpstreamEvidence { return upstreamEv(st, nil, "a.b") }, reason: ReasonFormat},
		{name: "duplicate claim", ev: func() UpstreamEvidence {
			cb, _ := json.Marshal(good())
			cb = append(cb[:len(cb)-1], `,"sub":"subject-2"}`...)
			return upstreamEv(st, nil, p.sign(t, nil, cb))
		}, reason: ReasonFormat},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key := c.key
			if key.KTY == "" {
				key = p.key(t)
			}
			link := c.link
			if link.Issuer == "" {
				link = goodLink()
			}
			decided := c.decided
			if decided.IsZero() {
				decided = tDecided
			}
			_, err := VerifyUpstream(c.ev(), key, link, decided, tChallenge)
			if !errors.Is(err, ErrUpstream) || UpstreamReasonOf(err) != c.reason {
				t.Fatalf("got %v, want reason %s", err, c.reason)
			}
		})
	}
}

// The sign-in must come after the statement was built (its iat), within the skew.
func TestVerifyUpstreamAuthTimeBeforeStatement(t *testing.T) {
	s := sampleStatement()
	st, _ := s.Encode()
	p := edProvider()
	c := goodClaims(st, testCID)
	c.AuthTime = int64(s.Iat) - int64(UpstreamMaxSkew/time.Second) - 1 // #nosec G115 -- test value
	c.Iat = c.AuthTime + 1
	ev := upstreamEv(st, nil, p.sign(t, nil, c))
	// A challenge created earlier than the statement would allow the sign-in; the statement still refuses it.
	early := time.Unix(c.AuthTime-10, 0)
	if _, err := VerifyUpstream(ev, p.key(t), goodLink(), tDecided, early); UpstreamReasonOf(err) != ReasonAuthTimeStatement {
		t.Fatalf("got %v", err)
	}
}

func TestParseUpstreamKey(t *testing.T) {
	// RFC 7638 §3.1.
	rfc := []byte(`{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}`)
	k, err := ParseUpstreamKey(rfc)
	if err != nil {
		t.Fatal(err)
	}
	if k.Thumbprint() != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Fatalf("thumbprint %s", k.Thumbprint())
	}
	for name, raw := range map[string]string{
		"private":       `{"kty":"OKP","crv":"Ed25519","x":"` + enc(make([]byte, 32)) + `","d":"AA"}`,
		"small rsa":     `{"kty":"RSA","n":"` + enc(bytes.Repeat([]byte{0xff}, 128)) + `","e":"AQAB"}`,
		"even exponent": `{"kty":"RSA","n":"` + enc(bytes.Repeat([]byte{0xff}, 256)) + `","e":"Ag"}`,
		"curve":         `{"kty":"EC","crv":"P-384","x":"AA","y":"AA"}`,
		"off curve":     `{"kty":"EC","crv":"P-256","x":"` + enc(make([]byte, 32)) + `","y":"` + enc(make([]byte, 32)) + `"}`,
		"hmac":          `{"kty":"oct","k":"AA"}`,
		"use enc":       `{"kty":"OKP","crv":"Ed25519","use":"enc","x":"` + enc(make([]byte, 32)) + `"}`,
		"alg HS256":     `{"kty":"OKP","crv":"Ed25519","alg":"HS256","x":"` + enc(make([]byte, 32)) + `"}`,
		"duplicate":     `{"kty":"OKP","crv":"Ed25519","x":"` + enc(make([]byte, 32)) + `","x":"AA"}`,
		"padding":       `{"kty":"OKP","crv":"Ed25519","x":"` + enc(make([]byte, 32)) + `="}`,
	} {
		if _, err := ParseUpstreamKey([]byte(raw)); UpstreamReasonOf(err) != ReasonKey {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDecisionEvidenceEncoding(t *testing.T) {
	st, _ := sampleStatement().Encode()
	ed := edPasskey()
	ed.cose = coseKey(t, ed.priv.Public(), AlgEd25519)
	wa := ed.assert(t, st, nil, assertOpts{})
	r1, _ := wa.Encode()
	// A passkey decision encodes as its single evidence map.
	b, err := DecisionEvidence{{WebAuthn: &wa}}.Encode()
	if err != nil || !bytes.Equal(b, r1) {
		t.Fatalf("webauthn-only set: %v", err)
	}
	d, err := DecodeDecisionEvidence(r1)
	if err != nil || len(d) != 1 || d[0].Kind() != KindWebAuthn {
		t.Fatalf("decode single evidence: %v", err)
	}
	up := upstreamEv(st, nil, edProvider().sign(t, nil, goodClaims(st, testCID)))
	dual := DecisionEvidence{{Upstream: &up}, {WebAuthn: &wa}}
	b, err = dual.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeDecisionEvidence(b)
	if err != nil || len(got) != 2 || got[0].Kind() != KindUpstream || got[1].Kind() != KindWebAuthn ||
		got[0].Upstream.IDT != up.IDT || !bytes.Equal(got[1].WebAuthn.WA.Sig, wa.WA.Sig) {
		t.Fatalf("dual round trip: %v", err)
	}
	single, _ := DecisionEvidence{{Upstream: &up}}.Encode()
	if got, err := DecodeDecisionEvidence(single); err != nil || len(got) != 1 || got[0].Kind() != KindUpstream {
		t.Fatalf("upstream-only set: %v", err)
	}
	for name, d := range map[string]DecisionEvidence{
		"empty":    {},
		"repeated": {{Upstream: &up}, {Upstream: &up}},
		"both":     {{Upstream: &up, WebAuthn: &wa}},
		"three":    {{Upstream: &up}, {WebAuthn: &wa}, {WebAuthn: &wa}},
	} {
		if _, err := d.Encode(); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	// A bare upstream map isn't a decision evidence: the set is an array.
	bare, _ := up.Encode()
	if _, err := DecodeDecisionEvidence(bare); err == nil {
		t.Error("bare upstream map decoded")
	}
}
