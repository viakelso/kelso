package webauthn_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

var yes = true

var rp = webauthn.RelyingParty{ID: "kelso.example.org", Origin: "https://kelso.example.org", Name: "kelso"}

func user() webauthn.User {
	return webauthn.User{Handle: []byte("usr_0123456789abcdefghijklmn"), Name: "owner", DisplayName: "Owner"}
}

func register(t *testing.T, k *webauthntest.Key, o ...webauthntest.Options) (webauthn.Credential, error) {
	t.Helper()
	ch := webauthn.NewChallenge()
	opts, err := rp.CreationOptions(ch, user(), nil, 60000)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := k.Register(opts, o...)
	if err != nil {
		t.Fatal(err)
	}
	return rp.VerifyRegistration(ch, resp)
}

func TestRegisterAndAssert(t *testing.T) {
	for _, alg := range []webauthntest.Alg{webauthntest.ES256, webauthntest.Ed25519} {
		k := webauthntest.New(rp.Origin, rp.ID, alg)
		c, err := register(t, k)
		if err != nil {
			t.Fatalf("alg %d: register: %v", alg, err)
		}
		if !bytes.Equal(c.ID, k.CredentialID) || !bytes.Equal(c.PublicKey, k.COSEKey()) || c.Alg != int32(alg) || c.SignCount != 1 {
			t.Fatalf("alg %d: credential %+v", alg, c)
		}
		if !bytes.Equal(k.UserHandle, user().Handle) {
			t.Fatalf("user handle %q", k.UserHandle)
		}
		for i := range 3 {
			ch := webauthn.NewChallenge()
			opts, err := rp.RequestOptions(ch, nil, 60000)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := k.Assert(opts)
			if err != nil {
				t.Fatal(err)
			}
			a, err := webauthn.ParseAssertion(resp)
			if err != nil {
				t.Fatal(err)
			}
			v, err := rp.VerifyAssertion(ch, a, c)
			if err != nil {
				t.Fatalf("alg %d: assertion %d: %v", alg, i, err)
			}
			c.SignCount = v.SignCount
		}
	}
}

func TestOptionsShape(t *testing.T) {
	ch := webauthn.NewChallenge()
	b, err := rp.CreationOptions(ch, user(), []webauthn.Descriptor{{ID: []byte{1, 2}, Transports: []string{"usb"}}}, 60000)
	if err != nil {
		t.Fatal(err)
	}
	var o map[string]any
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	sel := o["authenticatorSelection"].(map[string]any)
	if sel["userVerification"] != "required" || sel["residentKey"] != "required" || o["attestation"] != "none" ||
		o["rp"].(map[string]any)["id"] != rp.ID {
		t.Fatalf("creation options %s", b)
	}
	algs := []float64{}
	for _, p := range o["pubKeyCredParams"].([]any) {
		algs = append(algs, p.(map[string]any)["alg"].(float64))
	}
	if len(algs) != 3 || algs[0] != -7 {
		t.Fatalf("algs %v", algs)
	}
	b, err = rp.RequestOptions(ch, nil, 60000)
	if err != nil {
		t.Fatal(err)
	}
	o = nil
	_ = json.Unmarshal(b, &o)
	if o["userVerification"] != "required" || o["rpId"] != rp.ID || o["allowCredentials"] != nil {
		t.Fatalf("request options %s", b)
	}
}

func TestRegistrationRefusals(t *testing.T) {
	cases := []struct {
		name string
		opt  webauthntest.Options
		want webauthn.Reason
	}{
		{"wrong origin", webauthntest.Options{Origin: "https://evil.example"}, webauthn.ReasonOrigin},
		{"origin with default port", webauthntest.Options{Origin: "https://kelso.example.org:443"}, webauthn.ReasonOrigin},
		{"origin upper case", webauthntest.Options{Origin: "https://KELSO.example.org"}, webauthn.ReasonOrigin},
		{"sub-origin", webauthntest.Options{Origin: "https://a.kelso.example.org"}, webauthn.ReasonOrigin},
		{"wrong rp id", webauthntest.Options{RPID: "evil.example"}, webauthn.ReasonRPID},
		{"parent rp id", webauthntest.Options{RPID: "example.org"}, webauthn.ReasonRPID},
		{"no user verification", webauthntest.Options{NoUV: true}, webauthn.ReasonUserVerified},
		{"no user presence", webauthntest.Options{NoUP: true}, webauthn.ReasonUserPresence},
		{"get instead of create", webauthntest.Options{Type: "webauthn.get"}, webauthn.ReasonType},
		{"other challenge", webauthntest.Options{Challenge: []byte("0123456789abcdef0123456789abcdef")}, webauthn.ReasonChallenge},
		{"cross origin", webauthntest.Options{CrossOrigin: true}, webauthn.ReasonOrigin},
		{"backed up but not backup eligible", webauthntest.Options{BS: &yes}, webauthn.ReasonBackup},
		{"tpm attestation", webauthntest.Options{Format: "tpm"}, webauthn.ReasonAttestation},
		{"android-safetynet attestation", webauthntest.Options{Format: "android-safetynet"}, webauthn.ReasonAttestation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := register(t, webauthntest.New(rp.Origin, rp.ID, webauthntest.ES256), tc.opt)
			if webauthn.ReasonOf(err) != tc.want {
				t.Fatalf("err = %v, want reason %s", err, tc.want)
			}
		})
	}
}

func TestAssertionRefusals(t *testing.T) {
	k := webauthntest.New(rp.Origin, rp.ID, webauthntest.ES256)
	c, err := register(t, k)
	if err != nil {
		t.Fatal(err)
	}
	other := webauthntest.New(rp.Origin, rp.ID, webauthntest.ES256)
	oc, err := register(t, other)
	if err != nil {
		t.Fatal(err)
	}
	zero := uint32(0)
	cases := []struct {
		name   string
		opt    webauthntest.Options
		mutate func(a *webauthn.Assertion, c *webauthn.Credential)
		want   webauthn.Reason
	}{
		{"wrong origin", webauthntest.Options{Origin: "https://evil.example"}, nil, webauthn.ReasonOrigin},
		{"wrong rp id", webauthntest.Options{RPID: "evil.example"}, nil, webauthn.ReasonRPID},
		{"no user verification", webauthntest.Options{NoUV: true}, nil, webauthn.ReasonUserVerified},
		{"no user presence", webauthntest.Options{NoUP: true}, nil, webauthn.ReasonUserPresence},
		{"create instead of get", webauthntest.Options{Type: "webauthn.create"}, nil, webauthn.ReasonType},
		{"other challenge", webauthntest.Options{Challenge: []byte("0123456789abcdef0123456789abcdef")}, nil, webauthn.ReasonChallenge},
		{"cross origin", webauthntest.Options{CrossOrigin: true}, nil, webauthn.ReasonOrigin},
		{"replayed counter", webauthntest.Options{KeepCounter: true}, nil, webauthn.ReasonCounter},
		{"counter reset", webauthntest.Options{Counter: &zero}, nil, webauthn.ReasonCounter},
		{"tampered signature", webauthntest.Options{}, func(a *webauthn.Assertion, _ *webauthn.Credential) { a.Signature[len(a.Signature)-1] ^= 1 }, webauthn.ReasonSignature},
		{"tampered client data", webauthntest.Options{}, func(a *webauthn.Assertion, _ *webauthn.Credential) {
			a.ClientDataJSON = bytes.Replace(a.ClientDataJSON, []byte(`"crossOrigin":false`), []byte(`"crossOrigin":false `), 1)
		}, webauthn.ReasonSignature},
		{"other credential's key", webauthntest.Options{}, func(_ *webauthn.Assertion, c *webauthn.Credential) {
			c.PublicKey = oc.PublicKey
		}, webauthn.ReasonSignature},
		{"other credential id", webauthntest.Options{}, func(a *webauthn.Assertion, _ *webauthn.Credential) { a.CredentialID = oc.ID }, webauthn.ReasonCredential},
		{"backed up but not backup eligible", webauthntest.Options{BS: &yes}, nil, webauthn.ReasonBackup},
		{"became backup eligible", webauthntest.Options{BE: &yes}, nil, webauthn.ReasonBackup},
		{"short authenticator data", webauthntest.Options{}, func(a *webauthn.Assertion, _ *webauthn.Credential) { a.AuthenticatorData = a.AuthenticatorData[:36] }, webauthn.ReasonMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ch := webauthn.NewChallenge()
			opts, _ := rp.RequestOptions(ch, nil, 0)
			ra, err := k.AssertRaw(opts, tc.opt)
			if err != nil {
				t.Fatal(err)
			}
			a := webauthn.Assertion(ra)
			cc := c
			cc.SignCount = k.Counter - 1 // as stored after the previous ceremony
			if tc.opt.KeepCounter || tc.opt.Counter != nil {
				cc.SignCount = 5
				k.Counter = 5
				ra, _ = k.AssertRaw(opts, tc.opt)
				a = webauthn.Assertion(ra)
			}
			if tc.mutate != nil {
				tc.mutate(&a, &cc)
			}
			_, err = rp.VerifyAssertion(ch, a, cc)
			if webauthn.ReasonOf(err) != tc.want {
				t.Fatalf("err = %v, want reason %s", err, tc.want)
			}
			if err != nil && bytes.Contains([]byte(err.Error()), []byte(b64(ch))) {
				t.Fatal("error message quotes the challenge")
			}
		})
	}
}

func TestErrorIs(t *testing.T) {
	err := error(&webauthn.Error{Reason: webauthn.ReasonOrigin})
	if !errors.Is(err, &webauthn.Error{Reason: webauthn.ReasonOrigin}) || errors.Is(err, &webauthn.Error{Reason: webauthn.ReasonRPID}) {
		t.Fatal("errors.Is by reason")
	}
}

func TestKeyAlgorithms(t *testing.T) {
	k := webauthntest.New(rp.Origin, rp.ID, webauthntest.ES256)
	c, err := register(t, k)
	if err != nil {
		t.Fatal(err)
	}
	// An RS256 key and an ES384 label on a P-256 key are refused.
	var m map[int]any
	if err := webauthncbor.Unmarshal(c.PublicKey, &m); err != nil {
		t.Fatal(err)
	}
	m[3] = -35
	es384, _ := webauthncbor.Marshal(m)
	rsa, _ := webauthncbor.Marshal(map[int]any{1: 3, 3: -257, -1: bytes.Repeat([]byte{0xff}, 256), -2: []byte{1, 0, 1}})
	for name, key := range map[string][]byte{"es384 label": es384, "rs256": rsa, "garbage": {0xa1, 0x01}} {
		ch := webauthn.NewChallenge()
		opts, _ := rp.RequestOptions(ch, nil, 0)
		ra, _ := k.AssertRaw(opts)
		cc := c
		cc.PublicKey = key
		cc.SignCount = 0
		if _, err := rp.VerifyAssertion(ch, webauthn.Assertion(ra), cc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRelyingPartyValidate(t *testing.T) {
	for _, tc := range []struct {
		rp webauthn.RelyingParty
		ok bool
	}{
		{rp, true},
		{webauthn.RelyingParty{ID: "example.org", Origin: "https://kelso.example.org"}, true},
		{webauthn.RelyingParty{ID: "localhost", Origin: "http://localhost:8080"}, true},
		{webauthn.RelyingParty{ID: "kelso.example.org", Origin: "http://kelso.example.org"}, false},
		{webauthn.RelyingParty{ID: "other.org", Origin: "https://kelso.example.org"}, false},
		{webauthn.RelyingParty{ID: "127.0.0.1", Origin: "https://127.0.0.1"}, false},
		{webauthn.RelyingParty{ID: "kelso.example.org", Origin: "https://kelso.example.org/"}, false},
		{webauthn.RelyingParty{ID: "le.org", Origin: "https://kelso.example.org"}, false},
	} {
		if err := tc.rp.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.rp, err)
		}
	}
}

func TestParseAssertion(t *testing.T) {
	k := webauthntest.New(rp.Origin, rp.ID, webauthntest.ES256)
	opts, _ := rp.RequestOptions(webauthn.NewChallenge(), nil, 0)
	good, _ := k.Assert(opts)
	if _, err := webauthn.ParseAssertion(good); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"not json":     "{",
		"wrong type":   `{"id":"AQ","rawId":"AQ","type":"password","response":{"clientDataJSON":"e30","authenticatorData":"AA","signature":"AA"}}`,
		"id mismatch":  `{"id":"AQ","rawId":"Ag","type":"public-key","response":{"clientDataJSON":"e30","authenticatorData":"AA","signature":"AA"}}`,
		"bad base64":   `{"id":"A$","rawId":"A$","type":"public-key","response":{"clientDataJSON":"e30","authenticatorData":"AA","signature":"AA"}}`,
		"no signature": `{"id":"AQ","rawId":"AQ","type":"public-key","response":{"clientDataJSON":"e30","authenticatorData":"AA"}}`,
		"short ad":     `{"id":"AQ","rawId":"AQ","type":"public-key","response":{"clientDataJSON":"e30","authenticatorData":"AA","signature":"AA"}}`,
	} {
		if _, err := webauthn.ParseAssertion([]byte(s)); webauthn.ReasonOf(err) != webauthn.ReasonMalformed {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// A synced passkey (BE and BS set) registers with its flags; BS may change later, BE may not.
func TestBackupFlags(t *testing.T) {
	k := webauthntest.New(rp.Origin, rp.ID, webauthntest.ES256)
	k.BackupEligible, k.BackupState = true, true
	c, err := register(t, k)
	if err != nil {
		t.Fatal(err)
	}
	if !c.BackupEligible || !c.BackupState {
		t.Fatalf("credential flags %+v", c)
	}
	no := false
	for _, o := range []webauthntest.Options{{}, {BS: &no}} {
		ch := webauthn.NewChallenge()
		opts, _ := rp.RequestOptions(ch, nil, 0)
		ra, _ := k.AssertRaw(opts, o)
		v, err := rp.VerifyAssertion(ch, webauthn.Assertion(ra), c)
		if err != nil {
			t.Fatal(err)
		}
		if v.BackupState != (o.BS == nil) {
			t.Fatalf("backup state %v", v.BackupState)
		}
		c.SignCount = v.SignCount
	}
	ch := webauthn.NewChallenge()
	opts, _ := rp.RequestOptions(ch, nil, 0)
	ra, _ := k.AssertRaw(opts, webauthntest.Options{BE: &no, BS: &no})
	if _, err := rp.VerifyAssertion(ch, webauthn.Assertion(ra), c); webauthn.ReasonOf(err) != webauthn.ReasonBackup {
		t.Fatalf("lost backup eligibility: %v", err)
	}
}
