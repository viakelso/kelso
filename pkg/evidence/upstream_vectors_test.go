package evidence

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

const upstreamVectorFile = "../../api/testvectors/upstream-evidence.json"

type nonceVector struct {
	Purpose     string `json:"purpose"`
	ChallengeID string `json:"challenge_id"`
	Bound       string `json:"bound"`
	Nonce       string `json:"nonce"`
}

type upstreamLinkVector struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	ClientID string `json:"client_id"`
}

type upstreamCase struct {
	Name               string             `json:"name"`
	Key                string             `json:"key"` // a name in keys
	Link               upstreamLinkVector `json:"link"`
	DecidedAt          string             `json:"decided_at"`           // RFC 3339, the approval.decided entry's time
	ChallengeCreatedAt string             `json:"challenge_created_at"` // RFC 3339
	Evidence           string             `json:"evidence"`             // dCBOR decision-evidence
	Valid              bool               `json:"valid"`
	Reason             string             `json:"reason,omitempty"` // the reason a conforming verifier gives
}

type upstreamPasskeyVector struct {
	Alg          int    `json:"alg"`
	COSEKey      string `json:"cose_key"`
	CredentialID string `json:"credential_id"`
	RPID         string `json:"rp_id"`
	Origin       string `json:"origin"`
}

type upstreamFile struct {
	Description string                     `json:"description"`
	Nonces      []nonceVector              `json:"nonces"`
	Statement   string                     `json:"statement"`
	Batch       string                     `json:"batch"`
	Keys        map[string]json.RawMessage `json:"keys"`
	Thumbprints map[string]string          `json:"thumbprints"`
	Passkey     upstreamPasskeyVector      `json:"passkey"` // the WebAuthn half of the dual evidence
	Cases       []upstreamCase             `json:"cases"`
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// buildUpstreamVectors builds the vector file. Ed25519 cases are deterministic and are compared byte for byte; the
// ES256 case is fixed once and only verified.
func buildUpstreamVectors(t *testing.T, es provider) upstreamFile {
	st, _ := sampleStatement().Encode()
	bt, _ := batchStatements().Encode()
	ed := edProvider()
	pk := edPasskey()
	pk.cose = coseKey(t, pk.priv.Public(), AlgEd25519)
	f := upstreamFile{
		Description: "Upstream evidence (api/cddl/approval.cddl, ADR-0027 §2 and §5). nonce = base64url(SHA-256(\"" + UpstreamNonceTag +
			"\" || lp(purpose) || lp(challenge_id) || bound)), lp a 4-byte big-endian length; an approval's purpose is \"approval\" " +
			"and its bound SHA-256(\"kelso-approval-v2\" || st). Each case's evidence is a dCBOR decision-evidence (an array, or " +
			"the single WebAuthn map), checked at decided_at (never the verifier's clock) with the named JWK, the link, and the " +
			"challenge's creation, allowing a skew of 120 s; valid=false cases must be refused, with reason as a conforming " +
			"verifier names it. Binary values are hex.",
		Statement: hex.EncodeToString(st), Batch: hex.EncodeToString(bt),
		Keys:        map[string]json.RawMessage{"ed25519": ed.jwk, "es256": es.jwk},
		Thumbprints: map[string]string{"ed25519": ed.key(t).Thumbprint(), "es256": es.key(t).Thumbprint()},
		Passkey: upstreamPasskeyVector{Alg: AlgEd25519, COSEKey: hex.EncodeToString(pk.cose),
			CredentialID: hex.EncodeToString(pk.cred), RPID: rpID, Origin: origin},
	}
	for _, n := range []struct {
		purpose, cid string
		bound        []byte
	}{
		{UpstreamPurposeApproval, testCID, Challenge(st)},
		{UpstreamPurposeApproval, testCID, Challenge(bt)},
		{"step_up", "cch_01stepup", h32("request")},
	} {
		f.Nonces = append(f.Nonces, nonceVector{Purpose: n.purpose, ChallengeID: n.cid, Bound: hex.EncodeToString(n.bound),
			Nonce: UpstreamNonce(n.purpose, n.cid, n.bound)})
	}
	link := upstreamLinkVector{Issuer: testIssuer, Subject: testSub, ClientID: testClient}
	add := func(name, key string, d DecisionEvidence, decided time.Time, reason UpstreamReason) {
		b, err := d.Encode()
		if err != nil {
			t.Fatal(err)
		}
		f.Cases = append(f.Cases, upstreamCase{Name: name, Key: key, Link: link, DecidedAt: rfc3339(decided),
			ChallengeCreatedAt: rfc3339(tChallenge), Evidence: hex.EncodeToString(b), Valid: reason == "", Reason: string(reason)})
	}
	one := func(p provider, stb []byte, i *uint, c tokenClaims) DecisionEvidence {
		u := upstreamEv(stb, i, p.sign(t, nil, c))
		return DecisionEvidence{{Upstream: &u}}
	}
	good := goodClaims(st, testCID)
	add("ed25519-statement", "ed25519", one(ed, st, nil, good), tDecided, "")
	add("es256-statement", "es256", one(es, st, nil, good), tDecided, "")
	add("ed25519-batch-item-1", "ed25519", one(ed, bt, ptr(1), goodClaims(bt, testCID)), tDecided, "")
	// A decision a year older than the others verifies at its own time, like any other.
	year := int64(365 * 24 * 3600)
	old := sampleStatement()
	old.Iat, old.Exp = old.Iat-uint64(year), old.Exp-uint64(year) // #nosec G115 -- test values
	ost0, _ := old.Encode()
	oc := goodClaims(ost0, testCID)
	oc.Exp, oc.Iat, oc.AuthTime = oc.Exp-year, oc.Iat-year, oc.AuthTime-year
	addAt := func(name string, d DecisionEvidence, decided, created time.Time) {
		b, err := d.Encode()
		if err != nil {
			t.Fatal(err)
		}
		f.Cases = append(f.Cases, upstreamCase{Name: name, Key: "ed25519", Link: link, DecidedAt: rfc3339(decided),
			ChallengeCreatedAt: rfc3339(created), Evidence: hex.EncodeToString(b), Valid: true})
	}
	addAt("year-old-decision", one(ed, ost0, nil, oc), tDecided.Add(-time.Duration(year)*time.Second),
		tChallenge.Add(-time.Duration(year)*time.Second))
	u := upstreamEv(st, nil, ed.sign(t, nil, good))
	wa := pk.assert(t, st, nil, assertOpts{})
	add("dual-floor-evidence", "ed25519", DecisionEvidence{{Upstream: &u}, {WebAuthn: &wa}}, tDecided, "")

	tamper := func(c tokenClaims, mut func(*tokenClaims)) tokenClaims { mut(&c); return c }
	other := sampleStatement()
	other.Aid = "apr_99"
	ost, _ := other.Encode()
	add("nonce-for-another-statement", "ed25519", one(ed, st, nil, tamper(good, func(c *tokenClaims) {
		c.Nonce = UpstreamNonce(UpstreamPurposeApproval, testCID, Challenge(ost))
	})), tDecided, ReasonNonce)
	add("auth-time-before-challenge", "ed25519", one(ed, st, nil, tamper(good, func(c *tokenClaims) {
		c.AuthTime = tChallenge.Add(-UpstreamMaxSkew - time.Second).Unix()
	})), tDecided, ReasonAuthTimeChallenge)
	add("auth-time-missing", "ed25519", one(ed, st, nil, tamper(good, func(c *tokenClaims) { c.AuthTime = 0 })), tDecided,
		ReasonAuthTimeMissing)
	add("unlinked-sub", "ed25519", one(ed, st, nil, tamper(good, func(c *tokenClaims) { c.Sub = "subject-2" })), tDecided, ReasonSubject)
	add("other-audience", "ed25519", one(ed, st, nil, tamper(good, func(c *tokenClaims) { c.Aud = "other-client" })), tDecided,
		ReasonAudience)
	add("expired-at-decision", "ed25519", one(ed, st, nil, good), time.Unix(good.Exp, 0).Add(UpstreamMaxSkew+time.Second), ReasonExpired)
	tam := upstreamEv(st, nil, ed.sign(t, nil, good))
	tam.IDT = tam.IDT[:len(tam.IDT)-3] + flipB64(tam.IDT[len(tam.IDT)-3:])
	add("tampered-signature", "ed25519", DecisionEvidence{{Upstream: &tam}}, tDecided, ReasonSignature)
	add("wrong-key", "es256", one(ed, st, nil, good), tDecided, ReasonAlg)
	// A floor action's statement (floor: true) confirmed by both evidences, as floor_passkey asks.
	fs := sampleStatement()
	fs.Floor = true
	fst, _ := fs.Encode()
	fu := upstreamEv(fst, nil, ed.sign(t, nil, goodClaims(fst, testCID)))
	fw := pk.assert(t, fst, nil, assertOpts{})
	add("dual-evidence-floor-statement", "ed25519", DecisionEvidence{{Upstream: &fu}, {WebAuthn: &fw}}, tDecided, "")
	return f
}

// flipB64 changes a base64url tail to another valid one.
func flipB64(s string) string {
	b := []byte(s)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return string(b)
}

func TestUpstreamVectors(t *testing.T) {
	if *updateVectors {
		f := buildUpstreamVectors(t, newProvider(t, JWSES256))
		b, _ := json.MarshalIndent(f, "", "  ")
		if err := os.WriteFile(upstreamVectorFile, append(b, '\n'), 0o644); err != nil { //nolint:gosec // shared test data
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(upstreamVectorFile)
	if err != nil {
		t.Fatalf("read vectors (run go test -update-vectors once): %v", err)
	}
	var f upstreamFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	// Deterministic parts are reproduced byte for byte (the ES256 key and token are fixed once).
	again := buildUpstreamVectors(t, newProvider(t, JWSES256))
	if again.Statement != f.Statement || again.Batch != f.Batch {
		t.Fatal("statement encoding changed")
	}
	for i, n := range again.Nonces {
		if i >= len(f.Nonces) || f.Nonces[i] != n {
			t.Fatalf("nonce vector %d changed", i)
		}
	}
	for i, c := range again.Cases {
		if c.Key == "ed25519" && (i >= len(f.Cases) || f.Cases[i] != c) {
			t.Fatalf("case %s changed", c.Name)
		}
	}
	keys := map[string]UpstreamKey{}
	for name, j := range f.Keys {
		k, err := ParseUpstreamKey(j)
		if err != nil || k.Thumbprint() != f.Thumbprints[name] {
			t.Fatalf("key %s: %v", name, err)
		}
		keys[name] = k
	}
	ck, _ := hex.DecodeString(f.Passkey.COSEKey)
	cred, _ := hex.DecodeString(f.Passkey.CredentialID)
	pkey := Key{CredentialID: cred, COSEKey: ck, Alg: f.Passkey.Alg, RPID: f.Passkey.RPID, Origin: f.Passkey.Origin}
	for _, c := range f.Cases {
		b, _ := hex.DecodeString(c.Evidence)
		d, err := DecodeDecisionEvidence(b)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		decided, _ := time.Parse(time.RFC3339, c.DecidedAt)
		created, _ := time.Parse(time.RFC3339, c.ChallengeCreatedAt)
		link := UpstreamLink{Issuer: c.Link.Issuer, Subject: c.Link.Subject, ClientID: c.Link.ClientID}
		var verr error
		for _, it := range d {
			if it.Upstream != nil {
				_, err = VerifyUpstream(*it.Upstream, keys[c.Key], link, decided, created)
			} else {
				_, err = VerifyAssertion(*it.WebAuthn, pkey)
			}
			if err != nil && verr == nil {
				verr = err
			}
		}
		if (verr == nil) != c.Valid || (!c.Valid && string(UpstreamReasonOf(verr)) != c.Reason) {
			t.Errorf("%s: err=%v valid=%v reason=%s", c.Name, verr, c.Valid, c.Reason)
		}
	}
}
