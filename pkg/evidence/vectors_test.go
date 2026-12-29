package evidence

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const vectorFile = "../../api/testvectors/approval.json"

type evidenceVector struct {
	Name         string `json:"name"`
	Alg          int    `json:"alg"`
	COSEKey      string `json:"cose_key"`
	CredentialID string `json:"credential_id"`
	RPID         string `json:"rp_id"`
	Origin       string `json:"origin"`
	Evidence     string `json:"evidence"` // dCBOR evidence map, as carried in appr and the audit log
	Valid        bool   `json:"valid"`
}

type approvalFile struct {
	Description string           `json:"description"`
	Statement   string           `json:"statement"`
	Challenge   string           `json:"challenge"`
	Batch       string           `json:"batch"`
	BatchChal   string           `json:"batch_challenge"`
	Floor       string           `json:"floor_statement"` // the statement of a floor action (floor: true)
	FloorChal   string           `json:"floor_challenge"`
	Evidence    []evidenceVector `json:"evidence"`
}

func edPasskey() passkey {
	s := sha256.Sum256([]byte("kelso-testvector\x00passkey-ed25519"))
	priv := ed25519.NewKeyFromSeed(s[:])
	return passkey{alg: AlgEd25519, priv: priv, cred: []byte("cred-ed25519")}
}

func batchStatements() Batch {
	a, b := sampleStatement(), sampleStatement()
	b.Aid, b.Nonce, b.RH, b.BH, b.N = "apr_02", bytes.Repeat([]byte{0x33}, 16), nil, nil, 3
	return Batch{V: Version, Items: []Statement{a, b}}
}

func TestVectors(t *testing.T) {
	st, _ := sampleStatement().Encode()
	bt, _ := batchStatements().Encode()
	floor := sampleStatement()
	floor.Floor = true
	ft, _ := floor.Encode()
	if *updateVectors {
		f := approvalFile{
			Description: "Approval statement v2 (api/cddl/approval.cddl): statement and batch are deterministic CBOR; challenge = " +
				"SHA-256(\"kelso-approval-v2\" || st). Evidence items are WebAuthn assertions (type webauthn.get, origin, rpIdHash, " +
				"UP and UV) over the challenge; valid=false items must be refused. floor_statement is a floor action's statement (ADR-0027 §7: floor: true; absent from every other statement). Binary values are hex.",
			Statement: hex.EncodeToString(st), Challenge: hex.EncodeToString(Challenge(st)),
			Batch: hex.EncodeToString(bt), BatchChal: hex.EncodeToString(Challenge(bt)),
			Floor: hex.EncodeToString(ft), FloorChal: hex.EncodeToString(Challenge(ft)),
		}
		ed := edPasskey()
		ed.cose = coseKey(t, ed.priv.Public(), AlgEd25519)
		es := newPasskey(t, AlgES256)
		for _, c := range []struct {
			name  string
			p     passkey
			st    []byte
			idx   *uint
			o     assertOpts
			valid bool
		}{
			{"ed25519-statement", ed, st, nil, assertOpts{}, true},
			{"es256-statement", es, st, nil, assertOpts{}, true},
			{"ed25519-batch-item-1", ed, bt, ptr(1), assertOpts{}, true},
			{"wrong-origin", ed, st, nil, assertOpts{origin: "https://evil.example"}, false},
			{"no-user-verification", ed, st, nil, assertOpts{flags: FlagUP}, false},
		} {
			ev := c.p.assert(t, c.st, c.idx, c.o)
			eb, err := ev.Encode()
			if err != nil {
				t.Fatal(err)
			}
			f.Evidence = append(f.Evidence, evidenceVector{Name: c.name, Alg: c.p.alg, COSEKey: hex.EncodeToString(c.p.cose),
				CredentialID: hex.EncodeToString(c.p.cred), RPID: rpID, Origin: origin, Evidence: hex.EncodeToString(eb), Valid: c.valid})
		}
		b, _ := json.MarshalIndent(f, "", "  ")
		if err := os.WriteFile(vectorFile, append(b, '\n'), 0o644); err != nil { //nolint:gosec // shared test data
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatalf("read vectors (run go test -update-vectors once): %v", err)
	}
	var f approvalFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Statement != hex.EncodeToString(st) || f.Batch != hex.EncodeToString(bt) ||
		f.Challenge != hex.EncodeToString(Challenge(st)) || f.BatchChal != hex.EncodeToString(Challenge(bt)) {
		t.Fatal("statement encoding or challenge changed")
	}
	if f.Floor != hex.EncodeToString(ft) || f.FloorChal != hex.EncodeToString(Challenge(ft)) {
		t.Fatal("floor statement encoding or challenge changed")
	}
	if len(f.Evidence) == 0 {
		t.Fatal("no evidence vectors")
	}
	for _, v := range f.Evidence {
		eb, _ := hex.DecodeString(v.Evidence)
		ev, err := DecodeEvidence(eb)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		ck, _ := hex.DecodeString(v.COSEKey)
		cred, _ := hex.DecodeString(v.CredentialID)
		_, err = VerifyAssertion(ev, Key{CredentialID: cred, COSEKey: ck, Alg: v.Alg, RPID: v.RPID, Origin: v.Origin})
		if (err == nil) != v.Valid {
			t.Errorf("%s: err=%v valid=%v", v.Name, err, v.Valid)
		}
	}
}

func FuzzVerifyAssertion(f *testing.F) {
	ed := edPasskey()
	ed.cose = coseKey(f, ed.priv.Public(), AlgEd25519)
	st, _ := sampleStatement().Encode()
	good, _ := ed.assert(f, st, nil, assertOpts{}).Encode()
	f.Add(good)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		ev, err := DecodeEvidence(b)
		if err != nil {
			return
		}
		if _, err := VerifyAssertion(ev, ed.key()); err == nil {
			// Ed25519 is deterministic and the encoding canonical: only the seed can verify unchanged...
			// except that the fuzzer may keep the signed parts and change unsigned ones (who). Signed parts must match.
			var seed Evidence
			seed, _ = DecodeEvidence(good)
			if !bytes.Equal(ev.ST, seed.ST) || !bytes.Equal(ev.WA.AD, seed.WA.AD) || !bytes.Equal(ev.WA.CDJ, seed.WA.CDJ) {
				t.Fatal("verified evidence over different signed data")
			}
		}
	})
}

func FuzzParseAuthenticatorData(f *testing.F) {
	f.Add(authData(rpID, FlagUP|FlagUV, 1))
	f.Add(append(authData(rpID, FlagUP|FlagUV|FlagED, 1), 0xa0))
	f.Fuzz(func(t *testing.T, b []byte) {
		ad, err := ParseAuthenticatorData(b)
		if err == nil && (len(b) < 37 || ad.Flags != b[32]) {
			t.Fatal("inconsistent parse")
		}
	})
}

func FuzzParsePublicKey(f *testing.F) {
	ec := newPasskey(f, AlgES256)
	ed := newPasskey(f, AlgEd25519)
	f.Add(ec.cose)
	f.Add(ed.cose)
	f.Fuzz(func(t *testing.T, b []byte) {
		pub, alg, err := ParsePublicKey(b)
		if err != nil {
			return
		}
		switch k := pub.(type) {
		case *ecdsa.PublicKey:
			if alg != AlgES256 || !k.Curve.IsOnCurve(k.X, k.Y) { //nolint:staticcheck // checking the parser's result
				t.Fatal("bad EC key accepted")
			}
		case ed25519.PublicKey:
			if len(k) != ed25519.PublicKeySize {
				t.Fatal("bad Ed25519 key accepted")
			}
		}
	})
}

func FuzzCheckClientData(f *testing.F) {
	st, _ := sampleStatement().Encode()
	ch := Challenge(st)
	ed := edPasskey()
	f.Add(ed.assert(f, st, nil, assertOpts{}).WA.CDJ)
	f.Fuzz(func(t *testing.T, cdj []byte) {
		_ = checkClientData(cdj, ch, origin)
	})
}

func FuzzDecodeStatement(f *testing.F) {
	st, _ := sampleStatement().Encode()
	bt, _ := batchStatements().Encode()
	f.Add(st)
	f.Add(bt)
	f.Fuzz(func(t *testing.T, b []byte) {
		if s, err := DecodeStatement(b); err == nil {
			again, err := s.Encode()
			if err != nil || !bytes.Equal(again, b) {
				t.Fatal("accepted a non-canonical statement")
			}
		}
		_, _ = DecodeBatch(b)
	})
}
