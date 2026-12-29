package sas

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const vectorFile = "../../api/testvectors/sas.json"

func seed(label string) []byte {
	h := sha256.Sum256([]byte("kelso-testvector\x00" + label))
	return h[:]
}

type sasVector struct {
	Name                  string `json:"name"`
	IdentityPub           string `json:"identity_pub"`
	SealingPub            string `json:"sealing_pub"`
	GatewayIdentitySHA256 string `json:"gateway_identity_sha256"`
	JoinTokenID           string `json:"join_token_id"`
	SealingKeyMessage     string `json:"sealing_key_message"`
	SealingPubSig         string `json:"sealing_pub_sig"`
	SAS                   string `json:"sas"`
}

type sasFile struct {
	Description string      `json:"description"`
	Vectors     []sasVector `json:"vectors"`
}

func buildVectors(t *testing.T) sasFile {
	t.Helper()
	f := sasFile{Description: "Short authentication string v2 (pkg/sas.Derive, tag kelso-sas-v2, over the broker " +
		"identity and sealing keys, the gateway identity hash the broker joined under and the join token id) and the identity " +
		"key's signature over the sealing key (SealingKeyMessage, Ed25519). Binary values are hex."}
	for i, jti := range []string{"jti_01JD8Z0000000000000000000", "jti_x", "jti_ü-unicode"} {
		name := []string{"basic", "short-token-id", "unicode-token-id"}[i]
		idPriv := ed25519.NewKeyFromSeed(seed("sas-identity-" + name))
		sealPriv, err := ecdh.X25519().NewPrivateKey(seed("sas-sealing-" + name))
		if err != nil {
			t.Fatal(err)
		}
		// The gateway identity hash is the SHA-256 of a real Ed25519 public key, as pkg/gatewayid.GID computes it.
		gw := ed25519.NewKeyFromSeed(seed("sas-gateway-identity-" + name))
		gid := sha256.Sum256(gw.Public().(ed25519.PublicKey))
		idPub := idPriv.Public().(ed25519.PublicKey)
		sealPub := sealPriv.PublicKey().Bytes()
		s, err := Derive(idPub, sealPub, gid[:], jti)
		if err != nil {
			t.Fatal(err)
		}
		msg := SealingKeyMessage(sealPub)
		f.Vectors = append(f.Vectors, sasVector{
			Name: name, IdentityPub: hex.EncodeToString(idPub), SealingPub: hex.EncodeToString(sealPub),
			GatewayIdentitySHA256: hex.EncodeToString(gid[:]), JoinTokenID: jti,
			SealingKeyMessage: hex.EncodeToString(msg), SealingPubSig: hex.EncodeToString(ed25519.Sign(idPriv, msg)),
			SAS: s,
		})
	}
	return f
}

func TestVectors(t *testing.T) {
	got, err := json.MarshalIndent(buildVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *updateVectors {
		if err := os.WriteFile(filepath.Clean(vectorFile), got, 0o644); err != nil { //nolint:gosec // shared test data
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatalf("read vectors (run go test -update-vectors once): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from what pkg/sas computes; the derivation changed", vectorFile)
	}
	var f sasFile
	if err := json.Unmarshal(want, &f); err != nil {
		t.Fatal(err)
	}
	for _, v := range f.Vectors {
		id, _ := hex.DecodeString(v.IdentityPub)
		sp, _ := hex.DecodeString(v.SealingPub)
		sig, _ := hex.DecodeString(v.SealingPubSig)
		if !VerifySealingKey(id, sp, sig) {
			t.Errorf("%s: sealing key signature does not verify", v.Name)
		}
	}
}
