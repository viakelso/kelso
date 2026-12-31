package hpke

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const vectorFile = "../../api/testvectors/hpke.json"

// canaryMarker and canaryValue mirror conformance/testkit/canary, which pkg can't import: the conformance module
// requires pkg, and the cycle would break `go mod tidy` in every module that requires pkg (the broker).
const canaryMarker = "KELSOCANARY"

func canaryValue(name string) string {
	h := sha256.Sum256([]byte("kelso-canary\x00" + name))
	return canaryMarker + "_" + name + "_" + hex.EncodeToString(h[:12])
}

func mustKey(t testing.TB) *ecdh.PrivateKey {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealOpenRoundTrip(t *testing.T) {
	k := mustKey(t)
	secret := []byte(canaryValue("hpke"))
	blob, err := Seal(k.PublicKey().Bytes(), "wsp_a", "brk_b", "con_c", "default", nil, secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte(canaryMarker)) || bytes.Contains(blob, secret) {
		t.Fatal("blob contains the plaintext")
	}
	if len(blob) != len(secret)+Overhead {
		t.Fatalf("blob size %d, want %d", len(blob), len(secret)+Overhead)
	}
	got, err := Open(k, "wsp_a", "brk_b", "con_c", "default", nil, blob)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open: %v", err)
	}
	// Sealing twice gives different blobs (fresh ephemeral key).
	blob2, _ := Seal(k.PublicKey().Bytes(), "wsp_a", "brk_b", "con_c", "default", nil, secret)
	if bytes.Equal(blob, blob2) {
		t.Fatal("sealing is deterministic")
	}
}

func TestOpenRefusesOtherBinding(t *testing.T) {
	k := mustKey(t)
	blob, err := Seal(k.PublicKey().Bytes(), "wsp_a", "brk_b", "con_c", "default", nil, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][4]string{
		"workspace":  {"wsp_z", "brk_b", "con_c", "default"},
		"broker":     {"wsp_a", "brk_z", "con_c", "default"},
		"connection": {"wsp_a", "brk_b", "con_z", "default"},
		"slot":       {"wsp_a", "brk_b", "con_c", "oauth"},
		"shifted":    {"wsp_ab", "rk_b", "con_c", "default"},
	} {
		if _, err := Open(k, b[0], b[1], b[2], b[3], nil, blob); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: err = %v, want ErrOpen", name, err)
		}
	}
	if _, err := Open(mustKey(t), "wsp_a", "brk_b", "con_c", "default", nil, blob); !errors.Is(err, ErrOpen) {
		t.Errorf("other key: %v", err)
	}
	for i := range blob {
		c := bytes.Clone(blob)
		c[i] ^= 0x80
		if _, err := Open(k, "wsp_a", "brk_b", "con_c", "default", nil, c); err == nil {
			t.Fatalf("tampered byte %d opened", i)
		}
	}
	for _, n := range []int{0, 1, Overhead - 1} {
		if _, err := Open(k, "wsp_a", "brk_b", "con_c", "default", nil, blob[:n]); !errors.Is(err, ErrOpen) {
			t.Errorf("truncated to %d: %v", n, err)
		}
	}
}

func TestParams(t *testing.T) {
	k := mustKey(t)
	pub := k.PublicKey().Bytes()
	if _, err := Seal(pub, "", "brk", "con", "default", nil, nil); !errors.Is(err, ErrParams) {
		t.Error("empty workspace accepted")
	}
	if _, err := Seal(pub[:31], "t", "b", "c", "s", nil, nil); !errors.Is(err, ErrParams) {
		t.Error("short key accepted")
	}
	if _, err := Seal(pub, "t", "b", "c", "s", nil, make([]byte, MaxPlaintext+1)); !errors.Is(err, ErrParams) {
		t.Error("oversized plaintext accepted")
	}
	p256, _ := ecdh.P256().GenerateKey(nil)
	if _, err := Open(p256, "t", "b", "c", "s", nil, make([]byte, 64)); !errors.Is(err, ErrParams) {
		t.Error("P-256 opener accepted")
	}
	if _, err := Open(nil, "t", "b", "c", "s", nil, make([]byte, 64)); !errors.Is(err, ErrParams) {
		t.Error("nil opener accepted")
	}
}

// Property (acceptance): a blob never opens under a different info.
func TestNeverOpensUnderOtherInfo(t *testing.T) {
	k := mustKey(t)
	pub := k.PublicKey().Bytes()
	id := rapid.StringMatching(`[a-z_0-9]{1,12}`)
	rapid.Check(t, func(t *rapid.T) {
		a := [4]string{id.Draw(t, "ten"), id.Draw(t, "brk"), id.Draw(t, "con"), id.Draw(t, "slot")}
		b := [4]string{id.Draw(t, "ten2"), id.Draw(t, "brk2"), id.Draw(t, "con2"), id.Draw(t, "slot2")}
		pt := rapid.SliceOfN(rapid.Byte(), 0, 256).Draw(t, "pt")
		blob, err := Seal(pub, a[0], a[1], a[2], a[3], nil, pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Open(k, b[0], b[1], b[2], b[3], nil, blob)
		if a == b {
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("same binding failed: %v", err)
			}
		} else if err == nil {
			t.Fatalf("opened under another binding %v vs %v", a, b)
		}
	})
}

type hpkeVector struct {
	Name         string   `json:"name"`
	RecipientSK  string   `json:"recipient_sk"`
	RecipientPK  string   `json:"recipient_pk"`
	Number       string   `json:"number"`
	Wsp          string   `json:"ten"`
	Brk          string   `json:"brk"`
	Con          string   `json:"con"`
	Slot         string   `json:"slot"`
	Dst          []string `json:"destination,omitempty"`
	Info         string   `json:"info"`
	Plaintext    string   `json:"plaintext"`
	Blob         string   `json:"blob"`
	WrongBinding string   `json:"wrong_binding_note,omitempty"`
}

type hpkeFile struct {
	Description string       `json:"description"`
	Suite       [3]uint16    `json:"suite_kem_kdf_aead"`
	Vectors     []hpkeVector `json:"vectors"`
}

func vectorKey(name string) *ecdh.PrivateKey {
	s := sha256.Sum256([]byte("kelso-testvector\x00hpke-" + name))
	k, err := ecdh.X25519().NewPrivateKey(s[:])
	if err != nil {
		panic(err)
	}
	return k
}

// TestVectors checks api/testvectors/hpke.json: info bytes are recomputed exactly, and each blob opens to its
// plaintext (sealing is randomised, so blobs are generated once with -update-vectors).
func TestVectors(t *testing.T) {
	if *updateVectors {
		f := hpkeFile{
			Description: "HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, no AAD; " +
				"info = EntryInfo(number, ten, brk, con, slot, destination...); blob = enc || ciphertext. Binary values are hex. " +
				"Opening a blob with any other number, ten, brk, con, slot or destination must fail.",
			Suite: [3]uint16{KEM, KDF, AEAD},
		}
		for _, c := range []struct {
			name, wsp, brk, con, slot, pt string
			dst                           []string
		}{
			{"pat", "wsp_01", "brk_aaaa", "con_github", "default", canaryValue("pat"), nil},
			{"oauth-client-secret", "wsp_01", "brk_aaaa", "con_google", "app", canaryValue("client-secret"), nil},
			{"empty", "wsp_01", "brk_aaaa", "con_x", "default", "", nil},
			{"destination", "wsp_01", "brk_aaaa", "con_gitlab", "default", canaryValue("destination"), []string{
				"config host=git.example.org", "connector gitlab 1", "fence default https://git.example.org/api/v4/"}},
		} {
			k := vectorKey(c.name)
			h := sha256.Sum256([]byte("kelso-testvector\x00hpke-number-" + c.name))
			number := h[:NumberSize]
			blob, err := SealEntry(k.PublicKey().Bytes(), number, c.wsp, c.brk, c.con, c.slot, c.dst, []byte(c.pt))
			if err != nil {
				t.Fatal(err)
			}
			f.Vectors = append(f.Vectors, hpkeVector{
				Name: c.name, RecipientSK: hex.EncodeToString(k.Bytes()), RecipientPK: hex.EncodeToString(k.PublicKey().Bytes()),
				Number: hex.EncodeToString(number), Wsp: c.wsp, Brk: c.brk, Con: c.con, Slot: c.slot, Dst: c.dst, Info: hex.EncodeToString(EntryInfo(number, c.wsp, c.brk, c.con, c.slot, c.dst...)),
				Plaintext: hex.EncodeToString([]byte(c.pt)), Blob: hex.EncodeToString(blob),
			})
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
	var f hpkeFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Suite != [3]uint16{KEM, KDF, AEAD} || len(f.Vectors) == 0 {
		t.Fatal("suite or vectors changed")
	}
	for _, v := range f.Vectors {
		k := vectorKey(v.Name)
		if hex.EncodeToString(k.Bytes()) != v.RecipientSK || hex.EncodeToString(k.PublicKey().Bytes()) != v.RecipientPK {
			t.Fatalf("%s: key derivation changed", v.Name)
		}
		number, _ := hex.DecodeString(v.Number)
		if hex.EncodeToString(EntryInfo(number, v.Wsp, v.Brk, v.Con, v.Slot, v.Dst...)) != v.Info {
			t.Fatalf("%s: info bytes changed", v.Name)
		}
		blob, _ := hex.DecodeString(v.Blob)
		pt, err := OpenEntry(k, number, v.Wsp, v.Brk, v.Con, v.Slot, v.Dst, blob)
		if err != nil || hex.EncodeToString(pt) != v.Plaintext {
			t.Fatalf("%s: vector does not open: %v", v.Name, err)
		}
		if _, err := OpenEntry(k, number, v.Wsp, v.Brk, v.Con, v.Slot+"x", v.Dst, blob); err == nil {
			t.Fatalf("%s: opened under another slot", v.Name)
		}
		if _, err := OpenEntry(k, number, v.Wsp, v.Brk, v.Con, v.Slot, append(slices.Clone(v.Dst), "x"), blob); err == nil {
			t.Fatalf("%s: opened under another destination", v.Name)
		}
	}
}

// A blob opens under exactly the destination it was sealed for: not another one, not none, not a part of it, and not
// the same bytes split into other lines.
func TestOpenRefusesOtherDestination(t *testing.T) {
	k := mustKey(t)
	dst := []string{"connector gitlab 1", "fence default https://git.example.org/api/v4/"}
	blob, err := Seal(k.PublicKey().Bytes(), "wsp_a", "brk_b", "con_c", "default", dst, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(k, "wsp_a", "brk_b", "con_c", "default", dst, blob); err != nil {
		t.Fatalf("its own destination: %v", err)
	}
	for name, other := range map[string][]string{
		"none":         nil,
		"another host": {dst[0], "fence default https://other.example.org/api/v4/"},
		"a part":       dst[:1],
		"one more":     {dst[0], dst[1], "fence oauth https://git.example.org/oauth/token"},
		"joined":       {dst[0] + dst[1]},
		"other order":  {dst[1], dst[0]},
	} {
		if _, err := Open(k, "wsp_a", "brk_b", "con_c", "default", other, blob); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: err = %v, want ErrOpen", name, err)
		}
	}
}

func FuzzOpen(f *testing.F) {
	k := vectorKey("fuzz")
	blob, _ := Seal(k.PublicKey().Bytes(), "t", "b", "c", "s", nil, []byte("seed"))
	f.Add(blob, "t", "b", "c", "s")
	f.Add([]byte{}, "", "", "", "")
	f.Fuzz(func(t *testing.T, blob []byte, wsp, brk, con, slot string) {
		pt, err := Open(k, wsp, brk, con, slot, nil, blob)
		if err == nil && (wsp != "t" || brk != "b" || con != "c" || slot != "s") {
			t.Fatalf("opened %q under another binding", pt)
		}
	})
}
