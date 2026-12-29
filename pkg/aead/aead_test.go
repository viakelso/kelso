package aead_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

var ctx = context.Background()

// canary mirrors conformance/testkit/canary (pkg can't import the conformance module; see pkg/hpke tests).
func canary(name string) []byte {
	h := sha256.Sum256([]byte("kelso-canary\x00" + name))
	return []byte("KELSOCANARY_" + name + "_" + hex.EncodeToString(h[:12]))
}

func keyring(t testing.TB) (*localfile.Keyring, keywrap.KeyRef) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "keys", "keyring.json")
	if err := localfile.Create(p); err != nil {
		t.Fatal(err)
	}
	k, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	if err != nil {
		t.Fatal(err)
	}
	return k, ref
}

func TestEnvelopeRoundTrip(t *testing.T) {
	k, ref := keyring(t)
	secret := canary("webhook-secret")
	ad := aead.AAD(keywrap.PurposeData, "wsp_01", "webhooks", "whk_1", "secret", 1)
	s, err := aead.Seal(ctx, k, ref, secret, ad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(s.Ciphertext, secret) || bytes.Contains(s.Ciphertext, []byte("KELSOCANARY")) ||
		bytes.Contains(s.Wrapped.Ciphertext, []byte("KELSOCANARY")) {
		t.Fatal("ciphertext contains the secret")
	}
	got, err := aead.Open(ctx, k, s, ad)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open: %v", err)
	}
}

// Tampering with any part, or copying the ciphertext to another row, fails.
func TestEnvelopeTamperAndMove(t *testing.T) {
	k, ref := keyring(t)
	ad := aead.AAD(keywrap.PurposeData, "wsp_01", "approvals", "apr_1", "input", 1)
	s, err := aead.Seal(ctx, k, ref, []byte(`{"token":"t"}`), ad)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(b []byte, i int) []byte { c := bytes.Clone(b); c[i] ^= 1; return c }
	for i := range s.Ciphertext {
		if _, err := aead.Open(ctx, k, aead.Sealed{Ciphertext: flip(s.Ciphertext, i), Wrapped: s.Wrapped}, ad); err == nil {
			t.Fatalf("ciphertext byte %d tampered and opened", i)
		}
	}
	for i := range s.Wrapped.Ciphertext {
		w := s.Wrapped
		w.Ciphertext = flip(w.Ciphertext, i)
		if _, err := aead.Open(ctx, k, aead.Sealed{Ciphertext: s.Ciphertext, Wrapped: w}, ad); err == nil {
			t.Fatalf("wrapped DEK byte %d tampered and opened", i)
		}
	}
	for name, other := range map[string][]byte{
		"other row":       aead.AAD(keywrap.PurposeData, "wsp_01", "approvals", "apr_2", "input", 1),
		"other workspace": aead.AAD(keywrap.PurposeData, "wsp_02", "approvals", "apr_1", "input", 1),
		"other table":     aead.AAD(keywrap.PurposeData, "wsp_01", "webhooks", "apr_1", "input", 1),
		"other field":     aead.AAD(keywrap.PurposeData, "wsp_01", "approvals", "apr_1", "preview", 1),
		"other version":   aead.AAD(keywrap.PurposeData, "wsp_01", "approvals", "apr_1", "input", 2),
		"other purpose":   aead.AAD(keywrap.PurposeMAC, "wsp_01", "approvals", "apr_1", "input", 1),
		"no aad":          nil,
	} {
		if _, err := aead.Open(ctx, k, s, other); err == nil {
			t.Errorf("opened under %s", name)
		}
	}
}

func TestAADFraming(t *testing.T) {
	// Moving a boundary keeps a "|"-joined string equal; length framing does not.
	a := aead.AAD(keywrap.PurposeData, "wsp_01", "t", "a|b", "c", 1)
	b := aead.AAD(keywrap.PurposeData, "wsp_01", "t", "a", "b|c", 1)
	if bytes.Equal(a, b) {
		t.Fatal("shifted boundary collides")
	}
	if !bytes.HasPrefix(a, []byte(aead.AADTag)) {
		t.Fatal("missing tag")
	}
	want := "kelso.aad.v1" + "\x00\x00\x00\x04data" + "\x00\x00\x00\x06wsp_01" + "\x00\x00\x00\x09approvals" +
		"\x00\x00\x00\x05apr_1" + "\x00\x00\x00\x05input" + "\x00\x00\x00\x0212"
	if got := aead.AAD(keywrap.PurposeData, "wsp_01", "approvals", "apr_1", "input", 12); string(got) != want {
		t.Fatalf("AAD = %q", got)
	}
	cred := aead.CredentialAAD("wsp_01", "grp_1", "con_1", "default", "token", 1)
	if !bytes.Contains(cred, []byte("\x00\x00\x00\x0acredential")) {
		t.Fatalf("credential AAD purpose: %q", cred)
	}
}

// Property (acceptance): a ciphertext never opens under a different AAD.
func TestNeverOpensUnderOtherAAD(t *testing.T) {
	k, ref := keyring(t)
	field := rapid.StringMatching(`[a-z0-9_|]{0,8}`)
	purpose := rapid.SampledFrom([]keywrap.Purpose{keywrap.PurposeData, keywrap.PurposeMAC, keywrap.PurposeCredential, "token-sign"})
	// aad draws either a gateway row AAD or a broker credential AAD over the same fields; the label says which.
	aad := func(t *rapid.T, sfx string) (string, []byte) {
		f := [5]string{field.Draw(t, "a"+sfx), field.Draw(t, "b"+sfx), field.Draw(t, "c"+sfx), field.Draw(t, "d"+sfx), field.Draw(t, "e"+sfx)}
		v := rapid.Uint32Range(0, 3).Draw(t, "v"+sfx)
		if rapid.Bool().Draw(t, "credential"+sfx) {
			return fmt.Sprintf("cred%q%d", f, v), aead.CredentialAAD(f[0], f[1], f[2], f[3], f[4], v)
		}
		p := purpose.Draw(t, "purpose"+sfx)
		return fmt.Sprintf("row%q%q%d", p, f[:4], v), aead.AAD(p, f[0], f[1], f[2], f[3], v)
	}
	rapid.Check(t, func(t *rapid.T) {
		l1, a1 := aad(t, "1")
		l2, a2 := aad(t, "2")
		pt := rapid.SliceOfN(rapid.Byte(), 0, 64).Draw(t, "pt")
		s, err := aead.Seal(ctx, k, ref, pt, a1)
		if err != nil {
			t.Fatal(err)
		}
		got, err := aead.Open(ctx, k, s, a2)
		same := l1 == l2
		if same != bytes.Equal(a1, a2) {
			t.Fatalf("AAD equality differs from field equality: %s vs %s", l1, l2)
		}
		if same {
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("same AAD failed: %v", err)
			}
		} else if err == nil {
			t.Fatalf("opened under another AAD: %s vs %s", l1, l2)
		}
		// The raw primitive has the same property.
		key := bytes.Repeat([]byte{7}, aead.KeySize)
		c, _ := aead.SealWithKey(key, pt, a1)
		if _, err := aead.OpenWithKey(key, c, a2); (err == nil) != same {
			t.Fatal("primitive opened under another AAD")
		}
	})
}

// KEK rotation re-wraps without touching the ciphertext.
func TestRewrapAfterRotation(t *testing.T) {
	k, ref := keyring(t)
	ad := aead.AAD(keywrap.PurposeData, "wsp_01", "t", "r", "f", 1)
	s, _ := aead.Seal(ctx, k, ref, []byte("t"), ad)
	next, err := k.Rotate(ctx, "wsp_01", keywrap.PurposeData)
	if err != nil || next.Version != ref.Version+1 || next.KeyID != ref.KeyID {
		t.Fatalf("rotate: %+v %v", next, err)
	}
	r, err := aead.Rewrap(ctx, k, s, ad, next)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.Ciphertext, s.Ciphertext) || r.Wrapped.Ref.Version != next.Version {
		t.Fatal("rewrap changed the ciphertext or kept the old key")
	}
	if got, err := aead.Open(ctx, k, r, ad); err != nil || string(got) != "t" {
		t.Fatalf("rewrapped secret does not open: %v", err)
	}
	if _, err := aead.Rewrap(ctx, k, s, []byte("other"), next); err == nil {
		t.Fatal("rewrap with the wrong AAD succeeded")
	}
	// Prune the old version: the re-wrapped record opens, the old one names the missing version.
	if _, err := k.Prune(ctx, "wsp_01", keywrap.PurposeData); err != nil {
		t.Fatal(err)
	}
	if _, err := aead.Open(ctx, k, r, ad); err != nil {
		t.Fatalf("after prune: %v", err)
	}
	_, err = aead.Open(ctx, k, s, ad)
	if !errors.Is(err, keywrap.ErrNotFound) || !strings.Contains(err.Error(), "version 1") || !strings.Contains(err.Error(), ref.KeyID) {
		t.Fatalf("old record after prune: %v", err)
	}
}

func TestDisabledWorkspace(t *testing.T) {
	k, ref := keyring(t)
	ad := aead.AAD(keywrap.PurposeData, "wsp_01", "t", "r", "f", 1)
	s, _ := aead.Seal(ctx, k, ref, []byte("t"), ad)
	if err := k.Disable(ctx, "wsp_01"); err != nil {
		t.Fatal(err)
	}
	if _, err := aead.Open(ctx, k, s, ad); !errors.Is(err, keywrap.ErrDisabled) {
		t.Fatalf("open after disable: %v", err)
	}
	if _, err := aead.Seal(ctx, k, ref, []byte("t"), ad); !errors.Is(err, keywrap.ErrDisabled) {
		t.Fatalf("seal after disable: %v", err)
	}
}

func TestPrimitiveErrors(t *testing.T) {
	key := bytes.Repeat([]byte{1}, aead.KeySize)
	if _, err := aead.SealWithKey(key[:16], nil, nil); err == nil {
		t.Error("AES-128 key accepted")
	}
	for _, c := range [][]byte{nil, make([]byte, aead.Overhead-1)} {
		if _, err := aead.OpenWithKey(key, c, nil); !errors.Is(err, aead.ErrOpen) {
			t.Error("short ciphertext opened")
		}
	}
	a, _ := aead.SealWithKey(key, []byte("x"), nil)
	b, _ := aead.SealWithKey(key, []byte("x"), nil)
	if bytes.Equal(a, b) {
		t.Error("nonce reused")
	}
}

func TestKeyRefText(t *testing.T) {
	ref := keywrap.KeyRef{Backend: "localfile", Workspace: "wsp_01", Purpose: keywrap.PurposeData, KeyID: "key_x", Version: 3}
	s, err := aead.MarshalKeyRef(ref)
	if err != nil {
		t.Fatal(err)
	}
	got, err := aead.ParseKeyRef(s)
	if err != nil || got != ref {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	for _, bad := range []string{"", "{}", `{"backend":"x"}`, s + s, `{"backend":"x","key_id":"k","extra":1}`} {
		if _, err := aead.ParseKeyRef(bad); err == nil {
			t.Errorf("ParseKeyRef(%q) accepted", bad)
		}
	}
	if _, err := aead.MarshalKeyRef(keywrap.KeyRef{}); err == nil {
		t.Error("empty ref marshalled")
	}
}

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const vectorFile = "../../api/testvectors/aead.json"

type aadVector struct {
	Name    string   `json:"name"`
	Fields  []string `json:"fields"` // purpose, workspace, ... as passed (version as decimal)
	AAD     string   `json:"aad"`
	Key     string   `json:"key,omitempty"`
	Plain   string   `json:"plaintext,omitempty"`
	Sealed  string   `json:"sealed,omitempty"` // nonce || ciphertext || tag
	Comment string   `json:"comment,omitempty"`
}

// TestVectors checks api/testvectors/aead.json: AAD bytes exactly, and that each sealed value opens with its key
// and AAD (sealing uses a random nonce, so sealed values are generated once with -update-vectors).
func TestVectors(t *testing.T) {
	if *updateVectors {
		key := sha256.Sum256([]byte("kelso-testvector\x00aead-key"))
		var vs []aadVector
		for _, c := range []struct {
			name   string
			fields []string
			aad    []byte
		}{
			{"row", []string{"data", "wsp_01", "approvals", "apr_1", "input", "1"}, aead.AAD(keywrap.PurposeData, "wsp_01", "approvals", "apr_1", "input", 1)},
			{"credential", []string{"credential", "wsp_01", "grp_default", "con_github", "default", "token", "4"}, aead.CredentialAAD("wsp_01", "grp_default", "con_github", "default", "token", 4)},
			{"empty-fields", []string{"data", "", "", "", "", "0"}, aead.AAD(keywrap.PurposeData, "", "", "", "", 0)},
		} {
			sealed, err := aead.SealWithKey(key[:], canary("aead-"+c.name), c.aad)
			if err != nil {
				t.Fatal(err)
			}
			vs = append(vs, aadVector{Name: c.name, Fields: c.fields, AAD: hex.EncodeToString(c.aad), Key: hex.EncodeToString(key[:]),
				Plain: hex.EncodeToString(canary("aead-" + c.name)), Sealed: hex.EncodeToString(sealed)})
		}
		out, _ := json.MarshalIndent(map[string]any{
			"description": "AEAD framing (11 AEAD framing): aad = \"kelso.aad.v1\" || frame(field)...; frame(x) = uint32_be(len(x)) || x; " +
				"version as decimal ASCII. sealed = 12-byte nonce || AES-256-GCM ciphertext || tag under key with aad. Hex.",
			"vectors": vs,
		}, "", "  ")
		if err := os.WriteFile(vectorFile, append(out, '\n'), 0o644); err != nil { //nolint:gosec // shared test data
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatalf("read vectors (run go test -update-vectors once): %v", err)
	}
	var f struct {
		Vectors []aadVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Vectors) == 0 {
		t.Fatalf("parse vectors: %v", err)
	}
	for _, v := range f.Vectors {
		if got := hex.EncodeToString(aead.Frame(v.Fields...)); got != v.AAD {
			t.Errorf("%s: AAD changed", v.Name)
		}
		key, _ := hex.DecodeString(v.Key)
		sealed, _ := hex.DecodeString(v.Sealed)
		ad, _ := hex.DecodeString(v.AAD)
		pt, err := aead.OpenWithKey(key, sealed, ad)
		if err != nil || hex.EncodeToString(pt) != v.Plain {
			t.Errorf("%s: does not open: %v", v.Name, err)
		}
	}
}

// The typed row helpers refuse a key of another workspace or purpose.
func TestSealRowRefusesForeignKey(t *testing.T) {
	k, ref := keyring(t) // wsp_01, data
	row := aead.Row{Purpose: keywrap.PurposeData, Workspace: "wsp_01", Table: "approvals", RowID: "apr_1", Field: "input", Version: 1}
	s, err := aead.SealRow(ctx, k, ref, row, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := aead.OpenRow(ctx, k, s, row); err != nil || string(got) != "x" {
		t.Fatalf("OpenRow: %v", err)
	}
	if !bytes.Equal(row.AAD(), aead.AAD(keywrap.PurposeData, "wsp_01", "approvals", "apr_1", "input", 1)) {
		t.Fatal("Row.AAD differs from AAD")
	}
	other, _ := k.Rotate(ctx, "wsp_02", keywrap.PurposeData)
	if _, err := aead.SealRow(ctx, k, other, row, []byte("x")); !errors.Is(err, aead.ErrKeyMismatch) {
		t.Errorf("another workspace's key: %v", err)
	}
	cred, _ := k.Rotate(ctx, "wsp_01", keywrap.PurposeCredential)
	if _, err := aead.SealRow(ctx, k, cred, row, []byte("x")); !errors.Is(err, aead.ErrKeyMismatch) {
		t.Errorf("another purpose's key: %v", err)
	}
	moved := row
	moved.Workspace = "wsp_02"
	if _, err := aead.OpenRow(ctx, k, s, moved); !errors.Is(err, aead.ErrKeyMismatch) {
		t.Errorf("open as another workspace's row: %v", err)
	}
}
