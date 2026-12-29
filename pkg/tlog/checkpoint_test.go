package tlog_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"

	"viakelso.com/kelso/pkg/tlog"
)

func TestCheckpointText(t *testing.T) {
	root := sha256.Sum256([]byte("root"))
	c := tlog.Checkpoint{Origin: origin, Size: 18235, Root: root}
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	want := origin + "\n18235\n" + base64.StdEncoding.EncodeToString(root[:]) + "\n"
	if text != want {
		t.Fatalf("text %q, want %q", text, want)
	}
	got, err := tlog.ParseCheckpoint(text)
	if err != nil || got.Origin != c.Origin || got.Size != c.Size || got.Root != c.Root {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	// Extension lines survive.
	ext, err := tlog.ParseCheckpoint(text + "ext line\n")
	if err != nil || len(ext.Extensions) != 1 {
		t.Fatalf("extension: %+v %v", ext, err)
	}
	if tlog.Origin("kelso.test", "wsp_x") != "kelso.test/t/wsp_x" {
		t.Fatal("origin")
	}
}

func TestParseCheckpointRejects(t *testing.T) {
	r := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for name, text := range map[string]string{
		"no newline":     origin + "\n1\n" + r,
		"two lines":      origin + "\n1\n",
		"empty origin":   "\n1\n" + r + "\n",
		"space origin":   "a b\n1\n" + r + "\n",
		"plus origin":    "a+b\n1\n" + r + "\n",
		"leading zero":   origin + "\n01\n" + r + "\n",
		"negative":       origin + "\n-1\n" + r + "\n",
		"plus size":      origin + "\n+1\n" + r + "\n",
		"huge size":      origin + "\n99999999999999999999\n" + r + "\n",
		"short root":     origin + "\n1\n" + base64.StdEncoding.EncodeToString(make([]byte, 31)) + "\n",
		"url root":       origin + "\n1\n" + base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)) + "\n",
		"unpadded root":  origin + "\n1\n" + strings.TrimRight(r, "=") + "\n",
		"empty ext line": origin + "\n1\n" + r + "\n\n",
	} {
		if _, err := tlog.ParseCheckpoint(text); !errors.Is(err, tlog.ErrMalformedCheckpoint) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSignAndOpen(t *testing.T) {
	oldPub, oldS := newKey(t)
	newPub, newS := newKey(t)
	c := tlog.Checkpoint{Origin: origin, Size: 3, Root: sha256.Sum256([]byte("r"))}
	// During a log key rotation the checkpoint is signed by both keys.
	both, err := tlog.Sign(c, oldS, newS)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(both, "\n— "+origin+" ") != 2 {
		t.Fatalf("expected two signature lines:\n%s", both)
	}
	for name, keys := range map[string][]ed25519.PublicKey{"old": {oldPub}, "new": {newPub}, "both": {oldPub, newPub}} {
		ks, err := tlog.KeyVerifiers(origin, keys...)
		if err != nil {
			t.Fatal(err)
		}
		o, err := tlog.Open(both, origin, ks)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if o.Size != 3 || o.Root != c.Root || len(o.Signers) != len(keys) || len(o.Other) != 2-len(keys) {
			t.Fatalf("%s: %+v", name, o)
		}
	}
	// Another key alone: not signed by a known key.
	otherPub, _ := newKey(t)
	ks, _ := tlog.KeyVerifiers(origin, otherPub)
	if _, err := tlog.Open(both, origin, ks); !errors.Is(err, tlog.ErrCheckpointSignature) {
		t.Fatalf("unknown key: %v", err)
	}
	// Wrong origin.
	ks, _ = tlog.KeyVerifiers(origin, oldPub)
	if _, err := tlog.Open(both, origin+"x", ks); err == nil {
		t.Fatal("wrong origin accepted")
	}
	// A signer for another origin can't sign.
	other, _ := tlog.NewSigner("other.test/t/wsp_x", oldPub, func([]byte) ([]byte, error) { return nil, nil })
	if _, err := tlog.Sign(c, other); !errors.Is(err, tlog.ErrCheckpointOrigin) {
		t.Fatalf("foreign signer: %v", err)
	}
	// A tampered body fails for a known key.
	one, _ := tlog.Sign(c, oldS)
	tampered := strings.Replace(one, "\n3\n", "\n4\n", 1)
	if _, err := tlog.Open(tampered, origin, ks); !errors.Is(err, tlog.ErrCheckpointSignature) {
		t.Fatalf("tampered: %v", err)
	}
	// The vkey is the C2SP form and the hashes agree with x/mod's verifier.
	vkey, err := tlog.VerifierKey(origin, oldPub)
	if err != nil {
		t.Fatal(err)
	}
	v, err := note.NewVerifier(vkey)
	if err != nil || v.KeyHash() != oldS.KeyHash() || v.Name() != origin {
		t.Fatalf("vkey %s: %v", vkey, err)
	}
	if _, err := tlog.VerifierKey("bad name", oldPub); err == nil {
		t.Fatal("bad key name accepted")
	}
	if _, err := tlog.NewSigner(origin, oldPub, nil); err == nil {
		t.Fatal("nil sign func accepted")
	}
}

func FuzzParseCheckpoint(f *testing.F) {
	r := base64.StdEncoding.EncodeToString(make([]byte, 32))
	f.Add(origin + "\n1\n" + r + "\n")
	f.Add(origin + "\n0\n" + r + "\next\n")
	f.Add("\n\n\n")
	f.Fuzz(func(t *testing.T, text string) {
		c, err := tlog.ParseCheckpoint(text)
		if err != nil {
			return
		}
		// What parses formats back to the same text.
		out, err := c.Text()
		if err != nil || out != text {
			t.Fatalf("round trip %q → %q (%v)", text, out, err)
		}
	})
}

func FuzzOpen(f *testing.F) {
	pub, s := newKey(f)
	ks, _ := tlog.KeyVerifiers(origin, pub)
	good, _ := tlog.Sign(tlog.Checkpoint{Origin: origin, Size: 9, Root: sha256.Sum256(nil)}, s)
	f.Add(good)
	f.Add(good + "— witness AAAAAAA=\n")
	f.Add("x\n\n— x AAAA\n")
	f.Fuzz(func(t *testing.T, signed string) {
		o, err := tlog.Open(signed, origin, ks)
		if err != nil {
			return
		}
		if o.Origin != origin || len(o.Signers) == 0 {
			t.Fatalf("opened without a known signature: %+v", o)
		}
	})
}
