package main

import (
	"context"
	"encoding/base64"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/hpke"
)

// The vector web/packages/sdk-ts/test/recovery.test.ts checks too: the browser and the host write one format.
const (
	vecPriv        = "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09o"
	vecKey         = "kelso-recovery-v1-aeea6fq5eqvteokai5hfkxddnjyxq74grwkjxivjwc335rom2pna"
	vecPub         = "yP7Kgb4ZbN8sreq_E8SQPXYy3OSVWqaLbl2a3vVOJhY"
	vecFingerprint = "brcc-ccdy-zmet-kzqo"
)

func TestRecoveryKeyFormat(t *testing.T) {
	k, err := parseRecoveryKey(vecKey + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.RawURLEncoding.EncodeToString(k.Bytes()); got != vecPriv {
		t.Fatalf("private half %s", got)
	}
	pub := k.PublicKey().Bytes()
	if encodeRecoveryKey(k) != vecKey || base64.RawURLEncoding.EncodeToString(pub) != vecPub || recoveryFingerprint(pub) != vecFingerprint {
		t.Fatalf("format: %s %s", encodeRecoveryKey(k), recoveryFingerprint(pub))
	}
	// The web admin's download: comment lines around the one key line.
	file := "# Kelso gateway recovery key\n#\n# Fingerprint " + vecFingerprint + "\n\n" + vecKey + "\n\n# More words.\n"
	if k2, err := parseRecoveryKey(file); err != nil || !k2.Equal(k) {
		t.Fatalf("download file: %v", err)
	}
	for _, bad := range []string{"", "# only comments\n", vecKey + "\n" + vecKey, "kelso-recovery-v1-!!", vecKey[len("kelso-recovery-v1-"):]} {
		if _, err := parseRecoveryKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The API's Set refuses a public half exports couldn't be sealed to, before writing anything.
func TestRecoveryKeySetRefusesALowOrderKey(t *testing.T) {
	r := recoveryKeys{st: state{dir: t.TempDir()}}
	for _, pub := range [][]byte{make([]byte, 32), append([]byte{1}, make([]byte, 31)...), make([]byte, 31)} {
		if _, err := r.Set(context.Background(), core.Principal{}, pub); err == nil {
			t.Fatalf("set %x", pub)
		}
		if k, err := r.Status(context.Background()); err != nil || k.Set {
			t.Fatalf("status after a refused set: %+v %v", k, err)
		}
	}
	k, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if !usableRecoveryPub(k.PublicKey().Bytes()) {
		t.Fatal("refused a real key")
	}
}
