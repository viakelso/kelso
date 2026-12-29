package tokens

import (
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

func TestSecretFormat(t *testing.T) {
	id := ids.New(ids.PrefixRefreshToken)
	sec := NewSecret()
	if len(sec) != SecretLen {
		t.Fatalf("secret length %d", len(sec))
	}
	tok := FormatSecret(KindRefresh, id, sec)
	if !strings.HasPrefix(tok, "kelso_rt_rt_") {
		t.Fatalf("prefix: %s", tok[:12])
	}
	gotID, gotSec, err := ParseSecret(KindRefresh, tok)
	if err != nil || gotID != id || gotSec != sec {
		t.Fatalf("round trip: %v", err)
	}
	if !SecretMatches(sec, HashSecret(sec)) || SecretMatches(sec+"x", HashSecret(sec)) || SecretMatches(sec, nil) {
		t.Fatal("hash comparison")
	}
	// Tokens are stored only as 64-hex-character SHA-256 digests (here raw 32 bytes).
	if len(HashSecret(sec)) != 32 {
		t.Fatal("hash length")
	}
	bad := []string{
		"", tok + "x", tok[:len(tok)-1], strings.Replace(tok, "kelso_rt_", "kelso_pat_", 1),
		strings.Replace(tok, "_"+sec, "-"+sec, 1), strings.Replace(tok, sec, strings.Repeat("!", SecretLen), 1),
		"kelso_rt_" + strings.ToUpper(id) + "_" + sec,
	}
	for _, s := range bad {
		if _, _, err := ParseSecret(KindRefresh, s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if _, _, err := ParseSecret("nope", tok); err == nil {
		t.Error("unknown kind accepted")
	}
	// Two secrets differ.
	if a, b := NewSecret(), NewSecret(); a == b {
		t.Fatal("secrets repeat")
	}
}

func TestSecretAlphabetUniform(t *testing.T) {
	counts := map[byte]int{}
	for i := 0; i < 2000; i++ {
		for _, c := range []byte(NewSecret()) {
			counts[c]++
		}
	}
	if len(counts) != 62 {
		t.Fatalf("alphabet coverage %d", len(counts))
	}
	// 86 000 draws over 62 symbols: mean ≈ 1387. A biased modulo would skew the first symbols by about 1/62.
	for c, n := range counts {
		if n < 1150 || n > 1650 {
			t.Errorf("symbol %q drawn %d times", c, n)
		}
	}
}

// User codes reject bytes that would bias the alphabet rather than folding them.
func TestUserCodeRejectsBiasedBytes(t *testing.T) {
	bytes := []byte{255, 250, 240, 0, 239, 19, 20, 21, 1, 2, 3, 4}
	i := 0
	code := userCodeFrom(func() byte { b := bytes[i]; i++; return b })
	if code != "BZZB-CCDF" {
		t.Fatalf("got %s", code)
	}
}

// User codes look like XXXX-XXXX and match case- and dash-insensitively.
func TestUserCodeShapeAndNormalisation(t *testing.T) {
	for i := 0; i < 200; i++ {
		c := NewUserCode()
		if len(c) != 9 || c[4] != '-' {
			t.Fatalf("shape %q", c)
		}
		for _, r := range strings.ReplaceAll(c, "-", "") {
			if !strings.ContainsRune(userAlphabet, r) {
				t.Fatalf("letter %q", r)
			}
		}
		n := NormalizeUserCode(strings.ToLower(strings.ReplaceAll(c, "-", "")))
		if n != strings.ReplaceAll(c, "-", "") || displayUserCode(n) != c {
			t.Fatalf("normalise %q → %q", c, n)
		}
	}
	for _, s := range []string{"", "BCDF-GHJ", "BCDF-GHJKL", "ABCD-EFGH", "BCDF-GHJ1", strings.Repeat("B", 40)} {
		if NormalizeUserCode(s) != "" {
			t.Errorf("accepted %q", s)
		}
	}
}

func FuzzParseSecret(f *testing.F) {
	f.Add(FormatSecret(KindRefresh, ids.New(ids.PrefixRefreshToken), NewSecret()))
	f.Add("kelso_rt_")
	f.Fuzz(func(t *testing.T, s string) {
		id, sec, err := ParseSecret(KindRefresh, s)
		if err != nil {
			return
		}
		if FormatSecret(KindRefresh, id, sec) != s {
			t.Fatalf("not canonical: %q", s)
		}
	})
}

func FuzzNormalizeUserCode(f *testing.F) {
	f.Add("bcdf-ghjk")
	f.Fuzz(func(t *testing.T, s string) {
		n := NormalizeUserCode(s)
		if n == "" {
			return
		}
		if len(n) != 8 || NormalizeUserCode(displayUserCode(n)) != n {
			t.Fatalf("%q → %q", s, n)
		}
	})
}
