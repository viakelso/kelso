package tokens

import (
	"bytes"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// The same key leaves another hash in another workspace, app or user, also when the parts could run into each other, so neither
// the database nor a dump of it links them, and the hash isn't the key's.
func TestHashWorkKey(t *testing.T) {
	const key = "chat-0123456789abcdef"
	seen := map[string]string{}
	for name, h := range map[string][]byte{
		"the work":          hashWorkKey("wsp_a", "app_a", "usr_a", key),
		"another workspace": hashWorkKey("wsp_b", "app_a", "usr_a", key),
		"another app":       hashWorkKey("wsp_a", "app_b", "usr_a", key),
		"another user":      hashWorkKey("wsp_a", "app_a", "usr_b", key),
		"another key":       hashWorkKey("wsp_a", "app_a", "usr_a", key+"0"),
		"a moved border":    hashWorkKey("wsp_a", "app_a", core.PrincipalID("usr_ac"), key[1:]),
	} {
		if other := seen[string(h)]; other != "" || len(h) != 32 || bytes.Contains(h, []byte(key)) {
			t.Errorf("%s: %x, like %q", name, h, other)
		}
		seen[string(h)] = name
	}
	if !bytes.Equal(hashWorkKey("wsp_a", "app_a", "usr_a", key), hashWorkKey("wsp_a", "app_a", "usr_a", key)) {
		t.Error("the same work has two hashes")
	}
}

func TestCheckWorkKey(t *testing.T) {
	for _, good := range []string{strings.Repeat("a", 16), strings.Repeat("z", 128), "AZaz09._~-AZaz09._~-"} {
		if err := checkWorkKey(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"", strings.Repeat("a", 15), strings.Repeat("a", 129), "0123456789abcde/", "0123456789abcde\n", "0123456789abcde\x00", "0123456789abcdé"} {
		err := checkWorkKey(bad)
		if err == nil {
			t.Errorf("%q is taken", bad)
		} else if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("the refusal repeats the key: %v", err)
		}
	}
}
