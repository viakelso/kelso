package content_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/screen"
)

func TestValidID(t *testing.T) {
	for id, want := range map[string]bool{
		"w_abcdefghijklmnop":                            true,  // screen/markers: 16
		"w_" + strings.Repeat("a", 26):                  true,  // ids.New: 26
		"w_" + strings.Repeat("a", 27):                  false, // too long
		"w_abcdefghijklmno":                             false, // 15
		"w_9f2k":                                        false,
		"w_ABCDEFGHIJKLMNOP":                            false,
		"x_abcdefghijklmnop":                            false,
		"w_abcdefghijklmno1":                            false, // 1 isn't base32
		"":                                              false,
		"w_abcdefghijklmnop' OR 1=1":                    false,
		"w_abcdefghijklmnopé":                           false,
		"w_abcdefghijklmn\x00p":                         false,
		"evt_abcdefghijklmnopqrstuvwxyz":                false,
		"w_abcdefghijklmnop\n":                          false,
		"w_" + strings.Repeat("2", 16):                  true,
		"w_" + strings.Repeat("7", 20):                  true,
		"w_" + strings.Repeat("8", 16):                  false,
		"W_abcdefghijklmnop":                            false,
		"w-abcdefghijklmnop":                            false,
		"w_abcdefghijklmnop/../../etc":                  false,
		"w_" + strings.Repeat("a", 10) + "а" + "aaaaaa": false, // a Cyrillic look-alike
	} {
		if got := content.ValidID(id); got != want {
			t.Errorf("ValidID(%q) = %v, want %v", id, got, want)
		}
	}
}

// Lifting removes the withhold rules and nothing else: a mask, a drop and a keep stay as they are (a withhold
// turned into a keep would cancel a broader mask under it).
func TestLifted(t *testing.T) {
	conn := screen.Connection{ID: "con_x", Rules: []screen.DataRule{
		{Name: "bodies", Match: screen.Match{Path: "body"}, Action: screen.ActionWithhold, Unit: screen.UnitField, AdminOnly: true},
		{Name: "emails", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}}, Action: screen.ActionMask},
		{Name: "titles", Match: screen.Match{Path: "title"}, Action: screen.ActionDrop},
		{Name: "labels", Match: screen.Match{Path: "labels"}, Action: screen.ActionKeep},
	}, Locks: []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP}}}}
	got := content.Lifted(conn)
	if len(got.Rules) != 3 || got.Rules[0].Name != "emails" || got.Rules[1].Name != "titles" || got.Rules[2].Name != "labels" {
		t.Errorf("lifted rules %+v", got.Rules)
	}
	if len(got.Locks) != 1 || len(conn.Rules) != 4 || conn.Rules[0].Action != screen.ActionWithhold {
		t.Errorf("locks changed, or the input did: %+v", conn)
	}
}

// The stricter of two configurations has the restricting rules and locks of both, the keeps of both only, and
// enforce when either enforces: tightening while a release is pending applies to it, loosening doesn't.
func TestStricter(t *testing.T) {
	mask := screen.DataRule{Name: "emails", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}}, Action: screen.ActionMask}
	drop := screen.DataRule{Name: "titles", Match: screen.Match{Path: "title"}, Action: screen.ActionDrop}
	keepOld := screen.DataRule{Name: "labels", Match: screen.Match{Path: "labels"}, Action: screen.ActionKeep}
	keepNew := screen.DataRule{Name: "names", Match: screen.Match{Path: "name"}, Action: screen.ActionKeep}
	both := screen.DataRule{Name: "dates", Match: screen.Match{Path: "date"}, Action: screen.ActionKeep}
	then := screen.Connection{ID: "con_x", Mode: "enforce", Rules: []screen.DataRule{mask, keepOld, both}}
	now := screen.Connection{ID: "con_x", Mode: "audit", Rules: []screen.DataRule{drop, keepNew, both},
		Locks: []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP}}}}
	got := content.Stricter(then, now)
	names := map[string]bool{}
	for _, r := range got.Rules {
		names[r.Name] = true
	}
	if !names["emails"] || !names["titles"] || !names["dates"] || names["labels"] || names["names"] || len(got.Rules) != 3 {
		t.Errorf("rules %v", names)
	}
	if got.Mode != "enforce" || len(got.Locks) != 1 || got.ID != "con_x" {
		t.Errorf("stricter %+v", got)
	}
	hold, mark := screen.Connection{ID: "con_x"}, screen.Connection{ID: "con_x", Sensitive: screen.SensitiveMark}
	if content.Stricter(hold, mark).Sensitive != "" || content.Stricter(mark, hold).Sensitive != "" || content.Stricter(mark, mark).Sensitive != screen.SensitiveMark {
		t.Error("sensitive text that one of the two holds back is let through")
	}
}

func FuzzValidID(f *testing.F) {
	for _, s := range []string{"w_abcdefghijklmnop", "w_", "", "w_" + strings.Repeat("z", 30)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !content.ValidID(s) {
			return
		}
		if len(s) < 18 || len(s) > 28 || !strings.HasPrefix(s, "w_") {
			t.Fatalf("accepted %q", s)
		}
		for _, c := range s[2:] {
			if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz234567", c) {
				t.Fatalf("accepted %q", s)
			}
		}
	})
}
