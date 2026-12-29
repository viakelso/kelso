package kit_test

import (
	"errors"
	"math"
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// A count setting reads its value, its default when unset, the largest int past an int, and refuses anything that
// isn't a count from 1 up with conflict naming the setting.
func TestCountSetting(t *testing.T) {
	conn := func(v string) kit.Connection { return kit.Connection{Config: map[string]string{"max_items": v}} }
	for v, want := range map[string]int{"": 7, "  ": 7, "1": 1, "250": 250, " 30 ": 30, "99999999999999999999999": math.MaxInt} {
		if n, err := kit.CountSetting(conn(v), "max_items", 7); err != nil || n != want {
			t.Errorf("%q: %d %v, want %d", v, n, err, want)
		}
	}
	if n, err := kit.CountSetting(kit.Connection{}, "max_items", 7); err != nil || n != 7 {
		t.Errorf("no config: %d %v", n, err)
	}
	for _, v := range []string{"0", "-1", "-99999999999999999999999", "+5", "+99999999999999999999999", "1.5", "ten", "0x10"} {
		_, err := kit.CountSetting(conn(v), "max_items", 7)
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.Conflict || !strings.Contains(ce.Reason, "max_items") || strings.Contains(ce.Reason, v) {
			t.Errorf("%q: %v", v, err)
		}
	}
	re := regexp.MustCompile(kit.CountPattern)
	for v, ok := range map[string]bool{"1": true, "100": true, "0": false, "05": false, "+5": false, "-1": false, "": false} {
		if re.MatchString(v) != ok {
			t.Errorf("CountPattern on %q: %v", v, !ok)
		}
	}
}

func TestCheckCount(t *testing.T) {
	conn := func(v string) kit.Connection { return kit.Connection{Config: map[string]string{"max_items": v}} }
	if err := kit.CheckCount(kit.Connection{}, "max_items", 3, "labels", 3); err != nil {
		t.Errorf("at the default: %v", err)
	}
	var ce *kit.CallError
	err := kit.CheckCount(kit.Connection{}, "max_items", 3, "labels", 4)
	if !errors.As(err, &ce) || ce.Code != problem.InvalidInput || ce.Reason != "input.labels: at most 3 (the connection's max_items)" {
		t.Errorf("over the default: %v", err)
	}
	if err := kit.CheckCount(conn("10"), "max_items", 3, "labels", 10); err != nil {
		t.Errorf("at the setting: %v", err)
	}
	if err := kit.CheckCount(conn("2"), "max_items", 3, "labels", 3); !errors.As(err, &ce) || ce.Code != problem.InvalidInput {
		t.Errorf("over the setting: %v", err)
	}
	if err := kit.CheckCount(conn("0"), "max_items", 3, "labels", 0); !errors.As(err, &ce) || ce.Code != problem.Conflict {
		t.Errorf("a bad setting: %v", err)
	}
}
