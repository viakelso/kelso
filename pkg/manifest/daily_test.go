package manifest

import (
	"testing"
	"time"
)

// A limit's day is the service's, not the gateway's: it ends at the service's midnight, also on the days the clock changes.
func TestDailyLimitDay(t *testing.T) {
	d := &DailyLimit{Calls: 100, TimeZone: "America/Los_Angeles", Weights: map[string]int{"search": 10}}
	for at, want := range map[string][2]string{
		"2027-01-15T07:59:59Z": {"2027-01-14", "2027-01-15T08:00:00Z"},
		"2027-01-15T08:00:00Z": {"2027-01-15", "2027-01-16T08:00:00Z"},
		"2027-03-14T12:00:00Z": {"2027-03-14", "2027-03-15T07:00:00Z"}, // 23 hours long
	} {
		now, err := time.Parse(time.RFC3339, at)
		if err != nil {
			t.Fatal(err)
		}
		if day, ends := d.Day(now); day != want[0] || ends.Format(time.RFC3339) != want[1] {
			t.Errorf("%s: %s until %s, want %v", at, day, ends.Format(time.RFC3339), want)
		}
	}
	if d.Weight("search") != 10 || d.Weight("get") != 1 {
		t.Errorf("weights %d, %d", d.Weight("search"), d.Weight("get"))
	}
}

func TestDailyLimitLint(t *testing.T) {
	for name, edit := range map[string]func(*DailyLimit){
		"":           func(*DailyLimit) {},
		".calls":     func(d *DailyLimit) { d.Calls, d.Weights = 0, nil },
		".time_zone": func(d *DailyLimit) { d.TimeZone = "Local" },
		".weights":   func(d *DailyLimit) { d.Weights["get"] = 1 },
		".url":       func(d *DailyLimit) { d.URL = "http://example.com" },
	} {
		m := withMCP(t)
		m.MCP[0].Daily = &DailyLimit{Calls: 100, TimeZone: "UTC", Weights: map[string]int{"search": 10}, URL: "https://example.com/limits"}
		edit(m.MCP[0].Daily)
		fs := Lint(m)
		if name == "" && len(fs) != 0 || name != "" && (len(fs) != 1 || fs[0].Code != "mcp_daily" || fs[0].Path != "mcp.daily"+name) {
			t.Errorf("%q: %v", name, fs)
		}
	}
}
