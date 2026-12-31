package manifest

import (
	"net/url"
	"time"
	_ "time/tzdata" // the day of a limit ends at the same moment on every host
)

// DailyLimit is how many calls a day a service allows on one of its MCP servers (09 A daily limit). kelso only counts against
// it, as an estimate: the service decides when it is reached.
type DailyLimit struct {
	Calls    int            `json:"calls"`
	TimeZone string         `json:"time_zone"`         // whose midnight ends the day ("America/Los_Angeles")
	Weights  map[string]int `json:"weights,omitempty"` // tools that count more than once, by name
	URL      string         `json:"url"`               // where the service says so
}

// Weight is how many calls one call of tool counts as.
func (d *DailyLimit) Weight(tool string) int { return max(d.Weights[tool], 1) }

// Day returns the date of the limit's day at now, as in time.DateOnly, and when that day ends.
func (d *DailyLimit) Day(now time.Time) (date string, ends time.Time) {
	loc, err := time.LoadLocation(d.TimeZone)
	if err != nil {
		loc = time.UTC // lint refuses it
	}
	now = now.In(loc)
	y, m, n := now.Date()
	return now.Format(time.DateOnly), time.Date(y, m, n+1, 0, 0, 0, 0, loc).UTC()
}

func (l *linter) dailyLimit(at string, d *DailyLimit) {
	const code = "mcp_daily"
	if d == nil {
		return
	}
	if d.Calls < 1 {
		l.add(at+".calls", code, "at least 1")
	}
	if _, err := time.LoadLocation(d.TimeZone); err != nil || d.TimeZone == "" || d.TimeZone == "Local" {
		l.add(at+".time_zone", code, "%q is not a time zone", d.TimeZone)
	}
	for tool, n := range d.Weights {
		if !ValidToolName(tool) || n < 2 || n > d.Calls {
			l.add(at+".weights", code, "%q: a tool's name with how often it counts, from 2 to calls", tool)
		}
	}
	if u, err := url.Parse(d.URL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		l.add(at+".url", code, "an https address")
	}
}
