package app

import (
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
)

// timeRange reads list filters' --since and --until: a duration back from now (90m, 24h, 7d), a local day
// (2026-12-01) or an RFC 3339 time. A day as --since starts at its midnight; as --until it is included, so the range
// ends at the next midnight. The range is half-open, [since, until), as the API's; a zero time is no bound.
func timeRange(sinceArg, untilArg string, now time.Time) (since, until time.Time, err error) {
	if since, err = instant("since", sinceArg, now, false); err != nil {
		return
	}
	if until, err = instant("until", untilArg, now, true); err != nil {
		return
	}
	if !since.IsZero() && !until.IsZero() && !since.Before(until) {
		err = clierr.Usage("--since must be before --until")
	}
	return
}

func instant(flag, v string, now time.Time, end bool) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, nil
	}
	if d, ok := ago(v); ok {
		return now.Add(-d), nil
	}
	if day, err := time.ParseInLocation(time.DateOnly, v, now.Location()); err == nil {
		if end {
			day = day.AddDate(0, 0, 1)
		}
		return day, nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	return time.Time{}, clierr.Usage("--" + flag + " takes a duration back from now (24h, 7d), a day (2026-12-01) or an RFC 3339 time")
}

// ago reads a positive duration, with d for days as well as Go's units.
func ago(v string) (time.Duration, bool) {
	if n, ok := strings.CutSuffix(v, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days <= 0 || days > 3660 {
			return 0, false
		}
		return time.Duration(days) * 24 * time.Hour, true
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, false
	}
	return d, true
}
