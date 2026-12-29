package team

import (
	"strconv"
	"time"
)

// DurationWords is d in plain words, in the largest unit that holds it whole: "30 days", "1 hour", "90 seconds".
func DurationWords(d time.Duration) string {
	n, unit := int64(d/time.Second), "second"
	for _, u := range []struct {
		secs int64
		name string
	}{{86400, "day"}, {3600, "hour"}, {60, "minute"}} {
		if n != 0 && n%u.secs == 0 {
			n, unit = n/u.secs, u.name
			break
		}
	}
	if n != 1 {
		unit += "s"
	}
	return strconv.FormatInt(n, 10) + " " + unit
}
