package admin

import (
	"time"

	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// usageOf is how much of each server's daily limit connection c, and every connection to the same connector, used on the
// limit's day at now (09 A daily limit). Only c's own calls are told apart by whom they were for: another connection may be
// somebody's personal one.
func usageOf(servers manifest.MCPServers, c store.Connection, rows []store.MCPUsageSinceRow, now time.Time) []gen.ConnectionHealthUsage {
	var out []gen.ConnectionHealthUsage
	for _, s := range servers {
		if s.Daily == nil {
			continue
		}
		day, ends := s.Daily.Day(now)
		u := gen.ConnectionHealthUsage{Server: s.ID, Limit: s.Daily.Calls, ResetsAt: ends, Source: s.Daily.URL,
			Callers: []gen.ConnectionHealthCaller{}}
		for _, r := range rows {
			if r.Connector != c.Connector || r.Server != s.ID || r.Day != day {
				continue
			}
			u.UsedByAll += int(r.Used)
			if r.ConnectionID == c.ID {
				u.Used += int(r.Used)
				u.Callers = append(u.Callers, gen.ConnectionHealthCaller{Consumer: r.Consumer, Used: int(r.Used)})
			}
		}
		out = append(out, u)
	}
	return out
}

// fullest is the limit of which the largest part is used.
func fullest(us []gen.ConnectionHealthUsage) gen.ConnectionHealthUsage {
	f := us[0]
	for _, u := range us[1:] {
		if u.UsedByAll*f.Limit > f.UsedByAll*u.Limit {
			f = u
		}
	}
	return f
}

// nearLimit: from 80 percent on.
func nearLimit(u gen.ConnectionHealthUsage) bool { return u.UsedByAll*100 >= u.Limit*80 }
