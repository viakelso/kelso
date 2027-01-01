package outbound

import (
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

func TestProviderWaitBoundedAcrossStores(t *testing.T) {
	base := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		header string
		want   time.Duration
	}{
		{"4294967295", 10 * time.Minute}, {"18446744073709551615", 10 * time.Minute},
		{"Fri, 01 Jan 2100 00:00:00 GMT", 10 * time.Minute},
		{"600", 10 * time.Minute}, {"601", 10 * time.Minute}, {"30", 30 * time.Second},
		{"Fri, 01 Jan 2027 00:00:30 GMT", 30 * time.Second},
		{"0", time.Second}, {"-1", time.Second}, {"bad", time.Second},
		{"18446744073709551616", time.Second}, {"Thu, 01 Jan 1970 00:00:00 GMT", time.Second},
	} {
		t.Run(tc.header, func(t *testing.T) {
			now := base
			root := ceiling.NewPoolGroups()
			a, b := root.ForStore("a"), root.ForStore("b")
			for _, g := range []*ceiling.Groups{a, b} {
				g.SharedApp("con", true)
				g.Share("con", "app/team")
			}
			o := &Outbound{c: Config{Groups: a, Now: func() time.Time { return now }}}
			c := verify.Call{Record: brokerlocal.ConnectionRecord{ID: "con"}, RateGroup: "core"}
			resp := &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": []string{tc.header}}}
			o.providerWait(c, resp)
			m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 1}}}
			if wait := ceiling.RetryAfter(b.Call("con", m, "core", now)); wait != tc.want {
				t.Fatalf("wait %v, want %v", wait, tc.want)
			}
			now = now.Add(tc.want)
			if err := b.Call("con", m, "core", now); err != nil {
				t.Fatal(err)
			}
			o.providerWait(c, resp)
			if wait := ceiling.RetryAfter(b.Call("con", m, "core", now)); wait <= 0 || wait > 10*time.Minute {
				t.Fatalf("renewed wait %v", wait)
			}
		})
	}
}
