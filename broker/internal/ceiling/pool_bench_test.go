package ceiling

import (
	"fmt"
	"testing"
	"time"
	"viakelso.com/kelso/pkg/manifest"
)

func BenchmarkPoolEviction(b *testing.B) {
	for b.Loop() {
		b.StopTimer()
		root := NewPoolGroups()
		now := time.Unix(1000, 0)
		m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 1}}}
		for i := range 1000 {
			store := root.ForStore(fmt.Sprint(i))
			for j := range 10 {
				con := fmt.Sprint(j)
				store.SharedApp(con, true)
				store.Share(con, fmt.Sprint("app", i))
				_ = store.Call(con, m, "core", now)
			}
		}
		b.StartTimer()
		root.mu.Lock()
		root.evict(now)
		root.mu.Unlock()
	}
}
