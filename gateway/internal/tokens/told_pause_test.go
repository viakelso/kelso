package tokens_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// While nobody has counted a pause, an end moves with the clock. The person isn't told of it again for that, nor when it is counted.
func TestAnEndIsToldOnceAfterASleep(t *testing.T) {
	e := setup(t)
	_, _, p := e.device(allScope)
	e.usedBefore(p.Family, 25*day, daySec)
	storetest.SwitchedOff(t, e.db, 35*day)
	ends, err := e.svc.NearEnds(e.ctx, e.wsp, e.owner)
	if err != nil || len(ends) != 1 || ends[0].Told {
		t.Fatalf("after the sleep: %+v, %v", ends, err)
	}
	if err := e.svc.ToldEnds(e.ctx, e.wsp, e.owner, ends); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // the end is compared in seconds
	for _, when := range []string{"before the round", "after it"} {
		if ends, err := e.svc.NearEnds(e.ctx, e.wsp, e.owner); err != nil || len(ends) != 1 || !ends[0].Told {
			t.Errorf("%s: %+v, %v", when, ends, err)
		}
		e.sweep()
	}
}
