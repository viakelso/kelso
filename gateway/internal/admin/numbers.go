package admin

import (
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// A broker keeps a bounded number of numbers to seal credentials with (06 A sealed entry is for one change) and gives none
// when it is full. So nobody gets enough of them to fill it: a person's share is a sixteenth, however many connections,
// sessions and agents they have. Two or three go with each credential somebody enters.
const (
	numberShare  = 1024
	numberWindow = 10 * time.Minute // as long as a number is good
)

// takeNumber counts a request for a number against its person's share. When that is used up it returns how long until the
// next.
func (a *Admin) takeNumber(person core.PrincipalID) (wait time.Duration, ok bool) {
	a.checkMu.Lock()
	defer a.checkMu.Unlock()
	now := a.now()
	for id, at := range a.numbers {
		if at = slices.DeleteFunc(at, func(t time.Time) bool { return now.Sub(t) >= numberWindow }); len(at) == 0 {
			delete(a.numbers, id)
		} else {
			a.numbers[id] = at
		}
	}
	at := a.numbers[person]
	if len(at) >= numberShare {
		return numberWindow - now.Sub(at[0]), false
	}
	a.numbers[person] = append(at, now)
	return 0, true
}
