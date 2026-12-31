package removal

import "time"

// SetTimes shortens a round and a turn.
func (r *Remover) SetTimes(round, turn time.Duration) { r.round, r.turn = round, turn }
