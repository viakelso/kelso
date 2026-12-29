//go:build race

package changeset

// raceEnabled: the race detector slows the diff down several times, so wall-clock bounds don't hold.
const raceEnabled = true
