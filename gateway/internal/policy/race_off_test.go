//go:build !race

package policy

// raceEnabled: the race detector slows the YAML decoder down several times, so wall-clock bounds don't hold.
const raceEnabled = false
