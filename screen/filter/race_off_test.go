//go:build !race

package filter_test

// raceSlowdown scales time bounds under the race detector.
const raceSlowdown = 1
