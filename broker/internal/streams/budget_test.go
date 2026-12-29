//go:build !race

package streams_test

import "time"

// latency is the wall-time budget of a streamed message from the service to a batch: one second (23 Near real
// time). A -race build allows more (budget_race_test.go).
const latency = time.Second
