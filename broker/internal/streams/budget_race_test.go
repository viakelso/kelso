//go:build race

package streams_test

import "time"

// latency is the wall-time budget of a streamed message from the service to a batch. The requirement is one
// second; the race detector slows the broker several times over, so a -race build allows three.
const latency = 3 * time.Second
