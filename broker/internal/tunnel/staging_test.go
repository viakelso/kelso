package tunnel_test

import (
	"testing"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
)

type stagingExecutor struct{ tunnel.Executor }

func (stagingExecutor) StagingProtocol() uint32       { return 1 }
func (stagingExecutor) SealedStagingProtocol() uint32 { return 1 }

// Even a staging-capable executor cannot advertise staged orders on a store that takes no managed orders.
func TestHelloStagingRequiresBothStoreAndHandler(t *testing.T) {
	for _, managed := range []bool{false, true} {
		for _, handler := range []bool{false, true} {
			gw := tunneltest.Start(t)
			newBrokerStore(t, gw, func(o *store.Options) { o.Managed = managed }, func(c *tunnel.Config) {
				if handler {
					c.Exec = stagingExecutor{c.Exec}
				}
			})
			hello := gw.Session(t).Hello
			got := hello.GetStagingProtocol()
			var want uint32
			if managed && handler {
				want = 1
			}
			if got != want {
				t.Fatalf("managed=%v handler=%v: staging protocol %d, want %d", managed, handler, got, want)
			}
			if sealed := hello.GetSealedStagingProtocol(); sealed != want {
				t.Fatalf("managed=%v handler=%v: sealed staging protocol %d, want %d", managed, handler, sealed, want)
			}
		}
	}
}
