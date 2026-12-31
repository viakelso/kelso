package tunnel_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// A report that waits behind another says how things are when its turn comes. One built before a change on the host, and queued
// after the report of that change, would leave the gateway with the old mode.
func TestAnOlderReportDoesNotOvertake(t *testing.T) {
	b := newBroker(t, tunneltest.Start(t))
	b.stop()
	report, next := tunnel.Reports(b.state, t.Context().Done())
	for range 2 {
		go report()
	}
	time.Sleep(100 * time.Millisecond) // both are under way: one waits to be queued
	if _, err := b.state.SetHostList(brokerlocal.HostList{Hosted: true}); err != nil {
		t.Fatal(err)
	}
	next()
	if got := next().GetInstallMode(); got != string(appuse.Hosted) {
		t.Errorf("the gateway is left with %q", got)
	}
}
