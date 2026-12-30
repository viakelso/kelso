package pool

import "testing"

func TestFakeGateway(t *testing.T) {
	RunGateway(t, func(t *testing.T) Target { return Start(t).Target() })
}
