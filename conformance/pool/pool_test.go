package pool

import "testing"

func TestFakeGateway(t *testing.T) {
	RunGateway(t, func(t *testing.T) Target { return Start(t).Target() })
}

func TestFakePool(t *testing.T) {
	RunPool(t, func(t *testing.T, g PoolGateway) PoolTarget { return StartPool(t, g).Target() })
}
