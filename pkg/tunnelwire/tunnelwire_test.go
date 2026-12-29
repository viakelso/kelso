package tunnelwire

import "testing"

func TestResponseSize(t *testing.T) {
	for n, ok := range map[uint64]bool{0: false, MinMaxResponse - 1: false, MinMaxResponse: true,
		DefaultMaxResponse: true, MaxMaxResponse: true, MaxMaxResponse + 1: false} {
		if err := CheckMaxResponse(n); (err == nil) != ok {
			t.Errorf("CheckMaxResponse(%d): %v", n, err)
		}
	}
	for in, want := range map[uint64]uint64{0: LegacyMaxResponse, 1: MinMaxResponse, DefaultMaxResponse: DefaultMaxResponse,
		MaxMaxResponse + 1: MaxMaxResponse} {
		if got := Announced(in); got != want {
			t.Errorf("Announced(%d) = %d, want %d", in, got, want)
		}
	}
	if Counted(SmallBody) != 0 || Counted(SmallBody+1) != SmallBody+1 || Window(DefaultMaxResponse) != 2*DefaultMaxResponse {
		t.Error("window")
	}
}

func TestRequestSizes(t *testing.T) {
	for _, c := range []struct {
		name          string
		check         func(uint64) error
		min, def, max uint64
	}{{"request", CheckMaxRequest, MinMaxRequest, DefaultMaxRequest, MaxMaxRequest},
		{"headers", CheckMaxHeaders, MinMaxHeaders, DefaultMaxHeaders, MaxMaxHeaders}} {
		for n, ok := range map[uint64]bool{0: false, c.min - 1: false, c.min: true, c.def: true, c.max: true, c.max + 1: false} {
			if err := c.check(n); (err == nil) != ok {
				t.Errorf("%s %d: %v", c.name, n, err)
			}
		}
	}
	if b, h := RequestLimits(0, 0); b != MinMaxRequest || h != MinMaxHeaders {
		t.Errorf("nothing announced: %d %d", b, h)
	}
	if b, h := RequestLimits(DefaultMaxRequest, DefaultMaxHeaders); b != DefaultMaxRequest || h != DefaultMaxHeaders {
		t.Errorf("the defaults: %d %d", b, h)
	}
	if b, h := RequestLimits(1<<60, 1<<60); b != MaxMaxRequest || h != MaxMaxHeaders {
		t.Errorf("too much: %d %d", b, h)
	}
}
