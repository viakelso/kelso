package manifest

import "testing"

func TestHintKindOf(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kind   HintKind
		prefix string
	}{
		{"X-Poll-Interval", HintSeconds, "X-Poll-Interval"},
		{"Retry-After", HintSeconds, "Retry-After"},
		{"RateLimit-Remaining", HintRemaining, "RateLimit"},
		{"ratelimit-reset", HintReset, "ratelimit"},
		{"X-RateLimit-Requests-Reset", HintReset, "X-RateLimit-Requests"},
		{"RateLimit-Limit", HintLimit, "RateLimit"},
		{"-Reset", HintSeconds, "-Reset"},
	} {
		if k, p := HintKindOf(tc.name); k != tc.kind || p != tc.prefix {
			t.Errorf("%s: %v %q, want %v %q", tc.name, k, p, tc.kind, tc.prefix)
		}
	}
}
