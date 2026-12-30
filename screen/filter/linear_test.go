//go:build !race

// These tests measure CPU time. The race detector multiplies it and finds nothing in their single goroutine, so
// `make test`, which uses it, leaves them out and `make test-timing` runs them.

package filter_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
	"viakelso.com/kelso/screen/internal/cputime"
)

// The time to screen a field grows with its length, whatever its sender fills it with: twelve times the text
// takes about twelve times as long, where a pass over all findings for each finding would take several times that.
func TestScreeningTimeIsLinear(t *testing.T) {
	const small, factor = 80 << 10, 12
	for name, unit := range map[string]string{
		"markers":   "[kelso:x] ",
		"secrets":   canary.GitHubPAT("linear") + " ",
		"links":     "Sign in: https://example.com/magic-link?token=" + strings.Repeat("ab12", 6) + "\n",
		"codes":     "your code is 482913\n",
		"tags":      `<p x="code 482913">`,
		"autolinks": "see <https://example.com/docs/a> ",
	} {
		run := func(size int) time.Duration {
			// The header makes the detectors read the text twice, the second time against what the first found.
			in := issues("Content-Type: text/plain\n\n<br>" + strings.Repeat(unit, size/len(unit)))
			start := cputime.Now(t)
			runOp(t, conn(), agentOp, issueFM, in)
			return cputime.Since(t, start)
		}
		run(small) // the first run compiles and allocates
		one, many := run(small)+run(small), run(factor*small)
		if many > factor*one {
			t.Errorf("%s: %v twice for %d KiB, %v for %d KiB", name, one, small>>10, many, factor*small>>10)
		}
		t.Logf("%s: %v twice, %v", name, one, many)
	}
}

// Hostile 1 MiB bodies stay within a per-KB budget of CPU time. CPU time, not wall
// time: a loaded host delays the run but does not add work, while quadratic behaviour would exceed it many times.
func TestHostileBodiesAreLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	const msPerKB = 4
	for name, unit := range map[string]string{
		"api_key":  "api_key=",
		"token":    "token ",
		"password": "password: ",
		"otp":      "otp 1234 ",
		"code":     "code: 4829 ",
		"urls":     "https://a.example/login?code=482913&token=x ",
		"markers":  "[kelso:removed otp] ",
		"dots":     "aaaaaaaaaaaaaaaaaaaaaaaaa.bbbbbb.",
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.Repeat(unit, (filter.DefaultMaxFieldBytes-64)/len(unit))
			out, _ := json.Marshal(map[string]any{"body": body})
			start := cputime.Now(t)
			r := filter.New().Run(context.Background(), screen.Connection{ID: "c"}, screen.Op{ID: "x"},
				screen.FieldMap{FreeText: []string{"body"}}, out)
			d := cputime.Since(t, start)
			if len(r.Screening.Unscreened) != 0 {
				t.Fatalf("not screened: %v", r.Screening.Unscreened)
			}
			if limit := time.Duration(msPerKB*len(body)/1024) * time.Millisecond; d > limit {
				t.Fatalf("%v of CPU for %d KB (limit %v)", d, len(body)/1024, limit)
			}
			t.Logf("%v of CPU for %d KB", d, len(body)/1024)
		})
	}
}
