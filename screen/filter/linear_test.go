package filter_test

import (
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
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
