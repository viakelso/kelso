package confluence

import (
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

// TestCursorOf: only the cursor parameter of the service's next link is kept, and only a plain token.
func TestCursorOf(t *testing.T) {
	for _, tc := range []struct {
		next, want string
		ok         bool
	}{
		{"", "", true},
		{"/wiki/api/v2/spaces?cursor=abc123&limit=25", "abc123", true},
		{"/wiki/rest/api/content/search?cql=type%3Dpage&cursor=x_y-z", "x_y-z", true},
		{"/wiki/api/v2/spaces?limit=25", "", false},
		{"/wiki/api/v2/spaces?cursor=a%20b", "", false},
		{"/wiki/api/v2/spaces?cursor=" + strings.Repeat("a", kit.MaxServiceCursorLen+1), "", false},
		{"%zz", "", false},
	} {
		got, err := cursorOf(tc.next)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("cursorOf(%q) = %q, %v", tc.next, got, err)
		}
	}
}

// FuzzCQLString: a quoted value never ends its string early, so nothing of the caller's becomes CQL.
func FuzzCQLString(f *testing.F) {
	for _, s := range []string{``, `plain`, `a" OR space.id = 1`, `\`, `\"`, `a\\" AND x`, "line\nbreak"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		q := cqlString(v)
		if len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"' {
			t.Fatalf("not quoted: %s", q)
		}
		// Walk the body: every quote and backslash in it is escaped, so the string ends only at the last byte.
		body := q[1 : len(q)-1]
		var out strings.Builder
		for i := 0; i < len(body); i++ {
			switch body[i] {
			case '"':
				t.Fatalf("unescaped quote in %s", q)
			case '\\':
				i++
				if i == len(body) {
					t.Fatalf("dangling escape in %s", q)
				}
			}
			out.WriteByte(body[i])
		}
		if out.String() != v {
			t.Fatalf("round trip %q → %q", v, out.String())
		}
	})
}
