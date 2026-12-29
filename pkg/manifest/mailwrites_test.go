package manifest_test

import (
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

// MailWrites counts each verb a mail write declares once; reads and HTTP ops count none.
func TestMailWrites(t *testing.T) {
	verbs := func(vs ...string) []manifest.Route {
		var rs []manifest.Route
		for _, v := range vs {
			rs = append(rs, manifest.Route{Verb: v})
		}
		return rs
	}
	for _, c := range []struct {
		name string
		op   manifest.Op
		want int
	}{
		{"send", manifest.Op{Kind: manifest.KindWrite, Routes: verbs("smtp.submit", "imap.list", "imap.append")}, 3},
		{"a verb listed twice", manifest.Op{Kind: manifest.KindWrite, Routes: verbs("imap.list", "imap.list", "imap.move")}, 2},
		{"read", manifest.Op{Kind: manifest.KindRead, Routes: verbs("imap.list", "imap.fetch_meta")}, 0},
		{"http", manifest.Op{Kind: manifest.KindWrite, Routes: []manifest.Route{{Method: "POST", Path: "/x"}}}, 0},
	} {
		if got := manifest.MailWrites(c.op); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
