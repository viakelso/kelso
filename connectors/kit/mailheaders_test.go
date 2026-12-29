package kit_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

func TestMailMessageIDs(t *testing.T) {
	got := kit.MailMessageIDs(`<a1@x.example> (comment) "<not id>" <a1@x.example>`+"\t<b2@y.example><c3@z.example> junk <bad> <sp ace@x>", 900)
	if want := []string{"<a1@x.example>", "<b2@y.example>", "<c3@z.example>"}; !slices.Equal(got, want) {
		t.Errorf("ids %q, want %q", got, want)
	}
	if got := kit.MailMessageIDs(`(re "<x@y>" \) <c@d>) "<q@r>" <real@z> (a (nested <n@m>) one)`, 900); !slices.Equal(got, []string{"<real@z>"}) {
		t.Errorf("ids in comments and quoted strings: %q", got)
	}
	if got := kit.MailMessageIDs("<toolong@x.example>", 10); got != nil {
		t.Errorf("an id past maxLen: %q", got)
	}
}

// TestMailMessageIDsLinear: a hostile References header of many ids is read in linear time.
func TestMailMessageIDsLinear(t *testing.T) {
	var b strings.Builder
	for i := range 200000 {
		fmt.Fprintf(&b, "<%d@x.example> ", i)
	}
	start := time.Now()
	if got := kit.MailMessageIDs(b.String(), 900); len(got) != 200000 {
		t.Fatalf("%d ids", len(got))
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("200000 ids took %v", d)
	}
}

func TestMailReferences(t *testing.T) {
	ids := []string{"<1@a>", "<2@a>", "<3@a>", "<4@a>"}
	for _, c := range []struct {
		most int
		want []string
	}{
		{0, nil}, {1, []string{"<1@a>"}}, {2, []string{"<1@a>", "<4@a>"}}, {3, []string{"<1@a>", "<3@a>", "<4@a>"}}, {4, ids}, {9, ids},
	} {
		if got := kit.MailReferences(ids, c.most); !slices.Equal(got, c.want) {
			t.Errorf("most %d: %q, want %q", c.most, got, c.want)
		}
	}
}

func TestMailNameShowsOtherAddress(t *testing.T) {
	for _, c := range []struct {
		name, addr string
		want       bool
	}{
		{"", "x@evil.example", false},
		{"Ann", "ann@example.org", false},
		{"ANN@example.org", "ann@example.org", false},
		{"ceo@corp.example", "x@evil.example", true},
		{"ceo＠corp", "x@evil.example", true},
		{"(ceo@corp.example).", "x@evil.example", true},
		{strings.Repeat("x@evil.example ", 12) + "ceo@corp.example", "x@evil.example", true},
		{strings.Repeat("x@evil.example ", 12), "x@evil.example", false},
		// "." look-alikes read as ".": a host shown with them is still another address.
		{"ceo@corp．example", "x@evil.example", true},
		{"ceo@corp。example", "x@evil.example", true},
		{"ceo@corp｡example", "x@evil.example", true},
		{"ceo@corp\u2024example", "x@evil.example", true},
		{"ann@example．org", "ann@example.org", false},
		// A bidirectional control with an "@" can reorder what a reader sees.
		{"\u202eelpmaxe.proc@oec", "x@evil.example", true},
		{"\u2067ceo@corp\u2069", "x@evil.example", true},
		{"\u202eAnn", "ann@example.org", false},
		// Ordinary names.
		{"Smith, Ann (Sales)", "ann@example.org", false},
		{"Ann O'Brien", "ann@example.org", false},
		{"Ann @ Corp", "ann@example.org", false},
		{"Ann. B.", "ann@example.org", false},
		{"José Müller 。", "jose@example.org", false},
	} {
		if got := kit.MailNameShowsOtherAddress(c.name, c.addr); got != c.want {
			t.Errorf("%q / %q: %v", c.name, c.addr, got)
		}
	}
}

// TestMailMessageIDsHostile: values a hostile sender writes give only well-formed ids outside comments and quoted
// strings, and deep or unclosed nesting is read in linear time.
func TestMailMessageIDsHostile(t *testing.T) {
	for _, c := range []struct {
		v    string
		want []string
	}{
		{"<a@b>\r\n <c@d>\r\n\t<e@f>", []string{"<a@b>", "<c@d>", "<e@f>"}}, // folded, unfolded or not
		{"<a\x00b@c> <ok@d>", []string{"<ok@d>"}},                           // a NUL is no id
		{"<a@b\x00>", nil},
		{"=?utf-8?q?=3Cx@y=3E?= <ok@d>", []string{"<ok@d>"}}, // encoded words are not decoded
		{"<x@y> (unclosed <c@d>", []string{"<x@y>"}},         // an unclosed comment runs to the end
		{`<x@y> "unclosed <q@r>`, []string{"<x@y>"}},         // so does a quoted string
		{`(a \( <c@d>) <x@y>`, []string{"<x@y>"}},            // a quoted-pair doesn't open a comment
		{`"a \" <q@r>" <x@y>`, []string{"<x@y>"}},            // nor end a quoted string
		{`((<c@d>) <e@f>) <x@y>`, []string{"<x@y>"}},
		{"<x@ü.example> <ok@d>", []string{"<ok@d>"}}, // non-ASCII is no id
		{"<@b> <a@> <a@b@c>", []string{"<a@b@c>"}},
		{"<<a@b>>", []string{"<a@b>"}},
	} {
		if got := kit.MailMessageIDs(c.v, 900); !slices.Equal(got, c.want) {
			t.Errorf("%q: %q, want %q", c.v, got, c.want)
		}
	}
	for _, v := range []string{
		strings.Repeat("(", 1<<20) + "<c@d>" + strings.Repeat(")", 1<<20),
		strings.Repeat(`"\`, 1<<20),
		strings.Repeat("<", 1<<20) + strings.Repeat(">", 1<<20),
		strings.Repeat("<a@b", 1<<18),
	} {
		start := time.Now()
		if got := kit.MailMessageIDs(v, 900); got != nil {
			t.Errorf("%d octets: %d ids", len(v), len(got))
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%d octets took %v", len(v), d)
		}
	}
}

func TestMailReplyReferences(t *testing.T) {
	for _, c := range []struct {
		reply string
		refs  []string
		want  []string
	}{
		{"", []string{"<a@x>"}, nil},
		{"<p@x>", nil, []string{"<p@x>"}},
		{"<p@x>", []string{"<r@x>", "<m@x>"}, []string{"<r@x>", "<m@x>", "<p@x>"}},
		{"<p@x>", []string{"<r@x>", "<p@x>", "<r@x>", "<m@x>"}, []string{"<r@x>", "<m@x>", "<p@x>"}},
	} {
		if got := kit.MailReplyReferences(c.reply, c.refs); !slices.Equal(got, c.want) {
			t.Errorf("%q %q: %q, want %q", c.reply, c.refs, got, c.want)
		}
	}
}
