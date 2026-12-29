package view

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"reflect"
	"strings"
	"testing"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const vectorFile = "../../../api/testvectors/kelso-view.json"

// vectorView is a view as the vectors write it: the decoded members, nil lists absent.
type vectorView struct {
	Profile      string            `json:"profile,omitempty"`
	Services     []string          `json:"services,omitempty"`
	Accounts     []string          `json:"accounts,omitempty"`
	Ops          []string          `json:"ops,omitempty"`
	Defaults     map[string]string `json:"defaults,omitempty"`
	DefaultsFrom map[string]Source `json:"defaults_from,omitempty"`
	Pin          []string          `json:"pin,omitempty"`
	Budget       int               `json:"budget,omitempty"`
	Note         string            `json:"note,omitempty"`
	// Empty names the lists that are present and empty (nothing allowed), which omitempty can't write.
	Empty []string `json:"empty,omitempty"`
}

func (w vectorView) view() View {
	v := View{Profile: w.Profile, Services: w.Services, Accounts: w.Accounts, Ops: w.Ops, Defaults: w.Defaults,
		DefaultsFrom: w.DefaultsFrom, Pin: w.Pin, Budget: w.Budget, Note: w.Note}
	for _, e := range w.Empty {
		switch e {
		case "services":
			v.Services = []string{}
		case "accounts":
			v.Accounts = []string{}
		case "ops":
			v.Ops = []string{}
		}
	}
	return v
}

func fromView(v View) vectorView {
	w := vectorView{Profile: v.Profile, Services: v.Services, Accounts: v.Accounts, Ops: v.Ops, Defaults: v.Defaults,
		DefaultsFrom: v.DefaultsFrom, Pin: v.Pin, Budget: v.Budget, Note: v.Note}
	for name, l := range map[string][]string{"accounts": v.Accounts, "ops": v.Ops, "services": v.Services} {
		if l != nil && len(l) == 0 {
			w.Empty = append(w.Empty, name)
		}
	}
	if len(w.Empty) > 1 {
		sortStrings(w.Empty)
	}
	return w
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

type encodeVector struct {
	Name   string     `json:"name"`
	View   vectorView `json:"view"`
	JCS    string     `json:"jcs"`
	Header string     `json:"header"`
}

type refusedVector struct {
	Name   string `json:"name"`
	Header string `json:"header,omitempty"`
	JSON   string `json:"json,omitempty"` // encoded as base64url by the test when Header is empty
}

type narrowVector struct {
	Name   string     `json:"name"`
	A      vectorView `json:"a"`
	B      vectorView `json:"b"`
	Result vectorView `json:"result"`
}

type vectorsFile struct {
	Description string          `json:"description"`
	Encode      []encodeVector  `json:"encode"`
	Refused     []refusedVector `json:"refused"`
	Narrow      []narrowVector  `json:"narrow"`
}

const (
	conWork = "con_7h2kaaaaaaaaaaaaaaaaaaaaaa"
	conOSS  = "con_3m9qaaaaaaaaaaaaaaaaaaaaaa"
	conJira = "con_jiraaaaaaaaaaaaaaaaaaaaaaa"
)

var encodeInputs = []encodeVector{
	{Name: "version-only", View: vectorView{}},
	{Name: "design-example", View: vectorView{Profile: "home", Services: []string{"atlassian", "github"},
		Accounts: []string{conWork, conOSS}, Ops: []string{"*"}, Defaults: map[string]string{"github": conOSS},
		Pin: []string{"github.issue.get"}, Budget: 5000,
		Note: "Open-source work: use the oss GitHub account unless told otherwise."}},
	{Name: "defaults-with-sources", View: vectorView{Defaults: map[string]string{"github": conWork, "atlassian": conJira},
		DefaultsFrom: map[string]Source{"github": SourceEnv, "atlassian": SourceFolder}}},
	{Name: "nothing-allowed", View: vectorView{Profile: "acme-ro", Empty: []string{"accounts", "ops", "services"}}},
	{Name: "unsorted-duplicates-normalised", View: vectorView{Services: []string{"slack", "github", "slack"},
		Pin: []string{"slack.chat.post", "github.issue.get@2", "github.issue.get@2"}}},
	{Name: "note-unicode", View: vectorView{Note: "Notiz für Ordner: café 😀 \"quoted\" a\\b"}},
}

func encodeVectors(t *testing.T) []encodeVector {
	t.Helper()
	out := make([]encodeVector, len(encodeInputs))
	for i, in := range encodeInputs {
		b, err := in.View.view().Canonical()
		if err != nil {
			t.Fatalf("%s: %v", in.Name, err)
		}
		h, err := in.View.view().Encode()
		if err != nil {
			t.Fatalf("%s: %v", in.Name, err)
		}
		out[i] = encodeVector{Name: in.Name, View: in.View, JCS: string(b), Header: h}
	}
	return out
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

var refusedInputs = []refusedVector{
	{Name: "empty", Header: ""},
	{Name: "padding", Header: b64(`{"v":1}`) + "="},
	{Name: "standard-alphabet", Header: "eyJ2IjoxfQ+/"},
	{Name: "not-canonical-space", JSON: `{"v": 1}`},
	{Name: "not-canonical-order", JSON: `{"v":1,"profile":"a"}`},
	{Name: "duplicate-member", JSON: `{"v":1,"v":1}`},
	{Name: "no-version", JSON: `{"profile":"a"}`},
	{Name: "version-2", JSON: `{"v":2}`},
	{Name: "unknown-member", JSON: `{"scopes":["admin:*"],"v":1}`},
	{Name: "null-list", JSON: `{"services":null,"v":1}`},
	{Name: "unsorted-list", JSON: `{"services":["slack","github"],"v":1}`},
	{Name: "duplicate-list-entry", JSON: `{"services":["github","github"],"v":1}`},
	{Name: "bad-connection-id", JSON: `{"accounts":["github-work"],"v":1}`},
	{Name: "bad-glob", JSON: `{"ops":["github.**"],"v":1}`},
	{Name: "pin-glob", JSON: `{"pin":["github.*"],"v":1}`},
	{Name: "empty-pin", JSON: `{"pin":[],"v":1}`},
	{Name: "defaults-label", JSON: `{"defaults":{"github":"github-work"},"v":1}`},
	{Name: "defaults-from-without-default", JSON: `{"defaults":{"github":"` + conWork + `"},"defaults_from":{"atlassian":"env"},"v":1}`},
	{Name: "defaults-from-bad-source", JSON: `{"defaults":{"github":"` + conWork + `"},"defaults_from":{"github":"repo"},"v":1}`},
	{Name: "defaults-from-profile-implicit", JSON: `{"defaults":{"github":"` + conWork + `"},"defaults_from":{"github":"profile"},"v":1}`},
	{Name: "budget-zero", JSON: `{"budget":0,"v":1}`},
	{Name: "budget-low", JSON: `{"budget":499,"v":1}`},
	{Name: "budget-fraction", JSON: `{"budget":5000.5,"v":1}`},
	{Name: "note-501", JSON: `{"note":"` + strings.Repeat("é", 501) + `","v":1}`},
	{Name: "profile-upper", JSON: `{"profile":"Home","v":1}`},
	{Name: "profile-empty", JSON: `{"profile":"","v":1}`},
	{Name: "too-large", Header: strings.Repeat("A", MaxHeader+1)},
}

func refusedVectors() []refusedVector {
	out := make([]refusedVector, len(refusedInputs))
	for i, r := range refusedInputs {
		if r.JSON != "" {
			r.Header = b64(r.JSON)
		}
		out[i] = r
	}
	return out
}

var narrowInputs = []narrowVector{
	{Name: "folder-narrows-profile",
		A: vectorView{Profile: "home", Services: []string{"github", "atlassian"}, Ops: []string{"*"},
			Defaults: map[string]string{"github": conWork}, Budget: 5000, Pin: []string{"atlassian.jira.issue.get"}},
		B: vectorView{Services: []string{"github"}, Ops: []string{"github.*"},
			Defaults: map[string]string{"github": conOSS}, DefaultsFrom: map[string]Source{"github": SourceFolder},
			Pin: []string{"github.issue.get"}, Note: "folder note"}},
	{Name: "disjoint-services", A: vectorView{Services: []string{"github"}}, B: vectorView{Services: []string{"slack"}}},
	{Name: "partial-glob-overlap-drops", A: vectorView{Ops: []string{"github.*"}}, B: vectorView{Ops: []string{"*.get"}}},
	{Name: "glob-kept-when-covered", A: vectorView{Ops: []string{"github.*", "atlassian.jira.issue.get"}},
		B: vectorView{Ops: []string{"github.issue.*", "atlassian.jira.*"}}},
	{Name: "env-overrides-folder", A: vectorView{Defaults: map[string]string{"github": conOSS},
		DefaultsFrom: map[string]Source{"github": SourceFolder}},
		B: vectorView{Defaults: map[string]string{"github": conWork}, DefaultsFrom: map[string]Source{"github": SourceEnv}}},
	{Name: "unrestricted-side", A: vectorView{}, B: vectorView{Accounts: []string{conWork}, Budget: 9000}},
}

func narrowVectors() []narrowVector {
	out := make([]narrowVector, len(narrowInputs))
	for i, n := range narrowInputs {
		n.Result = fromView(n.A.view().Narrow(n.B.view()))
		out[i] = n
	}
	return out
}

func TestVectors(t *testing.T) {
	got := vectorsFile{
		Description: "Kelso-View (24 The view; sdk/go/view). encode: a view, its RFC 8785 form and the header " +
			"(base64url without padding); lists are sets, sorted and deduplicated; `empty` names lists present " +
			"and empty (nothing allowed), as against absent (unrestricted). refused: header values every decoder " +
			"must refuse (json is the decoded text where it is JSON). narrow: a.Narrow(b), b the nearer layer.",
		Encode: encodeVectors(t), Refused: refusedVectors(), Narrow: narrowVectors(),
	}
	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if *updateVectors {
		if err := os.WriteFile(vectorFile, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, b) {
		t.Fatalf("%s differs from what the package produces (go test -update-vectors after a deliberate change)", vectorFile)
	}
	var f vectorsFile
	if err := json.Unmarshal(want, &f); err != nil {
		t.Fatal(err)
	}
	for _, e := range f.Encode {
		v, err := Decode(e.Header)
		if err != nil {
			t.Fatalf("%s: decode: %v", e.Name, err)
		}
		again, err := v.Encode()
		if err != nil || again != e.Header {
			t.Fatalf("%s: round trip %q, %v", e.Name, again, err)
		}
		if !reflect.DeepEqual(fromView(v), fromView(e.View.view().normalized())) {
			t.Fatalf("%s: decoded %+v", e.Name, v)
		}
	}
	for _, r := range f.Refused {
		if _, err := Decode(r.Header); err == nil {
			t.Fatalf("%s: accepted", r.Name)
		} else if strings.Contains(err.Error(), "admin") || strings.Contains(err.Error(), "repo") {
			t.Fatalf("%s: the error quotes the view: %v", r.Name, err)
		}
	}
}

func TestMatching(t *testing.T) {
	v := View{Services: []string{"github"}, Accounts: []string{conWork}, Ops: []string{"*.get", "github.pull.merge@2"},
		Defaults: map[string]string{"github": conWork}, DefaultsFrom: map[string]Source{"github": SourceEnv}}
	for _, c := range []struct {
		op   string
		ver  int
		want bool
	}{{"github.issue.get", 1, true}, {"github.issue.list", 1, false}, {"github.pull.merge", 2, true},
		{"github.pull.merge", 1, false}, {"atlassian.jira.issue.get", 1, false}} {
		if got := v.AllowsOp(c.op, c.ver); got != c.want {
			t.Errorf("AllowsOp(%s@%d) = %v", c.op, c.ver, got)
		}
	}
	if !v.AllowsAccount(conWork) || v.AllowsAccount(conOSS) || (View{}).AllowsAccount(conOSS) == false {
		t.Fatal("AllowsAccount")
	}
	if (View{Accounts: []string{}}).AllowsAccount(conWork) || (View{Services: []string{}}).AllowsOp("github.issue.get", 1) {
		t.Fatal("an empty list must allow nothing")
	}
	if id, from, ok := v.Default("github"); !ok || id != conWork || from != SourceEnv {
		t.Fatalf("Default: %s %s %v", id, from, ok)
	}
	if _, from, _ := (View{Defaults: map[string]string{"atlassian": conJira}}).Default("atlassian"); from != SourceProfile {
		t.Fatalf("implicit source %s", from)
	}
	if _, err := FromHeader(nil); !errors.Is(err, ErrNoView) {
		t.Fatalf("no header: %v", err)
	}
	h, _ := View{}.Encode()
	if _, err := FromHeader([]string{h, h}); err == nil {
		t.Fatal("two headers accepted")
	}
}

// The implicit source is never written, so a view with and without it has one encoding (the gateway's cache key).
func TestEncodeLeavesImplicitSourceOut(t *testing.T) {
	d := map[string]string{"github": conWork}
	a, err := View{Defaults: d, DefaultsFrom: map[string]Source{"github": SourceProfile}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := (View{Defaults: d}).Encode(); a != b {
		t.Fatalf("two encodings: %s and %s", a, b)
	}
	if v, err := Decode(a); err != nil || v.DefaultsFrom != nil {
		t.Fatalf("decode: %+v %v", v, err)
	}
}

func TestEncodeRefusesOversize(t *testing.T) {
	var accounts []string
	for i := range MaxList {
		accounts = append(accounts, "con_"+strings.Repeat(string(rune('a'+i%26)), 60)+string(rune('a'+i/26)))
	}
	if _, err := (View{Accounts: accounts}).Encode(); err == nil {
		t.Fatal("a view over 4 KiB encoded")
	}
}

// Narrow only narrows: whatever both views allow, the result allows, and the result never allows what either
// view refuses.
func TestNarrowProperty(t *testing.T) {
	services := []string{"github", "atlassian", "slack"}
	accounts := []string{conWork, conOSS, conJira}
	globs := []string{"*", "github.*", "*.get", "github.issue.*", "atlassian.jira.issue.get", "slack.*", "*.list"}
	ops := []string{"github.issue.get", "github.issue.list", "github.pull.merge", "atlassian.jira.issue.get", "slack.chat.post"}
	// The dimensions narrow independently, so every pair of values of each is checked.
	subsets := func(from []string) [][]string {
		out := [][]string{nil} // unrestricted
		for mask := range 1 << len(from) {
			sub := []string{}
			for k, x := range from {
				if mask&(1<<k) != 0 {
					sub = append(sub, x)
				}
			}
			out = append(out, sub)
		}
		return out
	}
	check := func(a, b View) {
		t.Helper()
		n := a.Narrow(b)
		if _, err := n.Encode(); err != nil {
			t.Fatalf("narrowed view doesn't encode: %v", err)
		}
		for _, op := range ops {
			if n.AllowsOp(op, 1) && (!a.AllowsOp(op, 1) || !b.AllowsOp(op, 1)) {
				t.Fatalf("%s widened: %+v . %+v = %+v", op, a, b, n)
			}
		}
		for _, c := range accounts {
			if n.AllowsAccount(c) != (a.AllowsAccount(c) && b.AllowsAccount(c)) {
				t.Fatalf("%s: accounts intersect exactly", c)
			}
		}
		for _, s := range services {
			if n.AllowsService(s) != (a.AllowsService(s) && b.AllowsService(s)) {
				t.Fatalf("%s: services intersect exactly", s)
			}
		}
		// The encoding is the cache key: Narrow is commutative on the sets.
		x, _ := n.Encode()
		y, _ := b.Narrow(a).Encode()
		if x != y {
			t.Fatalf("narrow is not commutative on sets: %s vs %s", x, y)
		}
	}
	for _, a := range subsets(services) {
		for _, b := range subsets(services) {
			check(View{Services: a}, View{Services: b})
		}
	}
	for _, a := range subsets(accounts) {
		for _, b := range subsets(accounts) {
			check(View{Accounts: a}, View{Accounts: b})
		}
	}
	for _, a := range subsets(globs) {
		for _, b := range subsets(globs) {
			check(View{Ops: a}, View{Ops: b})
		}
	}
}

func FuzzDecode(f *testing.F) {
	for _, e := range encodeInputs {
		h, _ := e.View.view().Encode()
		f.Add(h)
	}
	f.Fuzz(func(t *testing.T, h string) {
		v, err := Decode(h)
		if err != nil {
			return
		}
		again, err := v.Encode()
		if err != nil || again != h {
			t.Fatalf("accepted a header that doesn't re-encode to itself: %q -> %q (%v)", h, again, err)
		}
	})
}
