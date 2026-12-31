package policy

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// The tests write documents with names, as a person does, and read results with names. In between, the policy sees ids: each
// name has one, the same in every test.

var (
	labelsByID sync.Map
	conIDRe    = regexp.MustCompile(`con_[a-z2-7]{26}`)
)

// conID is the id of the connection called label.
func conID(label string) core.ConnectionID {
	if idLike(label) {
		return core.ConnectionID(label)
	}
	sum := sha256.Sum256([]byte(label))
	id := "con_" + strings.ToLower(base32.StdEncoding.EncodeToString(sum[:]))[:26]
	labelsByID.Store(id, label)
	return core.ConnectionID(id)
}

// byID is src with the names of connections replaced by their ids. A source in which that fails stays as it is.
func byID(src []byte) []byte {
	out, _, errs := rewriteNames(src, "label", "id", func(name string) (string, string) {
		if !labelRe.MatchString(name) {
			return name, ""
		}
		return string(conID(name)), ""
	})
	if len(errs) > 0 {
		return src
	}
	return out
}

// byLabel is s with the ids of the tests' connections replaced by their names.
func byLabel(s string) string {
	return conIDRe.ReplaceAllStringFunc(s, func(id string) string {
		if l, ok := labelsByID.Load(id); ok {
			return l.(string)
		}
		return id
	})
}

// testConnections are the connections a fixture may name.
var testConnections = func() (cons []ConnectionName) {
	for _, l := range []string{"github-org", "slack", "other", "m", "work-mail", "home-mail"} {
		cons = append(cons, ConnectionName{ID: conID(l), Label: l})
	}
	return cons
}()

func allByLabel(l []string) []string {
	if l == nil {
		return nil
	}
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = byLabel(s)
	}
	return out
}

func named(err error) error {
	if pe, ok := err.(*ParseError); ok { //nolint:errorlint // the parser returns it unwrapped
		return &ParseError{Path: byLabel(pe.Path), Msg: byLabel(pe.Msg)}
	}
	return err
}

func parseNamed(src []byte, opts ...Option) (*Document, *Policy, error) {
	doc, p, err := parse(byID(src), opts...)
	return doc, p, named(err)
}

func documentNamed(src []byte, opts ...Option) (*Document, error) {
	doc, err := ParseDocument(byID(src), opts...)
	return doc, named(err)
}

// jsonNamed is v as JSON with names, for a golden file.
func jsonNamed(t testing.TB, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return json.RawMessage(byLabel(string(b)))
}
