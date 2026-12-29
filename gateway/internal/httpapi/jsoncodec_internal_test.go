package httpapi

import (
	"encoding/json"
	"testing"
)

// encoding/json matches a key to a field case-insensitively, with Unicode folds (ſ for s, K for k), and the last of two
// such keys wins; a step-up's statement reads keys exactly. The codec refuses a key that isn't byte-equal to the field
// it would fill, at any depth, so what is shown is what is decoded.
func TestCodecRefusesFoldedKeys(t *testing.T) {
	type inner struct {
		Level string `json:"level"`
	}
	type body struct {
		Scopes []string          `json:"scopes"`
		Inner  *inner            `json:"inner"`
		Items  []inner           `json:"items"`
		Free   map[string]string `json:"free"`
		Plain  string
	}
	c := numberCodec{}
	for _, bad := range []string{
		`{"scopes":["read"],"ſcopes":["admin"]}`,
		`{"Scopes":["admin"]}`,
		`{"inner":{"Level":"high"}}`,
		`{"items":[{"level":"low"},{"LEVEL":"high"}]}`,
		`{"plain":"x"}`,
	} {
		var b body
		if err := c.Unmarshal([]byte(bad), &b); err == nil {
			t.Errorf("%s decoded: %+v", bad, b)
		}
	}
	var b body
	if err := c.Unmarshal([]byte(`{"scopes":["read"],"inner":{"level":"low"},"items":[{"level":"x"}],"free":{"Host":"h","host":"i"},"Plain":"p","other":1}`), &b); err != nil {
		t.Fatal(err)
	}
	if b.Free["Host"] != "h" || b.Plain != "p" || b.Inner.Level != "low" {
		t.Fatalf("decoded %+v", b)
	}
}

// Keys under a value the API passes through (an op's input, a raw HTTP body, GraphQL variables) are the caller's own: a
// map or an interface never folds, so "Status" and "status" side by side are two keys, kept.
func TestCodecKeepsCaseDistinctPassthroughKeys(t *testing.T) {
	type body struct {
		Input map[string]any  `json:"input"`
		Any   any             `json:"any"`
		Raw   json.RawMessage `json:"raw"`
	}
	in := `{"input":{"Status":"a","status":"b","vars":{"ID":1,"id":2}},"any":{"Kind":1,"kind":2},"raw":{"Host":"h","host":"i"}}`
	var b body
	if err := (numberCodec{}).Unmarshal([]byte(in), &b); err != nil {
		t.Fatal(err)
	}
	if b.Input["Status"] != "a" || b.Input["status"] != "b" {
		t.Fatalf("input %+v", b.Input)
	}
	// A struct under a map is still a struct: its fields don't take a folded key, while the map's own keys are kept.
	type entry struct {
		Level string `json:"level"`
	}
	var byName map[string]entry
	if err := (numberCodec{}).Unmarshal([]byte(`{"A":{"level":"x"},"a":{"level":"y"}}`), &byName); err != nil || len(byName) != 2 {
		t.Fatalf("struct values under a map: %v %v", byName, err)
	}
	for _, bad := range []string{`{"a":{"Level":"admin"}}`, `{"a":{"level":"x","LEVEL":"y"}}`} {
		var m map[string]entry
		if err := (numberCodec{}).Unmarshal([]byte(bad), &m); err == nil {
			t.Errorf("%s decoded: %+v", bad, m)
		}
	}
	var top map[string]any
	if err := (numberCodec{}).Unmarshal([]byte(`{"Status":"a","status":"b"}`), &top); err != nil || len(top) != 2 {
		t.Fatalf("a map body: %v %v", top, err)
	}
}
