package kit_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// A reaction-like write whose message field has a second name: ts is an alias of timestamp.
type reactIn struct {
	Channel   string `json:"channel" kelso:"summary,target" doc:"Channel"`
	Timestamp string `json:"timestamp,omitempty" kelso:"summary,target" doc:"Message"`
	TS        string `json:"ts,omitempty" kelso:"alias_of=timestamp" doc:"Message (another name for timestamp)"`
	Name      string `json:"name" kelso:"summary" doc:"Reaction"`
}

type reactOut struct {
	Timestamp string `json:"timestamp"`
	TS        string `json:"ts,omitempty"`
}

var reactOp = kit.Op[reactIn, reactOut]{
	ID: "demo.reaction.add", Version: 1, Title: "React", Summary: "React {name} to {timestamp} in {channel}",
	Targets: kit.Targets{"timestamp": func(_ kit.Ctx, v string) (string, error) { return strings.TrimSpace(v), nil }},
	Preview: func(_ kit.Ctx, in reactIn) (kit.Preview, error) { return kit.Preview{Text: in.Timestamp}, nil },
	Run: func(_ kit.Ctx, in reactIn) (reactOut, error) {
		return reactOut{Timestamp: in.Timestamp, TS: in.TS}, nil
	},
}

var mReact = manifest.Op{ID: "demo.reaction.add", Version: 1, Kind: manifest.KindWrite, Risk: 2,
	Routes: []manifest.Route{{Method: "POST", Path: "/reactions"}}}

// TestAliasFoldsBeforeAnythingReadsTheInput: either name gives the same canonical input, targets, arguments,
// summary, preview and run input; both names, or neither, are refused.
func TestAliasFoldsBeforeAnythingReadsTheInput(t *testing.T) {
	if p := kit.CheckOp(reactOp); len(p) != 0 {
		t.Fatalf("CheckOp: %v", p)
	}
	ctx := newCtx(mReact, nil)
	byName := `{"channel":"C1","timestamp":"1.000100","name":"eyes"}`
	byAlias := `{"channel":"C1","ts":"1.000100","name":"eyes"}`
	var want kit.Described
	for i, raw := range []string{byName, byAlias} {
		canon, err := reactOp.CanonicalInput(json.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(canon, &m); err != nil || m["timestamp"] != "1.000100" || m["ts"] != nil {
			t.Fatalf("%s: canonical input %s", raw, canon)
		}
		d, err := reactOp.Describe(ctx, json.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			want = d
		} else if !reflect.DeepEqual(d, want) {
			t.Errorf("by alias: described %+v, by name %+v", d, want)
		}
		if got := d.Targets["timestamp"]; len(got) != 1 || got[0] != "1.000100" || d.Targets["ts"] != nil {
			t.Errorf("%s: targets %v", raw, d.Targets)
		}
		p, err := reactOp.RenderPreview(ctx, json.RawMessage(raw))
		if err != nil || p.Text != "1.000100" {
			t.Errorf("%s: preview %+v %v", raw, p, err)
		}
		out, err := reactOp.Invoke(ctx, json.RawMessage(raw))
		if err != nil || out.(reactOut).Timestamp != "1.000100" || out.(reactOut).TS != "" {
			t.Errorf("%s: run saw %v %v", raw, out, err)
		}
	}
	for _, raw := range []string{
		`{"channel":"C1","timestamp":"1.000100","ts":"1.000100","name":"eyes"}`,
		`{"channel":"C1","timestamp":"1.000100","ts":"2.000200","name":"eyes"}`,
		`{"channel":"C1","name":"eyes"}`,
	} {
		_, err := reactOp.Describe(ctx, json.RawMessage(raw))
		wantCode(t, err, "invalid_input")
		_, err = reactOp.CanonicalInput(json.RawMessage(raw))
		wantCode(t, err, "invalid_input")
		_, err = reactOp.Invoke(ctx, json.RawMessage(raw))
		wantCode(t, err, "invalid_input")
	}
}

// An op without aliases gets its input back byte for byte (no re-encoding changes its hashes).
func TestCanonicalInputWithoutAliasesIsTheInput(t *testing.T) {
	raw := json.RawMessage(`{ "id" : "x1" }`)
	got, err := thingGet.CanonicalInput(raw)
	if err != nil || string(got) != string(raw) {
		t.Fatalf("got %s %v", got, err)
	}
}

func TestInputAliases(t *testing.T) {
	if got := reactOp.InputAliases(); len(got) != 1 || got["ts"] != "timestamp" {
		t.Fatalf("reactOp aliases %v", got)
	}
	if got := thingGet.InputAliases(); got != nil {
		t.Fatalf("thingGet aliases %v", got)
	}
}

func TestAliasDefinitionRules(t *testing.T) {
	type aliasOfNothing struct {
		A string `json:"a,omitempty" kelso:"alias_of=b" doc:"a"`
	}
	type requiredField struct {
		A string `json:"a" doc:"a"`
		B string `json:"b,omitempty" kelso:"alias_of=a" doc:"b"`
	}
	type taggedAlias struct {
		A string `json:"a,omitempty" kelso:"target" doc:"a"`
		B string `json:"b,omitempty" kelso:"alias_of=a,target" doc:"b"`
	}
	type otherType struct {
		A string `json:"a,omitempty" doc:"a"`
		B int    `json:"b,omitempty" kelso:"alias_of=a" doc:"b"`
	}
	type chained struct {
		A string `json:"a,omitempty" doc:"a"`
		B string `json:"b,omitempty" kelso:"alias_of=a" doc:"b"`
		C string `json:"c,omitempty" kelso:"alias_of=b" doc:"c"`
	}
	// Decoding folds the input object's aliases only: deeper (an object or a list's objects) or in the output, an
	// alias would never fold and both names would pass, so the definition is refused.
	type inner struct {
		A string `json:"a,omitempty" doc:"a"`
		B string `json:"b,omitempty" kelso:"alias_of=a" doc:"b"`
	}
	type nested struct {
		Msg inner `json:"msg" doc:"the message"`
	}
	type nestedList struct {
		Msgs []inner `json:"msgs" doc:"the messages"`
	}
	type aliasedOut struct {
		A string `json:"a,omitempty"`
		B string `json:"b,omitempty" kelso:"alias_of=a"`
	}
	for name, op := range map[string]kit.AnyOp{
		"nested":        kit.Op[nested, reactOut]{ID: "demo.x.get", Version: 1, Title: "x", Summary: "x"},
		"nested list":   kit.Op[nestedList, reactOut]{ID: "demo.x.get", Version: 1, Title: "x", Summary: "x"},
		"output":        kit.Op[reactIn, aliasedOut]{ID: "demo.x.get", Version: 1, Title: "x", Summary: "x"},
		"names nothing": kit.Op[aliasOfNothing, reactOut]{ID: "demo.x.get", Version: 1, Title: "x", Summary: "x"},
		"required":      kit.Op[requiredField, reactOut]{ID: "demo.x.get", Version: 1, Title: "x", Summary: "x"},
		"own tags":      kit.Op[taggedAlias, reactOut]{ID: "demo.x.get", Version: 1, Title: "x", Summary: "x"},
		"other type":    kit.Op[otherType, reactOut]{ID: "demo.x.get", Version: 1, Title: "x", Summary: "x"},
		"chained":       kit.Op[chained, reactOut]{ID: "demo.x.get", Version: 1, Title: "x", Summary: "x"},
	} {
		if p := joined(kit.CheckOp(op)); !strings.Contains(p, "alias") {
			t.Errorf("%s: problems %q, want an alias_of one", name, p)
		}
	}
}
