package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// ContentFixture is the content part of a `kelso policy test` fixture (10 Data rules): an op's projected output on
// a connection, screened with the draft's data rules and locks exactly as a call result or an event would be, and
// what must come out. In the fixtures file it replaces descriptor and expect:
//
//   - name: bank mail is dropped
//     content:
//     connection: { label: work-mail, connector: google }   # id optional
//     op: google.message.list
//     op_version: 1                                           # optional: default the newest
//     principal: { kind: agent, roles: [member] }            # optional; default an agent
//     partition: { mailbox: me@example.org }                 # optional: the call's partitions
//     output: { items: [ … ] }
//     expect_fields: [ { path: "items[1]", action: drop, … } ]  # the screening block's fields, exactly
//     expect_output: { items: [ … ] }                         # optional: the screened output, exactly
//     absent: [ "482913" ]                                    # optional: strings the output must not contain
//
// Withheld ids are written w_* in expect_fields and expect_output. The op's field map comes from the connectors'
// field maps (WithFieldMaps); without them every long string is free text. A fixture fails with a message that
// names paths and actions, never a value from the output.
type ContentFixture struct {
	Connection   ContentFixtureConnection `yaml:"connection"`
	Op           string                   `yaml:"op"`
	OpVersion    int                      `yaml:"op_version"` // optional: the op's version; default its newest
	Principal    *ContentFixturePrincipal `yaml:"principal"`
	Partition    map[string]string        `yaml:"partition"`
	Output       any                      `yaml:"output"`
	ExpectFields []screen.FieldScreening  `yaml:"expect_fields"`
	ExpectOutput any                      `yaml:"expect_output"`
	Absent       []string                 `yaml:"absent"`
}

// ContentFixtureConnection names the fixture's connection.
type ContentFixtureConnection struct {
	ID        string `yaml:"id"`
	Label     string `yaml:"label"`
	Connector string `yaml:"connector"`
}

// ContentFixturePrincipal is the caller, for rules limited to some principals.
type ContentFixturePrincipal struct {
	Kind  string `yaml:"kind"`
	Roles List   `yaml:"roles"`
	App   string `yaml:"app"`
	Of    string `yaml:"of"` // whose the caller is: person (also when empty), or workspace
}

// ScreenContent screens an op output on a connection with p's content configuration, as pipeline.ScreenItems does
// (without the taint and delimiter hooks): the connection's data rules and locks, the connector preset's locks, the
// given field map (nil: none) and partitions. It is what content fixtures run.
func (p *Policy) ScreenContent(ctx context.Context, con core.ConnectionRef, op screen.Op, fm *manifest.ContentMap,
	partition map[string]string, output []byte) filter.Result {
	c, _ := p.FilterConnection(con)
	if len(partition) > 0 {
		c.Partition = partition
	}
	var m screen.FieldMap
	if fm != nil {
		m = *fm
	}
	return filter.New().Run(ctx, c, op, m, output)
}

var withheldIDRe = regexp.MustCompile(`w_[A-Za-z0-9]+`)

// normaliseIDs writes every withheld id inside a kelso marker as w_*.
func normaliseIDs(s string) string {
	return markerRe.ReplaceAllStringFunc(s, func(m string) string { return withheldIDRe.ReplaceAllString(m, "w_*") })
}

var markerRe = regexp.MustCompile(screen.MarkerPattern)

func (f *ContentFixture) check(path string) error {
	c := f.Connection
	if c.Label == "" || !labelRe.MatchString(c.Label) || (c.ID != "" && !idLike(c.ID)) {
		return perr(path+".connection", "needs a label (and optionally an id)")
	}
	if !connectorIDRe.MatchString(c.Connector) {
		return perr(path+".connection.connector", "invalid connector id")
	}
	if f.Op == "" || len(f.Op) > maxStringBytes || strings.ContainsAny(f.Op, "*@") {
		return perr(path+".op", "an exact op id")
	}
	if f.OpVersion < 0 {
		return perr(path+".op_version", "a positive op version")
	}
	if pr := f.Principal; pr != nil && pr.Kind != "" && !slices.Contains(principalKinds(), pr.Kind) {
		return perr(path+".principal.kind", "unknown principal kind")
	}
	if pr := f.Principal; pr != nil && pr.Of != "" && !slices.Contains(principalOwners, pr.Of) {
		return perr(path+".principal.of", "must be person or workspace")
	}
	if err := normScope(path+".partition", f.Partition); err != nil {
		return err
	}
	if f.Output == nil {
		return perr(path+".output", "required")
	}
	if f.ExpectFields == nil && f.ExpectOutput == nil && len(f.Absent) == 0 {
		return perr(path, "needs expect_fields, expect_output or absent")
	}
	return nil
}

// run screens the fixture's output with p and compares the result with the expectations.
func (f *ContentFixture) run(p *Policy) (passed bool, message string) {
	out, err := json.Marshal(jsonable(f.Output))
	if err != nil {
		return false, "output: must be a JSON value"
	}
	con := core.ConnectionRef{ID: core.ConnectionID(f.Connection.ID), Label: f.Connection.Label, Connector: f.Connection.Connector}
	op := screen.Op{ID: f.Op, Version: f.OpVersion, PrincipalKind: "agent", Of: core.OfPerson}
	if pr := f.Principal; pr != nil {
		if pr.Kind != "" {
			op.PrincipalKind = pr.Kind
		}
		if pr.Of != "" {
			op.Of = pr.Of
		}
		op.Roles, op.App = slices.Clone([]string(pr.Roles)), pr.App
	}
	fm := p.fieldMaps.FieldMap(f.Op)
	if f.OpVersion != 0 {
		fm = p.fieldMaps.FieldMapAt(f.Op, f.OpVersion)
	}
	if p.fieldMaps != nil && fm == nil {
		return false, "no connector declares a field map for the op"
	}
	res := p.ScreenContent(context.Background(), con, op, fm, f.Partition, out)
	var why []string
	if f.ExpectFields != nil {
		got, _ := json.Marshal(normaliseFields(res.Screening.Fields))
		want, _ := json.Marshal(normaliseFields(f.ExpectFields))
		if !bytes.Equal(got, want) {
			why = append(why, "screening fields differ: expected "+fieldsSummary(f.ExpectFields)+", got "+fieldsSummary(res.Screening.Fields))
		}
	}
	text := normaliseIDs(string(res.Response.JSON))
	if f.ExpectOutput != nil {
		want, err := canonicalJSON(jsonable(f.ExpectOutput))
		got, err2 := canonicalJSON(json.RawMessage(text))
		if err != nil || err2 != nil || !bytes.Equal(want, got) {
			why = append(why, "the screened output differs from expect_output")
		}
	}
	for i, s := range f.Absent {
		if s != "" && strings.Contains(string(res.Response.JSON), s) {
			why = append(why, fmt.Sprintf("absent[%d] is in the screened output", i))
		}
	}
	if len(why) > 0 {
		return false, strings.Join(why, "; ")
	}
	return true, ""
}

// normaliseFields writes withheld ids as w_* in a copy of the screening fields.
func normaliseFields(fs []screen.FieldScreening) []screen.FieldScreening {
	out := make([]screen.FieldScreening, len(fs))
	for i, f := range fs {
		f.Actions = slices.Clone(f.Actions)
		f.Kept = slices.Clone(f.Kept)
		if f.ID != "" {
			f.ID = withheldIDRe.ReplaceAllString(f.ID, "w_*")
		}
		if f.Release != "" {
			f.Release = withheldIDRe.ReplaceAllString(f.Release, "w_*")
		}
		out[i] = f
	}
	return out
}

// fieldsSummary names each field's path and actions (paths, kinds, actions and rule names: no values).
func fieldsSummary(fs []screen.FieldScreening) string {
	parts := make([]string, 0, len(fs))
	for _, f := range fs {
		s := f.Path + ":"
		if f.Action != "" {
			s += string(f.Action)
		}
		if f.Item != "" {
			s += "(" + f.Item + ")"
		}
		for _, a := range f.Actions {
			s += fmt.Sprintf(" %s/%s×%d", a.Kind, a.Action, a.Count)
		}
		parts = append(parts, s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// jsonable converts YAML-decoded values (map[any]any from non-string keys) to JSON-encodable ones; such keys become
// their fmt form.
func jsonable(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = jsonable(e)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[fmt.Sprint(k)] = jsonable(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = jsonable(e)
		}
		return out
	}
	return v
}

// canonicalJSON re-encodes a JSON value with sorted keys and numbers as written.
func canonicalJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var x any
	if err := dec.Decode(&x); err != nil {
		return nil, err
	}
	return json.Marshal(x)
}
