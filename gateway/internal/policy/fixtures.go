package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/gateway/internal/core"
)

// maxFixtures bounds one fixtures file.
const maxFixtures = 1000

// Fixture is one `kelso policy test` fixture: a descriptor and the decision the policy must reach for it. Fixtures
// are a YAML list:
//
//   - name: reads are allowed
//     descriptor:
//     workspace: wsp_…
//     connection: { label: github-org, connector: github, scope: shared }
//     tier: op
//     op: { id: github.issue.get, kind: read, risk: 1 }
//     principal: { id: agt_…, kind: agent, level: standard, chain: { ids: [usr_…, agt_…] } }
//     expect: allow
//     rules: [permissions.services.github-org.read]   # optional: the exact deciding rules
//     deny_code: policy_denied                                    # optional, for deny
//     approved: false                                             # optional: re-decide with an approval counted
//     as_person: true                                             # optional: the connection speaks as a person
//
// The descriptor uses the JSON field names of core.Descriptor; unknown fields are errors. A content fixture has
// content (ContentFixture) instead of descriptor and expect: an op output and the screening it must get.
//
// as_person sets what the catalog derives from the connection's identity probe and never puts in a descriptor's
// JSON (core.ConnectionRef.AsPerson): the connection holds a person's token on a connector that tells
// people from bots, so "Send as you" applies to its messages and edits.
type Fixture struct {
	Name       string          `yaml:"name"`
	Descriptor map[string]any  `yaml:"descriptor"`
	Expect     core.Outcome    `yaml:"expect"`
	Rules      []string        `yaml:"rules"`
	DenyCode   string          `yaml:"deny_code"`
	Approved   bool            `yaml:"approved"`
	AsPerson   bool            `yaml:"as_person"`
	Content    *ContentFixture `yaml:"content"`
}

// RunFixtures parses fixtures and evaluates each against p. A malformed file is an error (*ParseError); a fixture
// whose decision differs is a failed result with a message naming the expected and actual outcome and rules.
func RunFixtures(p *Policy, src []byte) ([]core.PolicyFixtureResult, error) {
	if len(src) > MaxSourceBytes {
		return nil, perr("fixtures", "larger than %d bytes", MaxSourceBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	var fx []Fixture
	if err := decodeFixtures(dec, &fx); err != nil {
		return nil, err
	}
	if len(fx) > maxFixtures {
		return nil, perr("fixtures", "more than %d fixtures", maxFixtures)
	}
	out := make([]core.PolicyFixtureResult, 0, len(fx))
	for i, f := range fx {
		path := fmt.Sprintf("fixtures[%d]", i)
		if f.Name == "" || len(f.Name) > maxStringBytes {
			return nil, perr(path+".name", "required, at most %d bytes", maxStringBytes)
		}
		if f.Content != nil {
			if f.Descriptor != nil || f.Expect != "" || f.Rules != nil || f.DenyCode != "" || f.Approved || f.AsPerson {
				return nil, perr(path, "a content fixture has content only, no descriptor, expect, rules, deny_code, approved or as_person")
			}
			if err := f.Content.check(path + ".content"); err != nil {
				return nil, err
			}
			if k := unknownPartition(f.Content.Partition, knownPartitions(p.fieldMaps)); k != "" {
				return nil, perr(path+".content.partition."+safeKey(k), "unknown partition")
			}
			ok, msg := f.Content.run(p)
			out = append(out, core.PolicyFixtureResult{Name: f.Name, Passed: ok, Message: msg})
			continue
		}
		if !slices.Contains(validOutcomes, f.Expect) {
			return nil, perr(path+".expect", "must be allow, ask, ask_judge or deny")
		}
		d, err := fixtureDescriptor(f.Descriptor)
		if err != nil {
			return nil, perr(path+".descriptor", "%s", err.Error())
		}
		d.Connection.AsPerson = f.AsPerson
		dec := Evaluate(p, d, core.DecisionContext{Approved: f.Approved}).Decision
		r := core.PolicyFixtureResult{Name: f.Name, Passed: true}
		var why []string
		if dec.Outcome != f.Expect {
			why = append(why, fmt.Sprintf("expected %s, got %s", f.Expect, dec.Outcome))
		}
		if f.Rules != nil && !slices.Equal(f.Rules, dec.Rules) {
			why = append(why, fmt.Sprintf("expected rules [%s], got [%s]", strings.Join(f.Rules, ", "), strings.Join(dec.Rules, ", ")))
		}
		if f.DenyCode != "" && f.DenyCode != dec.DenyCode {
			why = append(why, fmt.Sprintf("expected deny code %s, got %s", f.DenyCode, dec.DenyCode))
		}
		if len(why) > 0 {
			r.Passed = false
			r.Message = strings.Join(why, "; ")
		}
		out = append(out, r)
	}
	return out, nil
}

func decodeFixtures(dec *yaml.Decoder, fx *[]Fixture) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = perr("fixtures", "invalid YAML")
		}
	}()
	if err := dec.Decode(fx); err != nil {
		var te *yaml.TypeError
		if errors.As(err, &te) {
			return perr("fixtures", "%s", safeYAMLErrors(te.Errors))
		}
		return perr("fixtures", "invalid YAML: %s", lineOf(err.Error()))
	}
	return nil
}

// fixtureDescriptor converts the YAML descriptor to core.Descriptor through JSON, refusing unknown fields.
func fixtureDescriptor(m map[string]any) (core.Descriptor, error) {
	var d core.Descriptor
	b, err := json.Marshal(m)
	if err != nil {
		return d, fmt.Errorf("must be a mapping with string keys")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, fmt.Errorf("does not match the descriptor schema")
	}
	return d, nil
}
