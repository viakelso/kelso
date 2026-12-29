package stack

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// Admin policy rules for a dev stack (test only). Some ops are explicit (manifest.Op.Explicit): no preset allows
// them, only a rule of the admin's, so an app's suite that calls one needs that rule in the workspace's policy. The
// stack adds it as the owner would: it reads the active policy, appends the rules to its workspace-wide rules, saves
// the result as a new version and activates it over the version it read (If-Match), with a passkey step-up when
// the new version widens the policy. The presets and the shipped defaults don't change.

// maxPolicyRulesBytes bounds a rules file.
const maxPolicyRulesBytes = 256 << 10

// ReadPolicyRules reads a rules file: a YAML (or JSON) list of rules in the policy document's format
// (docs/design/07-policy-model.md), each with its id.
func ReadPolicyRules(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // a test-only file the developer names
	if err != nil {
		return nil, err
	}
	if _, err := policyRules(b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

// policyRules parses a rules list into YAML nodes.
func policyRules(src []byte) ([]*yaml.Node, error) {
	if len(src) > maxPolicyRulesBytes {
		return nil, fmt.Errorf("policy rules: larger than %d bytes", maxPolicyRulesBytes)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, fmt.Errorf("policy rules: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.SequenceNode ||
		len(doc.Content[0].Content) == 0 {
		return nil, errors.New("policy rules: not a non-empty list of rules")
	}
	for i, r := range doc.Content[0].Content {
		if r.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("policy rules: item %d is not a rule (a mapping)", i)
		}
	}
	return doc.Content[0].Content, nil
}

// withRules appends rules to the workspace-wide rules of a policy document's YAML source.
func withRules(source string, rules []*yaml.Node) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(source), &doc); err != nil {
		return nil, fmt.Errorf("the active policy's source: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the active policy's source is not a mapping")
	}
	top := doc.Content[0]
	var list *yaml.Node
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == "rules" {
			list = top.Content[i+1]
		}
	}
	switch {
	case list == nil:
		list = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		top.Content = append(top.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rules"}, list)
	case list.Kind == yaml.ScalarNode && list.Tag == "!!null":
		*list = yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	case list.Kind != yaml.SequenceNode:
		return nil, errors.New("the active policy's rules are not a list")
	}
	list.Style = 0 // block style, whatever the source used
	list.Content = append(list.Content, rules...)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// AddPolicyRules adds admin rules (a YAML or JSON list, as ReadPolicyRules reads) to the workspace's policy as the
// owner and returns the version that is now active. A rule the gateway refuses (a bad matcher, a duplicate id)
// fails the call and leaves the active version as it was. A failure after the new version is saved (its
// activation refused) leaves that version saved but not active, which changes nothing.
func (s *Stack) AddPolicyRules(src []byte) (int, error) {
	rules, err := policyRules(src)
	if err != nil {
		return 0, err
	}
	return s.editPolicy(func(source string) ([]byte, error) { return withRules(source, rules) },
		"dev stack admin rules")
}

// SetSteering sets the workspace's protection against steering (permissions.steering: off or ask; design 30) as the
// owner and returns the version that is now active. It is off by default; a suite that tests the taint gate turns it
// on.
func (s *Stack) SetSteering(v string) (int, error) {
	if v != "off" && v != "ask" {
		return 0, fmt.Errorf("steering: %q is not off or ask", v)
	}
	return s.editPolicy(func(source string) ([]byte, error) { return withSteering(source, v) },
		"dev stack protection against steering "+v)
}

// withSteering sets permissions.steering in a policy document's YAML source.
func withSteering(source, v string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(source), &doc); err != nil {
		return nil, fmt.Errorf("the active policy's source: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the active policy's source is not a mapping")
	}
	top := doc.Content[0]
	var perms *yaml.Node
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == "permissions" {
			perms = top.Content[i+1]
		}
	}
	if perms == nil || perms.Kind != yaml.MappingNode {
		return nil, errors.New("the active policy has no permissions section")
	}
	val := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
	set := false
	for i := 0; i+1 < len(perms.Content); i += 2 {
		if perms.Content[i].Value == "steering" {
			perms.Content[i+1] = val
			set = true
		}
	}
	if !set {
		perms.Content = append(perms.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "steering"}, val)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// editPolicy reads the active policy, saves edit's result as a new version and activates it over the version it
// read (If-Match), with a passkey step-up when the new version widens the policy.
func (s *Stack) editPolicy(edit func(source string) ([]byte, error), summary string) (int, error) {
	res, err := s.Owner.Must(http.StatusOK, Request{Method: "GET", Route: "/v1/admin/policies/active"})
	if err != nil {
		return 0, err
	}
	var active struct {
		Version int    `json:"version"`
		Source  string `json:"source"`
	}
	if err := res.Decode(&active); err != nil {
		return 0, err
	}
	etag := res.Header.Get("ETag")
	if etag == "" {
		return 0, errors.New("the gateway sent the active policy without an ETag")
	}
	next, err := edit(active.Source)
	if err != nil {
		return 0, err
	}
	res, err = s.Owner.Must(http.StatusCreated, Request{Method: "POST", Route: "/v1/admin/policies",
		Body: map[string]any{"source": string(next)}})
	if err != nil {
		return 0, err
	}
	var created struct {
		Version  int  `json:"version"`
		Widening bool `json:"widening"`
	}
	if err := res.Decode(&created); err != nil {
		return 0, err
	}
	v := strconv.Itoa(created.Version)
	_, err = s.Owner.Must(http.StatusOK, Request{Method: "POST", Route: "/v1/admin/policies/{version}/activate",
		Params: map[string]string{"version": v}, IfMatch: etag, StepUp: created.Widening,
		Summary: "Activate policy version " + v + " (" + summary + ")"})
	if err != nil {
		return 0, err
	}
	return created.Version, nil
}
