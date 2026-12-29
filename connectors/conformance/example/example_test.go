package example_test

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/conformance/example"
	"viakelso.com/kelso/pkg/manifest"
)

//go:embed manifest.json
var manifestJSON []byte

// loadManifest decodes the example manifest (unknown fields are an error). Real connectors load their manifest the
// same way, in tests only: the gateway and the broker read it from the connector bundle.
func loadManifest() (manifest.Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(manifestJSON))
	dec.DisallowUnknownFields()
	var m manifest.Manifest
	err := dec.Decode(&m)
	return m, err
}

func TestConformance(t *testing.T) {
	m, err := loadManifest()
	if err != nil {
		t.Fatal(err)
	}
	conformance.Run(t, conformance.Suite{
		Connector: example.Connector(),
		Manifest:  m,
		Backend: func(t testing.TB) *conformance.Backend {
			env := fakes.Start(t)
			return &conformance.Backend{Client: env.Client(), Credential: fakes.GitHubToken}
		},
		Cases: []conformance.Case{
			{Name: "user_get", Op: "example.user.get", Input: `{}`},
			{Name: "issue_get", Op: "example.issue.get", Input: `{"owner":"kelso-test","repo":"widgets","number":1}`},
			{Name: "issue_get_minimal", Op: "example.issue.get", Input: `{"owner":"kelso-test","repo":"widgets","number":1,"fields":"minimal"}`},
			{Name: "issue_get_full", Op: "example.issue.get", Input: `{"owner":"kelso-test","repo":"widgets","number":3,"fields":"full"}`},
			{Name: "issue_get_not_found", Op: "example.issue.get", Input: `{"owner":"kelso-test","repo":"widgets","number":999}`, WantError: "not_found"},
			{Name: "issue_get_traversal", Op: "example.issue.get", Input: `{"owner":"..","repo":"widgets","number":1}`, WantError: "invalid_input"},
			{Name: "issue_get_unknown_field", Op: "example.issue.get", Input: `{"owner":"kelso-test","repo":"widgets","number":1,"x":1}`, WantError: "invalid_input"},
			{Name: "issue_list_paged", Op: "example.issue.list", Input: `{"owner":"kelso-test","repo":"widgets","limit":2}`, Pages: 3},
			{Name: "issue_list_all", Op: "example.issue.list", Input: `{"owner":"kelso-test","repo":"widgets","state":"all"}`},
			{Name: "comment_create", Op: "example.issue.comment.create", Input: `{"owner":"kelso-test","repo":"widgets","number":1,"body":"Thanks, reproduced on main.\nWorking on a fix."}`},
			{Name: "comment_create_empty", Op: "example.issue.comment.create", Input: `{"owner":"kelso-test","repo":"widgets","number":1,"body":""}`, WantError: "invalid_input"},
			{Name: "repo_delete_forbidden", Op: "example.repo.delete", Input: `{"owner":"kelso-test","repo":"site"}`, WantError: "source_forbidden"},
		},
		Aliases: map[string]map[string][]string{
			"owner": {"kelso-test": {"Kelso-Test", "KELSO-TEST"}},
			"repo":  {"widgets": {"Widgets"}},
		},
	})
}
