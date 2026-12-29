package jira_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// loadManifest decodes the first-party manifest the gateway and the broker load (unknown fields are an error).
func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(atlassian.ID, atlassian.Major)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(mf.JSON))
	dec.DisallowUnknownFields()
	var m manifest.Manifest
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Connections of the two deployments, on the fake's hosts.
var (
	cloudConn  = kit.Connection{ID: "con_jira_cloud", Label: "work", Connector: atlassian.ID, Config: map[string]string{"host": fakes.HostAtlassianCloud}}
	serverConn = kit.Connection{ID: "con_jira_dc", Label: "work", Connector: atlassian.ID, Config: map[string]string{"host": fakes.HostJiraServer}}
)

const (
	kel   = `"project":"` + fakes.JiraProjectKel + `"`
	issue = kel + `,"issue":"` + fakes.JiraIssuePlain + `"`
)
