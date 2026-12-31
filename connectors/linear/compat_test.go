package linear_test

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// TestCompatWithPrevious: this major's manifest is a compatible successor (manifest.CompatFindings) of the last one
// before the rate groups of calls (testdata/compat/v1.2.0.json, the manifest as of version 1.2.0).
func TestCompatWithPrevious(t *testing.T) {
	decode := func(b []byte) manifest.Manifest {
		t.Helper()
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		var m manifest.Manifest
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	b, err := os.ReadFile("testdata/compat/v1.2.0.json")
	if err != nil {
		t.Fatal(err)
	}
	mf, err := manifests.Get("linear", 1)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, f := range manifest.CompatFindings(decode(b), decode(mf.JSON)) {
		codes = append(codes, f.Code)
		t.Log(f)
	}
	// 1.4.0 (held writes): the five write routes (comment.create, issue.state.update,
	// issue.assignee.update, issue.labels.update, reaction.create) pin their mutation only; 1.3.0 also pinned the
	// IssueRef and CommentRef queries the writes now send as declared reads (linear.issue.get, linear.comment.get).
	// Dropping pins narrows a route, which CompatFindings accepts; a new pin on any route would be a finding.
	// 1.6.0 widens the fence (its remote MCP server) within major 1, as the raw tiers did (kelso is pre-release): new
	// connections get it, existing ones through a connector update.
	// 1.7.0 (uploads) lets uploads reach the gateway's file ceiling and widens the request headers by the ones Linear
	// signs its upload URLs with, within major 1 (kelso is pre-release).
	// 1.9.0 (sub-issues) adds the parent to the issue fields, so the documents that linear.issue.list (its own and the
	// issue.changed poll's), linear.issue.get and the three issueUpdate writes send change: their routes pin the new
	// documents instead of the old ones (compat_op_route), within major 1 (kelso is pre-release); the gateway and the
	// broker upgrade together.
	// 1.11.0 (cut lists say so) asks for pageInfo of an issue's labels and of the uploads document's attachments and
	// comments, so the routes of linear.issue.get, linear.issue.list, the three issueUpdate writes and
	// linear.issue.uploads pin new documents again, on the same terms (the uploads route the one more compat_op_route).
	// 1.19.0: the three issueUpdate writes no longer cover linear.issue.get (compat_op_covers), within major 1 (kelso is
	// pre-release).
	// 1.20.0 adds a sign-in that asks for less than the first (compat_auth_variant), on the same terms.
	want := []string{"compat_auth_variant", "compat_fence_widened", "compat_files_limit", "compat_headers",
		"compat_op_covers", "compat_op_route", "compat_op_covers", "compat_op_route", "compat_op_covers", "compat_op_route",
		"compat_op_route", "compat_op_route", "compat_op_route"}
	if !slices.Equal(codes, want) {
		t.Errorf("compat findings %v, want %v", codes, want)
	}
}
