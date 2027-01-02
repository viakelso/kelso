package google_test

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
// before the SENT mail watch (testdata/compat/v1.4.0.json, the manifest as of version 1.4.0).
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
	b, err := os.ReadFile("testdata/compat/v1.4.0.json")
	if err != nil {
		t.Fatal(err)
	}
	mf, err := manifests.Get("google", 1)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, f := range manifest.CompatFindings(decode(b), decode(mf.JSON)) {
		codes = append(codes, f.Code)
		t.Log(f)
	}
	// 1.7.0 widens the OAuth scopes (Drive) and the fence (Drive's two roots) within major 1, which 06 asks a new
	// major for; kelso has no release to stay compatible with, so the widening stays in major 1 and reaches new
	// connections only (as for the raw tiers). 1.8.0 adds Gmail's media upload path to the fence
	// and raises max_upload_bytes to Gmail's 35 MB for the attachment ops, on the same terms. 1.16.0 adds two sign-ins that
	// ask for less than the first (compat_auth_variant), on the same terms.
	// 1.20.0: google.message.labels.update, google.calendar.event.update and google.calendar.event.respond no longer
	// cover the read of what they change (compat_op_covers), on the same terms; the event's update still does when it
	// sets the attendees (covers_when).
	// 1.22.0 adds Google's Drive MCP server on the same terms: a fence slot of its own.
	// 1.24.0 adds Google's Gmail MCP server on the same terms: a tool beside the route of the ops that
	// read mail, conversations and labels, and google.message.get may send more than one request.
	// 1.25.0 adds the Calendar MCP server: a tool beside the route of the ops that read calendars.
	// 1.26.0 lets a connection state that its one app is marked for agents, a setting that changes nothing where it is absent.
	// 1.27.0 documents the MCP servers' confirmation lifetimes; it adds no operation or permission.
	// 1.28.0 carries Google's rule about AI agents (provider_rules).
	// 1.29.0: a tool of the Gmail MCP server beside the route of google.message.labels.update, on the same terms.
	// 1.30.0: the same for google.message.send.
	// 1.31.0: the same for the ops that change events.
	want := []string{"compat_auth_scopes", "compat_auth_variant", "compat_auth_variant", "compat_fence_widened", "compat_fence_widened", "compat_fence_widened",
		"compat_fence_slot", "compat_files_limit", "compat_op_route", "compat_op_route", "compat_op_route", "compat_op_route",
		"compat_op_route", "compat_op_covers", "compat_op_route", "compat_op_covers", "compat_op_route", "compat_op_route",
		"compat_op_route", "compat_op_wire", "compat_op_route", "compat_op_route", "compat_op_route", "compat_op_covers",
		"compat_op_route", "compat_op_route"}
	if !slices.Equal(codes, want) {
		t.Errorf("compat findings %v, want %v", codes, want)
	}
}
