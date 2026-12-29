package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/taint"
	"viakelso.com/kelso/pkg/issued"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// screenLikeACall screens an op output as pipeline.ScreenItems does with the taint hooks: the injection layer around
// the content filter, with the op's field map, nobody trusted, then the untrusted delimiters.
func screenLikeACall(ctx context.Context, t *testing.T, m manifest.Manifest, opID string, out json.RawMessage) (json.RawMessage, screen.Screening) {
	t.Helper()
	var fm screen.FieldMap
	for _, mo := range m.Ops {
		if mo.ID == opID && mo.Content != nil {
			fm = *mo.Content
		}
	}
	f := &taint.Filter{Inner: filter.New()}
	con := screen.Connection{ID: "con_c", Connector: "google", Partition: map[string]string{"mailbox": "owner@example.com"}}
	got, sc := f.FilterResponse(ctx, con, screen.Op{ID: opID, Version: 1}, fm, out)
	d, err := taint.Delimiter{}.Delimit(ctx, &sc, got.JSON)
	if err != nil {
		t.Fatal(err)
	}
	return d, sc
}

func nextOf(t *testing.T, out json.RawMessage) string {
	t.Helper()
	var p struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	return p.Next
}

// TestGmailSearchCursorSurvivesScreening pages google.message.search through the screening. The sealed cursor is an
// unmapped string past 64 characters; wrapped in delimiters as untrusted free text, it would come back from the caller
// as cursor_invalid. It comes out of screening byte for byte, carries no screening entry, and opens page 2.
func TestGmailSearchCursorSurvivesScreening(t *testing.T) {
	m := googleManifest(t)
	// A Gmail page token of a realistic length: the sealed cursor around it is well past 64 characters.
	gmail := gmailAnswer(t)
	answer := func(method, path string) string {
		return strings.Replace(gmail(method, path), `"nextPageToken":"p2"`, `"nextPageToken":"09876543210987654321"`, 1)
	}
	e := newCapEnv(t, google.Connector(), m, answer)
	const op = "google.message.search"
	// The call's record of minted cursors, as the pipeline keeps one per call around the run and the screening.
	ctx := issued.WithMinted(context.Background())
	res, err := e.runIn(ctx, t, op, `{"q":"in:inbox","limit":5}`, core.OutcomeAllow)
	if err != nil {
		t.Fatalf("page 1: %v", err)
	}
	sealed := nextOf(t, res.Output)
	if len(sealed) < filter.UnmappedMinRunes {
		t.Fatalf("cursor %q is shorter than an unmapped free-text string: the test proves nothing", sealed)
	}
	// Screened under another call's record, the same cursor is text: the exemption comes from the seal, not the shape.
	if other, _ := screenLikeACall(issued.WithMinted(context.Background()), t, m, op, res.Output); nextOf(t, other) == sealed {
		t.Fatalf("a cursor this call didn't mint came out of screening unwrapped: %q", sealed)
	}
	screened, sc := screenLikeACall(ctx, t, m, op, res.Output)
	next := nextOf(t, screened)
	if next != sealed {
		t.Fatalf("screening changed the cursor:\n got %q\nwant %q", next, sealed)
	}
	for _, f := range sc.Fields {
		if f.Path == "next" {
			t.Fatalf("the cursor has a screening entry: %+v", f)
		}
	}
	if !strings.Contains(string(screened), taint.DelimOpen) {
		t.Errorf("nothing was wrapped: the untrusted senders' text should be, so screening did run: %s", screened)
	}
	if _, err := e.run(t, op, `{"q":"in:inbox","limit":5,"cursor":"`+next+`"}`, core.OutcomeAllow); err != nil {
		t.Fatalf("page 2 with the screened cursor: %v", err)
	}
	// The failure the fix removes: a wrapped cursor is not a cursor.
	wrapped := taint.Wrap("AAAAAAAA", sealed)
	_, err = e.run(t, op, `{"q":"in:inbox","limit":5,"cursor":"`+wrapped+`"}`, core.OutcomeAllow)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.CursorInvalid {
		t.Fatalf("page 2 with a wrapped cursor: %v, want cursor_invalid", err)
	}
}
