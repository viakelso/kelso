package policy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// manifestIndex indexes the field maps of first-party manifests by connector id.
func manifestIndex(t testing.TB, ids ...string) *FieldMapIndex {
	t.Helper()
	var ms []*manifest.Manifest
	for _, id := range ids {
		mf, err := manifests.Get(id, 1)
		if err != nil {
			t.Fatal(err)
		}
		m, err := manifest.Decode(mf.JSON)
		if err != nil {
			t.Fatal(err)
		}
		ms = append(ms, &m)
	}
	return NewFieldMapIndex(ms...)
}

const partitionDoc = `
version: 1
connections:
  work-linear: { shortcut: read-only }
  team-bot: { shortcut: read-only }
masking:
  rules:
    - name: security-team
      match: { op: "linear.notification.*", scope: { team: SEC } }
      action: withhold
    - name: incident-chat
      match: { op: telegram.update.list, scope: { chat_id: "-1001" } }
      action: mask
  locks:
    - { connection: work-linear, scope: { team: "*" }, never_pass: [otp] }
modes:
  connections:
    team-bot: { mode: enforce, scopes: { "chat_id:-1002": audit } }
`

// TestDeclaredPartitions: the partitions the installed manifests declare in their field maps are accepted (Linear's
// team, Telegram's chat_id), and they act: a team-scoped data rule withholds the text of a Linear notification of that
// team and leaves another team's alone; a chat-scoped rule masks a Telegram message of that chat only.
func TestDeclaredPartitions(t *testing.T) {
	ix := manifestIndex(t, "linear", "telegram")
	_, p, err := parseNamed([]byte(partitionDoc), WithFieldMaps(ix))
	if err != nil {
		t.Fatal(err)
	}
	const secret, other = "the SEC team's incident notes", "the ENG team's release notes"
	notifs, _ := json.Marshal(map[string]any{"items": []any{
		map[string]any{"id": "n1", "team": "SEC", "issue": "SEC-1", "title": "Breach", "type": "issueCommentMention",
			"comment": map[string]any{"id": "c1", "body": secret}},
		map[string]any{"id": "n2", "team": "ENG", "issue": "ENG-1", "title": "Release", "type": "issueCommentMention",
			"comment": map[string]any{"id": "c2", "body": other}},
	}})
	linearConn := core.ConnectionRef{ID: conID("work-linear"), Label: "work-linear", Connector: "linear"}
	r := p.ScreenContent(context.Background(), linearConn, screen.Op{ID: "linear.notification.list", PrincipalKind: "agent"},
		ix.FieldMap("linear.notification.list"), nil, notifs)
	out := string(r.Response.JSON)
	if strings.Contains(out, secret) || strings.Contains(out, "Breach") || len(r.Response.Withheld) == 0 {
		t.Errorf("the SEC notification passed: %s", out)
	}
	if !strings.Contains(out, other) || !strings.Contains(out, "Release") {
		t.Errorf("the ENG notification was screened too: %s", out)
	}

	const hidden, shown = "incident bridge is open", "lunch at noon"
	page := func(chat string, text string) []byte {
		b, _ := json.Marshal(map[string]any{"chat": chat, "items": []any{
			map[string]any{"update_id": 1, "message": map[string]any{"text": text, "from": map[string]any{"id": 7}}}}})
		return b
	}
	botConn := core.ConnectionRef{ID: conID("team-bot"), Label: "team-bot", Connector: "telegram"}
	op := screen.Op{ID: "telegram.update.list", PrincipalKind: "agent"}
	fm := ix.FieldMap("telegram.update.list")
	if got := string(p.ScreenContent(context.Background(), botConn, op, fm, nil, page("-1001", hidden)).Response.JSON); strings.Contains(got, hidden) {
		t.Errorf("the incident chat's message passed: %s", got)
	}
	if got := string(p.ScreenContent(context.Background(), botConn, op, fm, nil, page("-1003", shown)).Response.JSON); !strings.Contains(got, shown) {
		t.Errorf("another chat's message was masked: %s", got)
	}
}

// TestUnknownPartitions: a partition neither Partitions nor an installed field map declares is refused at compile
// (so a rule can't silently match nothing), with the field maps and without them; a name of another shape is
// refused at parse. A partition an installed manifest declares, not in Partitions, is accepted only with its
// field maps.
func TestUnknownPartitions(t *testing.T) {
	doc := func(scope string) []byte {
		return []byte("version: 1\nmasking:\n  rules:\n    - name: r\n      match: { scope: { " + scope + ": x } }\n      action: mask\n")
	}
	for _, tc := range []struct {
		scope string
		ix    *FieldMapIndex
		want  string // "" accepted
	}{
		{"team", nil, ""},
		{"chat_id", nil, ""},
		{"team", manifestIndex(t, "linear"), ""},
		{"folder", nil, "masking.rules[0].match.scope.folder: unknown partition"},
		{"folder", manifestIndex(t, "linear", "telegram"), "masking.rules[0].match.scope.folder: "},
		{"Team", nil, "masking.rules[0].match.scope.Team: invalid partition name"},
		{"board", nil, "unknown partition"},
		{"board", withPartition("board"), ""},
	} {
		var opts []Option
		if tc.ix != nil {
			opts = append(opts, WithFieldMaps(tc.ix))
		}
		_, _, err := parseNamed(doc(tc.scope), opts...)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.scope, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v, want %q", tc.scope, err, tc.want)
		}
	}
	// A stored version whose partition is no longer declared (its connector was removed) loads with a warning.
	var warned []error
	if _, err := Compile(parsedOnly(t, doc("board")), loading(func(err error) { warned = append(warned, err) })); err != nil || len(warned) != 1 {
		t.Errorf("stored version: %v, warnings %v", err, warned)
	}
}

// withPartition is an index of one op that declares a partition, as an installed third-party manifest would.
func withPartition(name string) *FieldMapIndex {
	return NewFieldMapIndex(&manifest.Manifest{ID: "boards", Ops: []manifest.Op{{ID: "boards.card.list", Version: 1,
		Kind: manifest.KindRead, Content: &manifest.ContentMap{FreeText: []string{"items[*].title"},
			Scope: map[string]string{name: "items[*].board"}}}}})
}

// parsedOnly parses and normalises without compiling.
func parsedOnly(t *testing.T, src []byte) *Document {
	t.Helper()
	d, err := parseDocument(byID(src))
	if err != nil {
		t.Fatal(err)
	}
	return d
}
