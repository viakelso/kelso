package mail_test

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// The manifest states the sizing settings' defaults as the connector applies them, each a count from 1 up.
func TestSettingsManifestDefaults(t *testing.T) {
	m := loadManifest(t)
	for name, want := range map[string]int{"max_items": mailc.DefaultMaxItems, "max_body_chars": mailc.DefaultMaxBodyChars,
		"max_recipients": mailc.DefaultMaxRecipients, "max_sessions": 4} {
		f, ok := m.ConfigField(name)
		if !ok || f.Default != strconv.Itoa(want) || f.Pattern != "^[1-9][0-9]*$" {
			t.Errorf("%s: %+v, want default %d", name, f, want)
		}
	}
	if g := m.RateGroups["imap"]; !g.CeilingRate || g.RPS != 5 || g.Burst != 20 {
		t.Errorf("imap group %+v", g)
	}
}

// The gateway refuses a value that isn't a count from 1 up; a count has no upper bound.
func TestSettingsValidation(t *testing.T) {
	m := loadManifest(t)
	base := map[string]string{"imap_host": "imap.example.com", "login": "me@example.com"}
	for _, name := range []string{"max_items", "max_body_chars", "max_recipients", "max_sessions"} {
		for _, bad := range []string{"0", "-1", "-100", "+5", "1.5", "1e3", "abc", " 5", "05", "0x10"} {
			cfg := map[string]string{name: bad}
			for k, v := range base {
				cfg[k] = v
			}
			if err := manifest.CheckConfig(m, cfg); err == nil {
				t.Errorf("%s=%q accepted", name, bad)
			}
		}
		for _, good := range []string{"1", "100", "5000000", "99999999999999999999999"} {
			cfg := map[string]string{name: good}
			for k, v := range base {
				cfg[k] = v
			}
			if err := manifest.CheckConfig(m, cfg); err != nil {
				t.Errorf("%s=%q refused: %v", name, good, err)
			}
		}
	}
}

// A change of a sizing setting is a config change no fence template uses: a widening, which takes the local
// operator or an owner confirmation, whichever way it goes.
func TestSettingsChangeIsWidening(t *testing.T) {
	m := loadManifest(t)
	record := func(cfg map[string]string) brokerlocal.ConnectionRecord {
		f, err := manifest.ResolveFence(m, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return brokerlocal.ConnectionRecord{V: brokerlocal.Version, ID: "con_mail1", Connector: "mail", Major: 1, Config: cfg,
			Fence: f, Slots: manifest.Slots(m), Scope: brokerlocal.ScopeShared, Status: brokerlocal.StatusActive,
			Ceiling: brokerlocal.DefaultCreationCap()}
	}
	prev := record(map[string]string{"imap_host": "imap.example.com", "login": "me@example.com", "max_recipients": "100"})
	if ok, f := manifest.RecordNarrowing(m, prev, prev); !ok {
		t.Fatalf("reflexive: %q", f)
	}
	for _, c := range []struct{ name, v string }{{"max_recipients", "5000"}, {"max_recipients", "10"}, {"max_items", "1000"},
		{"max_body_chars", "1"}, {"max_sessions", "64"}} {
		cfg := map[string]string{}
		for k, v := range prev.Config {
			cfg[k] = v
		}
		cfg[c.name] = c.v
		if ok, f := manifest.RecordNarrowing(m, prev, record(cfg)); ok || f != "config" {
			t.Errorf("%s=%s: narrowing %v %q", c.name, c.v, ok, f)
		}
	}
	// The request rate is the ceiling's: raising it widens, lowering it narrows.
	faster, slower := prev, prev
	faster.Ceiling.Rate.RPS, slower.Ceiling.Rate.RPS = 50, 1
	if ok, f := manifest.RecordNarrowing(m, prev, faster); ok || f != "ceiling.rate.rps" {
		t.Errorf("a faster rate: %v %q", ok, f)
	}
	if ok, f := manifest.RecordNarrowing(m, prev, slower); !ok {
		t.Errorf("a slower rate: %q", f)
	}
}

func filler(i int) string {
	return "From: x@example.org\nSubject: filler " + strconv.Itoa(i) + "\nMessage-ID: <f" + strconv.Itoa(i) +
		"@example.org>\nReferences: <root@example.org>\n\nfiller\n"
}

// max_items bounds every page and a conversation: 100 by default, any count the owner sets.
func TestSettingMaxItems(t *testing.T) {
	e := newEnv(t)
	e.box.deliver("INBOX", "From: x@example.org\nSubject: root\nMessage-ID: <root@example.org>\n\nroot\n")
	for i := range 130 {
		e.box.deliver("INBOX", filler(i))
	}
	list := func(in map[string]any) kit.Page[mailc.MessageSummary] {
		t.Helper()
		var p kit.Page[mailc.MessageSummary]
		e.must("mail.message.list", in, &p)
		return p
	}
	if p := list(map[string]any{}); len(p.Items) != 25 || p.Complete {
		t.Errorf("default page: %d", len(p.Items))
	}
	if p := list(map[string]any{"limit": 500}); len(p.Items) != 100 || p.Complete {
		t.Errorf("default max_items: %d", len(p.Items))
	}
	var th mailc.Thread
	e.must("mail.thread.get", map[string]any{"id": "INBOX/1000/1"}, &th)
	if len(th.Items) != 100 || th.Complete {
		t.Errorf("default thread: %d %v", len(th.Items), th.Complete)
	}

	e.conn.Config["max_items"] = "1000"
	if p := list(map[string]any{"limit": 500}); len(p.Items) != 131 || !p.Complete {
		t.Errorf("max_items 1000: %d", len(p.Items))
	}
	e.must("mail.thread.get", map[string]any{"id": "INBOX/1000/1"}, &th)
	if len(th.Items) != 131 || !th.Complete {
		t.Errorf("thread at max_items 1000: %d %v", len(th.Items), th.Complete)
	}
	e.conn.Config["max_items"] = "99999999999999999999999" // past an int: as many as there are
	if p := list(map[string]any{"limit": 500}); len(p.Items) != 131 {
		t.Errorf("huge max_items: %d", len(p.Items))
	}
	e.conn.Config["max_items"] = "3" // below the default page: the default page shrinks to it
	if p := list(map[string]any{}); len(p.Items) != 3 || p.Next == "" {
		t.Errorf("max_items 3: %d", len(p.Items))
	}
	e.must("mail.thread.get", map[string]any{"id": "INBOX/1000/1"}, &th)
	if len(th.Items) != 3 || th.Complete {
		t.Errorf("thread at max_items 3: %d", len(th.Items))
	}
	var drafts kit.Page[mailc.MessageSummary]
	for i := range 5 {
		e.box.deliver("Drafts", filler(i))
	}
	e.must("mail.draft.list", map[string]any{"limit": 50}, &drafts)
	if len(drafts.Items) != 3 {
		t.Errorf("draft list at max_items 3: %d", len(drafts.Items))
	}
}

// max_body_chars bounds what a read returns: 200000 characters by default, any count the owner sets; a read asks
// for less, never more.
func TestSettingMaxBodyChars(t *testing.T) {
	e := newEnv(t)
	long := strings.Repeat("ä", 250000)
	e.box.deliver("INBOX", "From: x@example.org\nSubject: long\nContent-Type: text/plain; charset=utf-8\n\n"+long+"\n")
	get := func(in map[string]any) mailc.Message {
		t.Helper()
		var m mailc.Message
		in["id"] = "INBOX/1000/1"
		e.must("mail.message.get", in, &m)
		return m
	}
	cut := func(m mailc.Message) bool { _, ok := m.Truncated["body"]; return ok }
	if m := get(map[string]any{}); len([]rune(m.Body)) != 20000 || !cut(m) {
		t.Errorf("default read: %d", len([]rune(m.Body)))
	}
	if m := get(map[string]any{"max_body_chars": 300000}); len([]rune(m.Body)) != 200000 || !cut(m) {
		t.Errorf("default max_body_chars: %d", len([]rune(m.Body)))
	}
	e.conn.Config["max_body_chars"] = "300000"
	if m := get(map[string]any{"max_body_chars": 300000}); m.Body != long || m.Truncated != nil {
		t.Errorf("max_body_chars 300000: %d %v", len([]rune(m.Body)), m.Truncated)
	}
	e.conn.Config["max_body_chars"] = "99999999999999999999999"
	if m := get(map[string]any{"max_body_chars": 1 << 40}); m.Body != long {
		t.Errorf("huge max_body_chars: %d", len([]rune(m.Body)))
	}
	e.conn.Config["max_body_chars"] = "10"
	if m := get(map[string]any{}); len([]rune(m.Body)) != 10 || !cut(m) {
		t.Errorf("max_body_chars 10: %q", m.Body)
	}
}

// max_recipients bounds a message's recipients, to, cc and bcc together: 100 by default, any count the owner sets.
func TestSettingMaxRecipients(t *testing.T) {
	e := newEnv(t)
	rcpts := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "r" + strconv.Itoa(i) + "@example.org"
		}
		return out
	}
	send := func(to, bcc []string) error {
		in := map[string]any{"to": to, "subject": "x", "body": "y"}
		if bcc != nil {
			in["bcc"] = bcc
		}
		return e.run("mail.message.send", in, nil)
	}
	if err := send(rcpts(100), nil); err != nil {
		t.Fatalf("100 recipients: %v", err)
	}
	if err := send(rcpts(60), rcpts(101)[60:]); errCode(err) != problem.InvalidInput || !strings.Contains(err.Error(), "max_recipients") {
		t.Errorf("101 recipients: %v", err)
	}
	e.conn.Config["max_recipients"] = "250"
	if err := send(rcpts(250), nil); err != nil {
		t.Errorf("250 at max_recipients 250: %v", err)
	}
	if err := e.run("mail.draft.create", map[string]any{"to": rcpts(200), "subject": "x", "body": "y"}, nil); err != nil {
		t.Errorf("a draft of 200: %v", err)
	}
	e.conn.Config["max_recipients"] = "1"
	if err := send(rcpts(2), nil); errCode(err) != problem.InvalidInput || !strings.Contains(err.Error(), "max_recipients") {
		t.Errorf("2 at max_recipients 1: %v", err)
	}
	if err := e.run("mail.draft.send", map[string]any{"id": "Drafts/1001/1", "sha256": strings.Repeat("0", 64), "to": rcpts(200)}, nil); errCode(err) != problem.InvalidInput || !strings.Contains(err.Error(), "max_recipients") {
		t.Errorf("draft send of 200 at max_recipients 1: %v", err)
	}
}

// A stored value that isn't a count (a record written past the gateway's check) refuses the op, naming the
// setting; nothing is guessed and nothing is sent.
func TestSettingBadValueRefuses(t *testing.T) {
	e := newEnv(t)
	e.box.deliver("INBOX", plainMsg)
	for _, bad := range []string{"0", "-5", "ten", "1.5", "+5", "+99999999999999999999"} {
		for _, c := range []struct {
			setting, op string
			in          map[string]any
		}{
			{"max_items", "mail.message.list", map[string]any{}},
			{"max_items", "mail.thread.get", map[string]any{"id": "INBOX/1000/1"}},
			{"max_body_chars", "mail.message.get", map[string]any{"id": "INBOX/1000/1"}},
			{"max_recipients", "mail.message.send", map[string]any{"to": []string{"a@example.org"}, "subject": "x", "body": "y"}},
		} {
			e.conn.Config = map[string]string{"login": "me@example.com", "imap_host": "imap.example.com", c.setting: bad}
			err := e.run(c.op, c.in, nil)
			var ce *kit.CallError
			if !errors.As(err, &ce) || ce.Code != problem.Conflict || !strings.Contains(ce.Reason, c.setting) {
				t.Errorf("%s=%q on %s: %v", c.setting, bad, c.op, err)
			}
		}
	}
	if len(e.box.submitted) != 0 {
		t.Error("a message was sent")
	}
}

// A read's byte budget for a part is never less than 800000 bytes, however few characters the read asks for: a
// quoted-printable body or an HTML body with its markup still yields the characters asked for.
func TestBodyBudgetFloor(t *testing.T) {
	e := newEnv(t)
	qp := strings.Repeat("=C3=A4", 30000) // 30000 "ä", 6 bytes each as stored
	var folded strings.Builder
	for len(qp) > 0 { // lines of at most 76, soft breaks between
		n := min(72, len(qp))
		folded.WriteString(qp[:n])
		qp = qp[n:]
		if len(qp) > 0 {
			folded.WriteString("=\n")
		}
	}
	e.box.deliver("INBOX", "From: x@example.org\nSubject: qp\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\n"+folded.String()+"\n")
	html := strings.Repeat(`<b class="c1">x</b>`, 27000) // 19 bytes of markup a character: 513000 bytes
	e.box.deliver("INBOX", "From: x@example.org\nSubject: html\nContent-Type: text/html; charset=utf-8\n\n<html><body><p>"+html+"</p></body></html>\n")
	for _, id := range []string{"INBOX/1000/1", "INBOX/1000/2"} {
		var m mailc.Message
		e.must("mail.message.get", map[string]any{"id": id}, &m)
		if n := len([]rune(m.Body)); n != 20000 {
			t.Errorf("%s: %d characters, want 20000", id, n)
		}
	}
	// A tiny max_body_chars still finds the text behind the markup.
	e.conn.Config["max_body_chars"] = "10"
	var m mailc.Message
	e.must("mail.message.get", map[string]any{"id": "INBOX/1000/2"}, &m)
	if m.Body != "xxxxxxxxxx" {
		t.Errorf("max_body_chars 10 over HTML: %q", m.Body)
	}
}

// The byte budget follows the read, not the setting: with a large max_body_chars, a read that asks for the default
// 20000 characters still fetches at most the first build's 800000 bytes of a part, so a large message read short never
// grows past the response size; a read that asks for more fetches 4 bytes a character.
func TestBodyBudgetFollowsTheRead(t *testing.T) {
	e := newEnv(t)
	e.box.deliver("INBOX", "From: x@example.org\nSubject: big\nContent-Type: text/plain\n\n"+strings.Repeat("a", 3000000)+"\n")
	e.conn.Config["max_body_chars"] = "100000000"
	for _, c := range []struct {
		ask  int
		want uint32
	}{{0, 800000}, {20000, 800000}, {500000, 2000000}, {1 << 40, 400000000}} {
		var m mailc.Message
		e.must("mail.message.get", map[string]any{"id": "INBOX/1000/1", "max_body_chars": c.ask}, &m)
		if len(e.box.sections) != 1 || e.box.sections[0].Max != c.want {
			t.Errorf("a read of %d characters fetched %+v, want at most %d bytes", c.ask, e.box.sections, c.want)
		}
	}
}

// A written body is bounded by max_body_chars too: 200000 characters by default, any count the owner sets.
func TestWrittenBodyFollowsTheSetting(t *testing.T) {
	e := newEnv(t)
	draft := func(body string) error {
		return e.run("mail.draft.create", map[string]any{"to": []string{"a@example.org"}, "subject": "x", "body": body}, nil)
	}
	if err := draft(strings.Repeat("a", 150000)); err != nil {
		t.Errorf("150000 characters: %v", err)
	}
	if err := draft(strings.Repeat("ä", 200001)); errCode(err) != problem.InvalidInput || !strings.Contains(err.Error(), "max_body_chars") {
		t.Errorf("200001 characters: %v", err)
	}
	e.conn.Config["max_body_chars"] = "300000"
	if err := draft(strings.Repeat("a", 250000)); err != nil {
		t.Errorf("250000 at max_body_chars 300000: %v", err)
	}
}

// A draft of more recipients than the first build's 100 reads back whole and sends: the addresses an output lists
// per header follow max_recipients.
func TestManyRecipientsDraftSends(t *testing.T) {
	e := newEnv(t)
	e.conn.Config["max_recipients"] = "250"
	to := make([]string, 250)
	for i := range to {
		to[i] = "r" + strconv.Itoa(i) + "@example.org"
	}
	var d mailc.SavedDraft
	e.must("mail.draft.create", map[string]any{"to": to, "subject": "x", "body": "y"}, &d)
	var raw mailc.RawDraft
	e.must("mail.draft.raw.get", map[string]any{"id": d.ID}, &raw)
	var get mailc.Message
	e.must("mail.draft.get", map[string]any{"id": d.ID}, &get)
	if len(raw.To) != 250 || len(get.To) != 250 {
		t.Fatalf("read back %d (raw) and %d (get) recipients", len(raw.To), len(get.To))
	}
	back := make([]string, len(raw.To))
	for i, a := range raw.To {
		back[i] = a.Address
	}
	e.must("mail.draft.send", map[string]any{"id": d.ID, "sha256": raw.SHA256, "to": back}, nil)
	if len(e.box.submitted) != 1 || len(e.box.submitted[0].rcpt) != 250 {
		t.Errorf("submitted %+v", len(e.box.submitted))
	}
}

// A page larger than one fetch's batch is read in several fetches, each well inside the argument framing.
func TestLargePageFetchesInBatches(t *testing.T) {
	e := newEnv(t)
	for i := range 2500 {
		e.box.deliver("INBOX", "From: x@example.org\nSubject: m"+strconv.Itoa(i)+"\n\nm\n")
	}
	e.conn.Config["max_items"] = "5000"
	var p kit.Page[mailc.MessageSummary]
	e.must("mail.message.list", map[string]any{"limit": 5000}, &p)
	if len(p.Items) != 2500 || !p.Complete || uidOf(p.Items[0].ID) != 2500 || uidOf(p.Items[2499].ID) != 1 {
		t.Fatalf("page of %d", len(p.Items))
	}
	fetches := 0
	for _, v := range e.box.verbs {
		if v == kit.VerbFetchMeta {
			fetches++
		}
	}
	if fetches != 3 {
		t.Errorf("%d fetches for 2500 messages", fetches)
	}
}

// A keyword is as long as the verb gate allows (128 characters), not shorter: a flag the server holds can be set and
// cleared.
func TestFlagKeywordLength(t *testing.T) {
	e := newEnv(t)
	e.box.deliver("INBOX", plainMsg)
	long := strings.Repeat("k", 128)
	var f mailc.Flagged
	e.must("mail.message.flags.update", map[string]any{"id": "INBOX/1000/1", "add": []string{long}}, &f)
	if !slices.Contains(f.Labels, long) {
		t.Errorf("labels %v", f.Labels)
	}
	e.must("mail.message.flags.update", map[string]any{"id": "INBOX/1000/1", "remove": []string{long}}, &f)
	if err := e.run("mail.message.flags.update", map[string]any{"id": "INBOX/1000/1", "add": []string{long + "k"}}, nil); errCode(err) != problem.InvalidInput {
		t.Errorf("129 characters: %v", err)
	}
}
