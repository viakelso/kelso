package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	firstparty "viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
)

// syncBuffer is a bytes.Buffer safe for the broker's concurrent log writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.b.Bytes())
}

// TestPathCredentialNeverLeaves runs a Telegram connection (the token injected into the URL path) through the whole
// broker: the credential set and its probe, a call answered normally, one whose answer echoes the token and the
// request line, a 500 that echoes them, and a dropped connection. Neither the token nor the URL that held it is in
// any frame sent to the gateway, any response body after the leak scan, any log line (at debug level), the
// commands' output or the receipt log, in any encoding the leak scan knows.
func TestPathCredentialNeverLeaves(t *testing.T) {
	h := newHost(t)
	var logs syncBuffer
	h.opts.log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var src []state.ManifestSource
	for _, id := range fakes.ManifestIDs {
		b, err := fakes.ManifestJSON(id)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, state.ManifestSource{JSON: b})
	}
	mf, err := firstparty.Get("telegram", 1)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := state.NewManifests(append(src, state.ManifestSource{JSON: mf.JSON}))
	if err != nil {
		t.Fatal(err)
	}
	h.opts.manifests = ms
	var outputs []string
	cmd := func(stdin string, args ...string) string {
		out, errs, code := h.cmd(stdin, args...)
		outputs = append(outputs, out, errs)
		if code != 0 {
			t.Fatalf("kelso-broker %v: exit %d", args, code)
		}
		return out
	}
	outputs = append(outputs, h.join())
	var rec recordJSON
	if err := json.Unmarshal([]byte(cmd(wideCeiling, "connection", "add", "--connector", "telegram", "--ceiling", "-")), &rec); err != nil {
		t.Fatal(err)
	}
	cmd(fakes.TelegramBotToken+"\n", "credential", "set", "--connection", rec.ID)
	a, s := h.run()

	tok := fakes.TelegramBotToken
	line := "GET /bot" + tok + "/getMe HTTP/1.1"
	echo := `{"ok":true,"result":{"id":7000000001,"is_bot":true,"first_name":"` + tok + `","username":"` + line + `"}}`
	const getMe = "https://" + fakes.HostTelegram + "/getMe"
	calls := []fakes.Fault{{}, {Status: 200, Body: echo}, {Status: 500, Body: `{"ok":false,"description":"` + line + `"}`}, {Drop: true}}
	var bodies [][]byte
	for i, f := range calls {
		if f != (fakes.Fault{}) {
			h.env.Inject(fakes.HostTelegram, f)
		}
		id := []string{"t1", "t2", "t3", "t4"}[i]
		r, body := s.Exec(t, h.httpExec(a, id, rec.ID, "telegram.bot.get@1", http.MethodGet, getMe, nil, "read"), nil)
		bodies = append(bodies, body)
		if i == 0 && (r.GetStatus().String() != "OK" || !bytes.Contains(body, []byte(fakes.TelegramBotUsername))) {
			t.Fatalf("plain call: %v %s", r, body)
		}
	}
	if n := len(h.env.Requests(fakes.HostTelegram)); n < len(calls) {
		t.Fatalf("only %d requests reached the fake: the test is vacuous", n)
	}

	forms := leakscan.Forms([]byte(tok))
	forms = append(forms, []byte("bot"+tok), []byte(tok[len("7000000001:"):]))
	var hay [][]byte
	for _, f := range s.Frames() {
		bin, err := proto.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		js, err := protojson.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		hay = append(hay, bin, js)
	}
	ex, err := a.rl.Export(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(ex.Entries) < len(calls) {
		t.Fatalf("only %d receipts: the test is vacuous", len(ex.Entries))
	}
	hay = append(hay, ex.Entries...)
	hay = append(hay, bodies...)
	hay = append(hay, logs.Bytes())
	for _, o := range outputs {
		hay = append(hay, []byte(o))
	}
	if len(logs.Bytes()) == 0 {
		t.Fatal("no log lines: the test is vacuous")
	}
	for i, b := range hay {
		if canary.Contains(b) {
			t.Fatalf("item %d carries the canary", i)
		}
		for _, f := range forms {
			if bytes.Contains(b, f) {
				t.Fatalf("item %d carries the token", i)
			}
		}
	}
}
