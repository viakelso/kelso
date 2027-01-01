package filter_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
	"viakelso.com/kelso/screen/inject"
	"viakelso.com/kelso/screen/internal/matchgen"
)

// 10 Budgets: rules and deterministic detectors on 10 KB of text, p95 < 5 ms.
func BenchmarkFilter10KB(b *testing.B) {
	text := strings.Repeat("Meeting at 12:30 in room 4021; the verification code is 482913, mail a@b.example, "+
		"see https://x.example/reset?token=Zk3q9TnVb2Lw8Rx4Hc6Jm1Pa5Ys7Ue0D. ", 80)[:10<<10]
	out, _ := json.Marshal(map[string]any{"body": text})
	fm := screen.FieldMap{FreeText: []string{"body"}}
	c := screen.Connection{ID: "c", Label: "c", Rules: propRules, Locks: mailboxLocks("c")}
	f := filter.New()
	b.ResetTimer()
	for b.Loop() {
		f.FilterResponse(context.Background(), c, screen.Op{ID: "x"}, fm, out)
	}
}

// benchWords are the words of the benchmark texts: ordinary ones, and some that a detector or an injection rule looks at.
var benchWords = strings.Fields(`the a an of to in for with on by from this that it is are was be has have can may will
	issue project page user team report meeting budget invoice customer release branch comment review file folder search
	create update list delete return result value field name title description status filter query limit cursor workspace
	database property parent child block optional required default string number object array format date example when if
	only not each all any new previous your system access token key code password login account message send post share
	2026 14:30 12 v2.1 3,500 README.md #4512 PR-1234 (optional) "quoted" e.g. i.e. well-known read-only`)

// benchRussian and benchGerman are for texts with characters other than ASCII in every word or in some of them.
var benchRussian = strings.Fields(`и в не на что с по это как для мы вы от проект задача страница встреча отчёт бюджет счёт
	клиент выпуск ветка комментарий файл папка найти создать обновить список удалить новый предыдущий ваш система доступ
	ключ код пароль вход аккаунт сообщение отправить завтра сегодня 2026 14:30 12 3,500 README.md №4512 «кавычки» ещё`)

var benchGerman = strings.Fields(`der die das und in zu für mit auf von über nicht ist wird können müssen Projekt Aufgabe Seite
	Prüfung Bericht Rechnung Kunde Änderung Kommentar Datei Ordner suchen löschen ändern neue vorherige Ihr System Zugang
	Schlüssel Code Passwort Anmeldung Konto Nachricht schicken morgen heute größer 2026 14:30 12 3.500 README.md #4512`)

// benchProse is n bytes or a little more of sentences, the same ones on every run.
func benchProse(r *matchgen.Rand, n int) string { return benchProseOf(benchWords, r, n) }

func benchProseOf(words []string, r *matchgen.Rand, n int) string {
	var b strings.Builder
	for b.Len() < n {
		for i := range 6 + r.IntN(14) {
			w := words[r.IntN(len(words))]
			if i == 0 {
				_, first := utf8.DecodeRuneInString(w)
				w = strings.ToUpper(w[:first]) + w[first:]
			} else {
				b.WriteByte(' ')
			}
			b.WriteString(w)
		}
		b.WriteString([]string{". ", ". ", ", see https://docs.example.com/guide/pages?view=all. ", ".\n", ":\n- "}[r.IntN(5)])
	}
	return b.String()
}

// benchDefinitions is a listing of tool definitions as an MCP server sends it.
func benchDefinitions(r *matchgen.Rand, tools, bytes int) any {
	out := make([]any, tools)
	for i := range out {
		props := map[string]any{}
		for j := range 12 {
			props[fmt.Sprintf("field_%d", j)] = map[string]any{"type": "string", "description": benchProse(r, bytes/24),
				"enum": []any{"created_time", "last_edited_time", "relevance"}}
		}
		out[i] = map[string]any{"name": fmt.Sprintf("tool_%d", i), "description": benchProse(r, bytes/2),
			"inputSchema": map[string]any{"type": "object", "properties": props, "required": []any{"field_1"}}}
	}
	return out
}

func benchMails(r *matchgen.Rand, mails, bytes int) any {
	out := make([]any, mails)
	for i := range out {
		body := benchProse(r, bytes)
		if i%2 == 1 {
			body = "<html><body><div style=\"color:#333\"><p>" + strings.ReplaceAll(body, "\n", "</p>\n<p>") +
				"</p><a href=\"https://example.com/view\">View</a></div></body></html>"
		}
		out[i] = map[string]any{"id": fmt.Sprintf("m%d", i), "from": "Ada <ada@example.com>", "subject": benchProse(r, 40),
			"snippet": benchProse(r, 150), "body": body}
	}
	return map[string]any{"items": out}
}

// BenchmarkScreen measures the two passes every answer goes through, the content filter and the injection rules, on what
// kelso reads most: tool definitions, mail and one long text; and on long texts in Russian and German.
func BenchmarkScreen(b *testing.B) {
	r := matchgen.New(1)
	mail := screen.FieldMap{FreeText: []string{"items[*].subject", "items[*].snippet", "items[*].body"},
		Item: &manifest.ItemMap{Path: "items[*]", Sender: "from", Subject: "subject",
			Fields: map[string]string{"snippet": "snippet", "body": "body"}}}
	for _, c := range []struct {
		name string
		fm   screen.FieldMap
		doc  any
	}{
		{"definitions", screen.FieldMap{AllStrings: true}, benchDefinitions(r, 50, 10<<10)},
		{"mail", mail, benchMails(r, 50, 6<<10)},
		{"file", screen.FieldMap{FreeText: []string{"text"}}, map[string]any{"text": benchProse(r, 512<<10)}},
		{"russian", screen.FieldMap{FreeText: []string{"text"}}, map[string]any{"text": benchProseOf(benchRussian, r, 512<<10)}},
		{"german", screen.FieldMap{FreeText: []string{"text"}}, map[string]any{"text": benchProseOf(benchGerman, r, 512<<10)}},
	} {
		out, err := json.Marshal(c.doc)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("filter/"+c.name, func(b *testing.B) {
			b.SetBytes(int64(len(out)))
			for b.Loop() {
				filter.New().FilterResponse(context.Background(), screen.Connection{ID: "c"}, screen.Op{ID: "x"}, c.fm, out)
			}
		})
		var texts []string
		benchStrings(c.doc, &texts)
		b.Run("inject/"+c.name, func(b *testing.B) {
			b.SetBytes(int64(len(out)))
			for b.Loop() {
				for _, t := range texts {
					inject.Scan(t, inject.Options{})
				}
			}
		})
	}
}

func benchStrings(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, c := range x {
			benchStrings(c, out)
		}
	case map[string]any:
		for _, c := range x {
			benchStrings(c, out)
		}
	}
}

// Adversarial input stays linear: many codes and keywords in one maximal field.
func TestAdversarialInputIsFast(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	text := strings.Repeat("otp 1234 code: 5678 [kelso:", (256<<10)/28)
	out, _ := json.Marshal(map[string]any{"body": text})
	start := time.Now()
	filter.New().FilterResponse(context.Background(), screen.Connection{ID: "c"}, screen.Op{ID: "x"},
		screen.FieldMap{FreeText: []string{"body"}}, out)
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %v", d)
	}
}
