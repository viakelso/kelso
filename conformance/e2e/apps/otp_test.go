package apps

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/e2e/exampleapp"
	"viakelso.com/kelso/conformance/fakes"
)

// Content: a one-time code in an event's item is removed with a marker, never silently
// (23 The content pipeline: the OTP, auth-link and secret detectors of a read op's result run over every event).
//
// The google mail kind's event item is the users.history.list record (message id and labels, no text: the kind's
// read op projection), so a mail event carries no code to remove; the test checks that a scripted mail's code
// reaches neither its event nor, when the app reads the message through google.message.get, the app. The
// removal with a marker in an event's own item is checked on a chat post, whose item carries its text.

// reMarker is a removal marker (10 Content pipeline).
var reMarker = regexp.MustCompile(`\[kelso:removed [^\]]+\]`)

// reBodyRemoved is a read's mail body that a marker stands in (the auth-mail detector removes the whole text).
var reBodyRemoved = regexp.MustCompile(`"body":"[^"]*\[kelso:removed [^\]]+\]`)

func TestOTPRemovedFromEvents(t *testing.T) {
	t.Parallel()
	env := Shared(t)
	ctx := context.Background()
	app := env.App(t, "Inbox app", AppOptions{})
	sub, err := app.CreateSubscription(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	mm, gm := ServiceNamed(t, "mattermost"), ServiceNamed(t, "gmail")
	for _, s := range []Service{mm, gm} {
		if _, err := app.Watch(ctx, sub.Id, env.Conn(s), s.Kind, s.Args, s.Events); err != nil {
			t.Fatalf("%s: %v", s.Name, err)
		}
	}
	stop := app.Start(sub.Id, exampleapp.LongPoll)
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Error(err)
		}
	})
	time.Sleep(5 * time.Second) // the mail source reads only what comes after its first poll

	run := time.Now().UnixNano()
	code := fmt.Sprintf("%06d", run%1_000_000)
	if code[0] == '0' {
		code = "7" + code[1:]
	}
	// The tag names the run in letters only, so the code's digits appear nowhere else in the item.
	tag := "app-otp-" + strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return 'a' + (r - '0')
		}
		return r
	}, strconv.FormatInt(run, 10))

	t.Run("chat post", func(t *testing.T) {
		env.Change(mm, 0, fmt.Sprintf("Your verification code is %s. It expires in 10 minutes. (%s)", code, tag))
		wctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		ev, err := app.Wait(wctx, exampleapp.Contains(tag))
		if err != nil {
			t.Fatalf("the post's event: %v", err)
		}
		if strings.Contains(ev.Raw, code) {
			t.Fatalf("the one-time code reached the app in the event: %s", ev.Raw)
		}
		if !reMarker.MatchString(string(ev.Item)) {
			t.Fatalf("the code was removed without a marker in the item: %s", ev.Item)
		}
		if !strings.Contains(string(ev.Screening), "otp") {
			t.Errorf("the screening block doesn't name the removal: %s", ev.Screening)
		}
	})

	t.Run("mail", func(t *testing.T) {
		c := env.ChangeWith(gm, 50_000+int(run%40_000), tag, map[string]any{
			"from": "Example Accounts <no-reply@accounts.example.com>",
			"body": fmt.Sprintf("Hi Alice,\n\nYour verification code is %s. It expires in 10 minutes.", code)})
		id := c.ID
		wctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		ev, err := app.Wait(wctx, func(e exampleapp.Event) bool { return e.Type == "mail.received" && e.SubjectID() == id })
		if err != nil {
			t.Fatalf("the mail's event: %v", err)
		}
		if strings.Contains(ev.Raw, code) {
			t.Fatalf("the one-time code reached the app in the mail event: %s", ev.Raw)
		}
		read, err := app.Op(ctx, env.Conn(gm), "google.message.get", map[string]any{"id": id})
		if err != nil || read.Held() {
			t.Fatalf("the app's read of the mail: %v %s", err, read.Raw)
		}
		if strings.Contains(string(read.Raw), code) || !reMarker.Match(read.Raw) {
			t.Fatalf("the app's read of the mail: the code is there or no marker says it went: %s", read.Raw)
		}
		// The control: the code did reach kelso. The read fetched the scripted message from the service, and a
		// marker stands in its body, which held the code, so the code was removed, not missing.
		fetched := slices.ContainsFunc(env.S.Fakes.Requests(fakes.HostGmail), func(r fakes.Recorded) bool {
			return r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/messages/"+id)
		})
		if !fetched {
			t.Fatalf("the app's read of the mail never fetched message %s from the service", id)
		}
		if !reBodyRemoved.Match(read.Raw) {
			t.Fatalf("the app's read of the mail: no marker in the body that held the code: %s", read.Raw)
		}
	})
}
