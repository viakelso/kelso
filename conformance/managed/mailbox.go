package managed

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// Mailbox is a mailbox whose password a person types at a real gateway. Its provider isn't one that kelso knows. The fake takes no
// password and needs none of it.
type Mailbox struct{ Login, Password, IMAP, SMTP string }

// WrongPassword is what MailPassword types first.
var WrongPassword = canary.New("no such passwörd ")

// MailPassword connects a mailbox with the password that the person types on kelso's page: after an address at a provider that takes
// none, first a wrong one, then the right one, and then again for the same connection.
func MailPassword(ctx context.Context, target Target, box Mailbox) ([]Failure, error) {
	contract, err := LoadContract()
	if err != nil {
		return nil, err
	}
	key, err := NewKey("", "ES256")
	if err != nil {
		return nil, err
	}
	account := Pasted{Server: box.IMAP, Token: box.Password, wrong: WrongPassword, typed: map[string]string{"login": box.Login, "imap_host": box.IMAP, "smtp_host": box.SMTP}}
	cases := []Case{{"typing the password of a mailbox", func(r *run) {
		c := ceiling()
		c.Connectors = append(c.Connectors, "mail")
		r.order(Order{Do: SetCeiling, App: r.App.ClientID, Ceiling: c})
		ws := r.workspace()
		offer := r.offer(ws, "mail", "")
		ways, _ := offer["sign_ins"].([]any)
		r.check(len(ways) == 1 && offer["oauth_app"] == nil, "mail is offered as %v", offer)
		way, _ := ways[0].(map[string]any)
		r.check(way["id"] == "password" && way["method"] == "sealed" && way["default"] == true && way["asks_to_write"] == true, "a way to type a password says %v", way)

		create := func(extra object) answer {
			body := object{"user": "u1", "connector": "mail", "return_url": r.ReturnURL, "state": sessionState}
			for k, v := range extra {
				body[k] = v
			}
			return r.is(r.manage(post, "/"+ws+"/connect-sessions", body), http.StatusCreated)
		}
		const noPasswords = "Microsoft doesn't take passwords from other programs any more"
		s := create(nil)
		b := r.browser()
		b.open(s.text("url"))
		b.shows("Connect your mailbox", noPasswords)
		b.start()
		if strings.HasPrefix(b.at.Path, "/fake-service/") {
			b.do(post, b.at.String(), url.Values{"do": {"password_unavailable"}}, r.URL)
		} else {
			b.do(post, b.at.String(), url.Values{"do": {"server"}, "login": {"octocat@outlook.com"}}, r.URL)
			b.r.check(!strings.Contains(b.page, `id="secret"`), "the page takes a password for Outlook.com")
		}
		b.shows(noPasswords)
		r.ended(r.read(ws, s.text("id")), "started", "")
		b.paste(account, false)
		b.shows("doesn't accept this login and password.")
		r.ended(r.read(ws, s.text("id")), "started", "")
		b.paste(account, true)
		b.shows("Is this the right mailbox?", "Everything that your password allows in this mailbox")
		b.press("return")
		done := r.is(r.complete(ws, s.text("id"), b.returned().Get("code"), "u1"), http.StatusOK)
		r.ended(done, "completed", "")
		con := done.object("connection")
		folders := func() {
			id, _ := con["id"].(string)
			r.is(r.api(r.acting(ws, "u1"), post, "/v1/connections/"+id+"/ops/mail.folder.list", object{}), http.StatusOK)
		}
		folders()

		// Again for the same connection, which keeps its servers and its login: a real gateway then asks for the password alone.
		again := create(object{"connection": con["id"]})
		r.check(again.text("sign_in") == "password", "typing the password for the connection again says %v", again.body)
		b = r.browser()
		b.open(again.text("url"))
		b.start()
		b.r.check(!strings.Contains(b.page, `name="do" value="server"`), "the page asks for the servers of a connection that has them")
		b.paste(account, true)
		b.press("return")
		done = r.is(r.complete(ws, again.text("id"), b.returned().Get("code"), "u1"), http.StatusOK)
		r.ended(done, "completed", "")
		r.check(done.object("connection")["id"] == con["id"], "connecting the mailbox again makes another connection")
		folders()
	}}}
	return runCases(ctx, cases, func(r *run) { r.Target, r.contract, r.dpop, r.nonces = target, contract, key, map[string]string{} }), nil
}
