package managed_test

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/managed"
)

// mailHints are the providers that a pool's broker reports.
func mailHints(t *testing.T) (out []managed.MailProvider) {
	t.Helper()
	rows, err := manifests.MailProviders()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		out = append(out, managed.MailProvider{ID: r.ID, Domains: r.Domains, Config: r.Config, PasswordHelp: r.PasswordHelpURL, AppPassword: r.AppPassword, NoPasswords: r.PasswordUnavailable,
			SetupHelp: r.SetupHelpURL, IMAPMustBeEnabled: r.IMAPMustBeEnabled})
	}
	return out
}

func (y *typing) fill(typed map[string]string) managed.ConnectForm {
	y.Helper()
	if err := y.engine.Server(y.Context(), y.workspace.ID, y.s.ID, y.cookie, typed); err != nil {
		y.Fatal(err)
	}
	y.settle()
	return y.form()
}

var gmailServers = map[string]string{"imap_host": "imap.gmail.com", "imap_port": "993", "imap_tls": "implicit", "smtp_host": "smtp.gmail.com", "smtp_port": "465", "smtp_tls": "implicit"}

// with is m with more, and without what more has empty.
func with(m map[string]string, more ...string) map[string]string {
	out := maps.Clone(m)
	for pair := range slices.Chunk(more, 2) {
		out[pair[0]] = pair[1]
		if pair[1] == "-" {
			delete(out, pair[0])
		}
	}
	return out
}

// What the person types becomes the servers, or a code that says what is missing. Nothing is asked before it is complete, and what
// isn't valid stays nowhere.
func TestConnectMailForm(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	own := map[string]string{"login": "anna", "imap_host": "Mail.Example.com", "imap_port": "", "imap_tls": "implicit", "smtp_host": "", "smtp_port": "", "smtp_tls": "implicit"}
	ownConfig := map[string]string{"login": "anna", "imap_host": "mail.example.com", "imap_port": "993", "imap_tls": "implicit"}
	for name, tc := range map[string]struct {
		typed      map[string]string
		code, part string
		config     map[string]string
	}{
		"a known provider":              {map[string]string{"login": " Anna.B@GMail.com "}, "", "", with(gmailServers, "login", "Anna.B@GMail.com")},
		"no address":                    {map[string]string{"login": "hunter2"}, "address_invalid", "", nil},
		"a name with an address":        {map[string]string{"login": "Anna <anna@gmail.com>"}, "address_invalid", "", nil},
		"an address at no domain":       {map[string]string{"login": "anna@localhost"}, "address_invalid", "", nil},
		"an unknown provider":           {map[string]string{"login": "anna@example.com"}, "servers_needed", "", map[string]string{"login": "anna@example.com"}},
		"Outlook.com":                   {map[string]string{"login": "anna@outlook.com"}, "password_unavailable", "", map[string]string{"login": "anna@outlook.com"}},
		"Hotmail":                       {map[string]string{"login": "anna@HOTMAIL.com"}, "password_unavailable", "", map[string]string{"login": "anna@HOTMAIL.com"}},
		"an organisation at Microsoft":  {map[string]string{"login": "anna@firm.onmicrosoft.com"}, "password_unavailable", "", map[string]string{"login": "anna@firm.onmicrosoft.com"}},
		"Microsoft 365 by its server":   {with(own, "imap_host", "outlook.office365.com"), "password_unavailable", "", with(ownConfig, "imap_host", "outlook.office365.com")},
		"Hotmail in Germany":            {map[string]string{"login": "anna@hotmail.de"}, "password_unavailable", "", map[string]string{"login": "anna@hotmail.de"}},
		"Live in Britain":               {map[string]string{"login": "anna@live.co.uk"}, "password_unavailable", "", map[string]string{"login": "anna@live.co.uk"}},
		"somebody's own live":           {map[string]string{"login": "anna@live.example.org"}, "servers_needed", "", map[string]string{"login": "anna@live.example.org"}},
		"Microsoft's without a name":    {with(own, "imap_host", "outlook.com"), "password_unavailable", "", with(ownConfig, "imap_host", "outlook.com")},
		"Outlook.com somewhere else":    {with(own, "login", "anna@outlook.com"), "password_unavailable", "", with(ownConfig, "login", "anna@outlook.com")},
		"GMX in Austria":                {map[string]string{"login": "anna@gmx.at"}, "", "", map[string]string{"login": "anna@gmx.at", "imap_host": "imap.gmx.net", "imap_port": "993", "imap_tls": "implicit", "smtp_host": "mail.gmx.net", "smtp_port": "587", "smtp_tls": "starttls"}},
		"GMX.com":                       {map[string]string{"login": "anna@gmx.com"}, "", "", map[string]string{"login": "anna@gmx.com", "imap_host": "imap.gmx.com", "imap_port": "993", "imap_tls": "implicit", "smtp_host": "mail.gmx.com", "smtp_port": "587", "smtp_tls": "starttls"}},
		"a login that can't send":       {with(own, "smtp_host", "smtp.example.com", "from", ""), "sender_needed", "sending", with(ownConfig, "smtp_host", "smtp.example.com", "smtp_port", "465", "smtp_tls", "implicit")},
		"and its address":               {with(own, "smtp_host", "smtp.example.com", "from", " anna@firm.example "), "", "", with(ownConfig, "smtp_host", "smtp.example.com", "smtp_port", "465", "smtp_tls", "implicit", "from", "anna@firm.example")},
		"a sender that is none":         {with(own, "smtp_host", "smtp.example.com", "from", "my secret password"), "sender_invalid", "sending", with(ownConfig, "smtp_host", "smtp.example.com", "smtp_port", "465", "smtp_tls", "implicit")},
		"two senders":                   {with(own, "smtp_host", "smtp.example.com", "from", "a@firm.example,b@firm.example"), "sender_invalid", "sending", with(ownConfig, "smtp_host", "smtp.example.com", "smtp_port", "465", "smtp_tls", "implicit")},
		"a sender, and nothing to send": {with(own, "from", "anna@firm.example"), "", "", ownConfig},
		"the login as the sender":       {with(own, "login", "a@b.example", "smtp_host", "smtp.example.com", "from", "A@b.example"), "", "", with(ownConfig, "smtp_host", "smtp.example.com", "smtp_port", "465", "smtp_tls", "implicit", "login", "a@b.example")},
		"another sender than the login": {with(own, "login", "a@b.example", "smtp_host", "smtp.example.com", "from", "c@b.example"), "", "", with(ownConfig, "smtp_host", "smtp.example.com", "smtp_port", "465", "smtp_tls", "implicit", "login", "a@b.example", "from", "c@b.example")},
		"only reading":                  {own, "", "", ownConfig},
		"STARTTLS and its usual ports":  {with(own, "login", "a@b.example", "imap_tls", "starttls", "smtp_host", "smtp.example.com", "smtp_tls", "starttls"), "", "", with(ownConfig, "login", "a@b.example", "imap_port", "143", "imap_tls", "starttls", "smtp_host", "smtp.example.com", "smtp_port", "587", "smtp_tls", "starttls")},
		"ports of its own":              {with(own, "login", "a@b.example", "imap_port", " 1993 ", "smtp_host", "smtp.example.com", "smtp_port", "2465"), "", "", with(ownConfig, "login", "a@b.example", "imap_port", "1993", "smtp_host", "smtp.example.com", "smtp_port", "2465", "smtp_tls", "implicit")},
		"an encryption that isn't one":  {with(own, "imap_tls", "none"), "", "", ownConfig},
		"no login":                      {with(own, "login", " "), "login_invalid", "", with(ownConfig, "login", "-")},
		"the password as a login":       {with(own, "login", "my secret password"), "login_invalid", "", with(ownConfig, "login", "-")},
		"one with an at sign":           {with(own, "login", "my p@ss word"), "login_invalid", "", with(ownConfig, "login", "-")},
		"an app password, in groups":    {with(own, "login", "abcd efgh ijkl mnop"), "login_invalid", "", with(ownConfig, "login", "-")},
		"an app password with hyphens":  {with(own, "login", "abcd-efgh-ijkl-mnop"), "login_invalid", "", with(ownConfig, "login", "-")},
		"a name of sixteen letters":     {with(own, "login", "christianschmidt"), "", "", with(ownConfig, "login", "christianschmidt")},
		"a name with hyphens":           {with(own, "login", "anna-lena-maria"), "", "", with(ownConfig, "login", "anna-lena-maria")},
		"a name with a domain":          {with(own, "login", `FIRM\anna.b_1`), "", "", with(ownConfig, "login", `FIRM\anna.b_1`)},
		"a login of two lines":          {with(own, "login", "a\nb"), "login_invalid", "", with(ownConfig, "login", "-")},
		"no server":                     {with(own, "imap_host", ""), "server_invalid", "reading", with(ownConfig, "imap_host", "-")},
		"the password as a server":      {with(own, "smtp_host", "my pass word"), "server_invalid", "sending", with(ownConfig, "smtp_port", "465", "smtp_tls", "implicit")},
		"a port that isn't one":         {with(own, "imap_port", "99999"), "port_invalid", "reading", with(ownConfig, "imap_port", "-")},
		"the port nought":               {with(own, "imap_port", "0"), "port_invalid", "reading", with(ownConfig, "imap_port", "-")},
		"a provider, without its sends": {with(gmailServers, "login", "anna@firm.example", "smtp_host", ""), "", "", map[string]string{"login": "anna@firm.example", "imap_host": "imap.gmail.com", "imap_port": "993", "imap_tls": "implicit"}},
	} {
		t.Run(name, func(t *testing.T) {
			y := w.typing("mail")
			before := len(w.pool.calls)
			f := y.fill(tc.typed)
			if f.Code != tc.code || f.Part != tc.part || !maps.Equal(f.Config, tc.config) || f.Ready != (tc.code == "") {
				t.Errorf("%q %q, ready %v: %v", f.Code, f.Part, f.Ready, f.Config)
			}
			if asked := len(w.pool.calls) - before; (asked > 0) != (tc.code == "") {
				t.Errorf("%d orders", asked)
			}
		})
	}
}

// A mailbox from its address to the product: wrong, then right, and a correction of address and servers in between.
func TestConnectMail(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	wrong, right := " "+canary.New("falsches Paßwort")+" ", canary.New("pässwörd with blanks")
	w.pool.verdicts[wrong], w.pool.part = "credentials_rejected", "sending"
	y := w.typing("mail")
	if f := y.form(); f.Ready || f.Fixed || w.pool.sessions[y.s.ID] != nil {
		t.Fatalf("before an address: %+v", f)
	}
	f := y.fill(map[string]string{"login": "anna@gmail.com"})
	if !f.Ready || f.Provider == nil || f.Provider.ID != "gmail" || !slices.Equal(f.Servers, []string{"imap://imap.gmail.com:993", "submission://smtp.gmail.com:465"}) {
		t.Fatalf("a known address: %+v", f)
	}
	if p := y.paste(wrong); !p.Form.Ready || p.Form.Code != "credentials_rejected" || p.Form.Part != "sending" || p.Form.TriesLeft != 4 {
		t.Fatalf("a wrong one: %+v", p.Form)
	}
	try, sealed := y.seal(right)
	if f = y.fill(map[string]string{"login": "anna@example.com"}); f.Ready || y.send(try, sealed) {
		t.Fatal("a password for one provider was taken for another")
	}
	w.pool.servers["smtp.example.com"] = "destination_not_admitted"
	own := map[string]string{"login": "anna@example.com", "imap_host": "imap.example.com", "smtp_host": "smtp.example.com"}
	if f = y.fill(own); f.Ready || f.Code != "destination_not_admitted" || f.Config["smtp_host"] != "smtp.example.com" {
		t.Fatalf("a server that isn't admitted: %+v", f)
	}
	if f = y.fill(with(own, "smtp_host", "")); !f.Ready || f.Provider != nil || len(f.Servers) != 1 {
		t.Fatalf("only to read: %+v", f)
	}
	if p := y.paste(right); p.State != "awaiting_completion" || p.Form.Account.Label != "anna@example.com" {
		t.Fatalf("%+v", p)
	}
	if got := y.finish(); got.State != "completed" || got.SignIn != "password" {
		t.Fatalf("%+v", got)
	}
	if !slices.Equal(w.pool.opened, []string{wrong, right}) {
		t.Errorf("the service saw %q", w.pool.opened)
	}
}

// Connecting a mailbox again asks only for its password.
func TestConnectMailAgain(t *testing.T) {
	w := newConnectWorld(t)
	w.offersTokens()
	a := &accounts{list: map[core.ConnectionID]core.ManagedConnection{}}
	w.ws.UseConnections(a)
	id := core.ConnectionID(ids.New(ids.PrefixConnection))
	a.list[id] = core.ManagedConnection{ID: id, User: "u1", Connector: "mail", State: core.ManagedActive, SignIn: "password", SignInReported: true}
	w.pool.fixed = with(gmailServers, "login", "anna@gmail.com")
	y := w.typing("mail", id)
	if f := y.form(); !f.Ready || !f.Fixed || !f.Unverified {
		t.Fatalf("%+v", f)
	}
	w.pool.verdicts["typed"], w.pool.part = "server_unreachable", "reading"
	if p := y.paste("typed"); p.Form == nil || !p.Form.Ready || p.Form.Code != "server_unreachable" {
		t.Errorf("while its server is away: %+v", p)
	}
	if f := y.fill(map[string]string{"login": "other@yahoo.com"}); f.Config["login"] != "anna@gmail.com" {
		t.Error("the connection moved to another mailbox")
	}
}

// What a customer sees for a mailbox: the address alone where that is enough, and the servers where it isn't.
func TestConnectMailPage(t *testing.T) {
	s := newConnectSite(t, func(*httpapi.Config) {})
	s.offersTokens()
	c := s.choose("mail", "")
	b := s.browser()
	const microsoft = "Mail at Microsoft 365, Outlook.com, Hotmail and Live doesn't work here"
	b.get(link(c)).has(t, http.StatusOK, "<h1>Connect your mailbox</h1>", "kelso connects accounts for Board:", "Board never gets it. Board learns the mail address.", microsoft, "Send mail in your name", "An app password can be taken back there")
	b.press(link(c), "start")
	fill := func(typed ...string) shown {
		t.Helper()
		form := url.Values{"do": {"server"}}
		for i := 0; i < len(typed); i += 2 {
			form.Set(typed[i], typed[i+1])
		}
		if r := b.do(http.MethodPost, page(c), form); r.to != page(c) {
			t.Fatalf("server: %d %q", r.code, r.to)
		}
		return b.get(page(c))
	}
	hasNot := func(r shown, no ...string) {
		t.Helper()
		for _, s := range no {
			if strings.Contains(r.body, s) {
				t.Errorf("the page has %s", s)
			}
		}
	}
	first := b.get(page(c))
	first.has(t, http.StatusOK, "Your mail address", `name="login" type="email"`, microsoft, `href="?server"`)
	hasNot(first, `name="imap_host"`, `id="secret"`)
	r := fill("login", "my secret password")
	r.has(t, http.StatusOK, "That isn't a mail address.")
	hasNot(r, "my secret password")
	r = fill("login", "anna@outlook.com")
	r.has(t, http.StatusOK, microsoft, "You can use another mailbox.", `value="anna@outlook.com"`)
	hasNot(r, `id="secret"`, `name="imap_host"`)
	r = fill("login", "anna@example.com")
	r.has(t, http.StatusOK, "kelso doesn't know the servers of this address.", `value="anna@example.com"`, `name="imap_host"`, `name="imap_port"`, `<select id="field-imap_tls" name="imap_tls">`, `name="smtp_host"`,
		"Sending uses the same login and password as reading. A separate SMTP login or password is not supported yet.", `href="?address"`)
	r = fill("login", "anna@web.de")
	r.has(t, http.StatusOK, "access by IMAP has to be turned on first", "https://hilfe.web.de/pop-imap/einschalten.html", "WEB.DE also has app passwords", "https://hilfe.web.de/sicherheit/2fa/anwendungsspezifisches-passwort.html", "imap.web.de, port 993", "smtp.web.de, port 587", "uses it only at the servers below.")
	fill("login", "anna@fastmail.com").has(t, http.StatusOK, "Fastmail doesn't take your usual password here.", "Its Basic plan has no access by IMAP.")
	// Without a server for sending, and with a login that is no address.
	const none = "Server for sending</dt><dd>None, so no mail can be sent"
	r = fill("login", "anna", "imap_host", "imap.example.com")
	r.has(t, http.StatusOK, none)
	hasNot(r, "Sends from")
	r = fill("login", "anna", "imap_host", "imap.example.com", "smtp_host", "smtp.example.com")
	r.has(t, http.StatusOK, "Your login isn't a mail address, so kelso has to know which address your mail is sent from.", `name="from" type="text" inputmode="email" value=""`)
	hasNot(r, `id="secret"`)
	r = fill("login", "anna", "imap_host", "imap.example.com", "smtp_host", "smtp.example.com", "from", "anna@example.com")
	r.has(t, http.StatusOK, `id="secret"`, "Sends from</dt><dd>anna@example.com")
	hasNot(r, none)
	r = fill("login", "anna@gmail.com")
	r.has(t, http.StatusOK, `id="secret" type="password"`, `data-what="password"`, "imap.gmail.com, port 993", "Google may refuse your usual password here.", "https://support.google.com/accounts/answer/185833", `href="?address"`)
	another := b.get(page(c) + "?address")
	another.has(t, http.StatusOK, `value="anna@gmail.com"`)
	hasNot(another, `name="imap_host"`)
	b.get(page(c)+"?server").has(t, http.StatusOK, `name="imap_host" type="text" inputmode="url" value="imap.gmail.com"`, `value="465"`)

	// Only a refused password is a reason to think of an app password.
	for code, app := range map[string]bool{"credentials_rejected": true, "password_rejected": true, "name_rejected": false, "access_denied": false, "server_unreachable": false, "certificate_invalid": false, "probe_failed": false, "submission_lost": false} {
		c, b = s.typing("mail", "")
		fill("login", "anna@gmail.com")
		s.pool.verdicts["typed"], s.pool.part = code, "reading"
		r = b.paste(c, "typed")
		r.has(t, http.StatusOK, `role="alert"`)
		_, note, _ := strings.Cut(r.body, `<p class="note" role="alert">`)
		note, _, _ = strings.Cut(note, "</p>")
		if strings.Contains(note, "app password") != app || !strings.Contains(note, "imap.gmail.com") || strings.Contains(note, "smtp.gmail.com") || strings.Contains(note, "That didn") {
			t.Errorf("%s: %s", code, note)
		}
	}
	c, b = s.typing("mail", "")
	fill("login", "anna@gmail.com")
	s.pool.verdicts["typed"], s.pool.part = "credentials_rejected", "sending"
	r = fill("login", "my secret password", "imap_host", "imap.example.com")
	r.has(t, http.StatusOK, "That isn't a mail address or login name.", "a password comes on the next page", `value="imap.example.com"`)
	hasNot(r, "my secret password", `id="secret"`)
	// Another port than the usual ones, or a server that the host leaves out.
	s.pool.servers["mail.example.com"] = "destination_not_admitted"
	const rule = "kelso connects mailboxes only on the usual ports: 993 or 143 for reading, and 465 or 587 for sending."
	r = fill("login", "anna@example.com", "imap_host", "mail.example.com", "imap_port", "1993", "smtp_host", "mail.example.com", "smtp_port", "")
	r.has(t, http.StatusOK, rule, "ask Board's support to allow mail.example.com with port 1993.", `value="1993"`)
	fill("login", "anna@example.com", "imap_host", "mail.example.com", "smtp_host", "smtp.example.com", "smtp_port", "2525").has(t, http.StatusOK, rule, "allow smtp.example.com with port 2525.")
	hasNot(fill("login", "anna", "imap_host", "mail.example.com"), rule)
	// A server in the pool's own network reads like one that doesn't exist.
	s.pool.servers["imap.corp.example"] = "endpoint_unreachable"
	fill("login", "anna", "imap_host", "imap.corp.example").has(t, http.StatusOK, "kelso can't find imap.corp.example on the internet. Check how you spelled it.", "Don't type it here")
	fill("login", "anna@gmail.com")
	b.paste(c, "typed").has(t, http.StatusOK, "smtp.gmail.com doesn't accept this login and password. Reading worked.", "connect the mailbox without sending.")
	b.paste(c, "right").has(t, http.StatusOK, "Is this the right mailbox?", "anna@gmail.com", "Everything that your password allows in this mailbox")
}
