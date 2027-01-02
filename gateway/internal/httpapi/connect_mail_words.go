package httpapi

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// The connect page for a mailbox (37 The form for a mailbox): the address first, which is enough where kelso knows its provider, else
// also the servers, and then the password.

const (
	mailConnector = "mail"

	connectMicrosoft = "Mail at Microsoft 365, Outlook.com, Hotmail and Live doesn't work here: Microsoft doesn't take passwords from other programs any more, not even app passwords."
	connectOneLogin  = "Sending uses the same login and password as reading. A separate SMTP login or password is not supported yet."
)

var connectMailNames = map[string]string{"gmail": "Google", "fastmail": "Fastmail", "icloud": "iCloud", "yahoo": "Yahoo", "gmx": "GMX", "gmx-com": "GMX", "web-de": "WEB.DE"}

// connectService is the service in the middle of a sentence; for a mailbox that is its provider, whoever it is.
func connectService(p managed.ConnectPage) string {
	if p.Connector == mailConnector {
		return "your mail provider"
	}
	return p.Service
}

// connectYours is what the person connects.
func connectYours(p managed.ConnectPage) string {
	if p.Connector == mailConnector {
		return "mailbox"
	}
	return p.Service + " account"
}

// connectFirstMail is connectFirstSealed for a mailbox.
func connectFirstMail(p managed.ConnectPage, out connectPage, name string) connectPage {
	out.Text = []string{
		connectKelso(name),
		"You'll type your mail address and then the password of your mailbox, or an app password. Your browser encrypts the password before it is sent, and " + name + " never gets it. " + name + " learns the mail address.",
		"Only continue if you came here from " + name + " yourself.",
		connectMicrosoft,
	}
	if p.ReadsOnly {
		out.Text = append(out.Text, "kelso lets "+name+" only read a newly connected mailbox, even if the password allows more.")
	}
	out.Text = append(out.Text, "What the password lets kelso do for "+name+":")
	return out
}

// connectMailFields is the form before the password: with the address alone, or with the servers too.
func connectMailFields(p managed.ConnectPage, out connectPage, view string) connectPage {
	f := p.Form
	all := view != "address" && (view == "server" || f.Code == "servers_needed" || f.Config["imap_tls"] != "")
	for _, x := range f.Way.Form.Fields {
		c := connectField{Name: x.Key, Label: x.Label, Hint: x.Hint, Value: f.Config[x.Key], Type: "text", Mode: "url", Required: true}
		switch x.Key {
		case "login":
			c.Mode = "email"
			if !all {
				c.Type = "email"
				break
			}
			c.Label, c.Hint = "Your mail address or login name", "Most providers take the whole address."
		case "imap_port", "smtp_port":
			c.Mode, c.Required = "numeric", false
		case "imap_tls", "smtp_tls":
			c.Options = []connectOption{{"implicit", "TLS from the start", c.Value != "starttls"}, {"starttls", "STARTTLS", c.Value == "starttls"}}
		case "smtp_host":
			c.Required = false
		case "from":
			c.Mode, c.Required = "email", false
		}
		out.Fields = append(out.Fields, c)
		if !all {
			break
		}
	}
	out.Text = []string{"Don't type your password here: it comes on the next page."}
	if all {
		out.Text = []string{"Your provider's help pages name these servers. Your password will go only to them. Don't type it here: it comes on the next page. " + connectOneLogin}
		out.Other, out.OtherLabel = "?address", "Type only the address"
	} else {
		out.Other, out.OtherLabel = "?server", "Type the servers yourself"
	}
	if f.Code != "password_unavailable" {
		out.Text = append(out.Text, connectMicrosoft)
	}
	return out
}

// connectMailPassword is the form of the password.
func connectMailPassword(p managed.ConnectPage, out connectPage) connectPage {
	f := p.Form
	out.Text = []string{"Your browser encrypts the password before it leaves this page. kelso uses it only at the servers below."}
	out.Facts = connectMailFacts(p)
	if f.Config["smtp_host"] != "" {
		out.Text = append(out.Text, connectOneLogin)
	}
	servers, _ := json.Marshal(f.Servers)
	out.NeedsScript = connectNoScript("password")
	out.Secret = &connectSecret{Label: f.Way.Form.Secret.Label, What: "password", Try: f.Try, Servers: string(servers)}
	out.Secret.Hint = "If your provider has app passwords, use one: you can take it back there without changing your own password."
	if !f.Fixed {
		out.Secret.Other, out.Secret.OtherLabel = "?server", "Change the login or the servers"
		if f.Provider != nil {
			out.Secret.Other, out.Secret.OtherLabel = "?address", "Use another address"
		}
	}
	if x := f.Provider; x != nil {
		who := connectMailName(f)
		switch {
		case x.ID == "fastmail" && x.PasswordHelp != "":
			out.Secret.Hint = "Fastmail doesn't take your usual password here. Make an app password for kelso and paste that. Its Basic plan has no access by IMAP."
			out.Secret.Link, out.Secret.LinkLabel = x.PasswordHelp, "How to make one"
		case x.AppPassword && x.PasswordHelp != "" && x.IMAPMustBeEnabled && x.SetupHelp != "":
			out.Secret.Hint = "In the settings of your mailbox at " + who + ", access by IMAP has to be turned on first. " + who + " also has app passwords: use one, because you can take it back there without changing your own password."
			out.Secret.Link, out.Secret.LinkLabel = x.SetupHelp, "How to turn it on"
			out.Secret.More, out.Secret.MoreLabel = x.PasswordHelp, "How to make an app password"
		case x.AppPassword && x.PasswordHelp != "":
			out.Secret.Hint = who + " may refuse your usual password here. Then make an app password for kelso and paste that."
			out.Secret.Link, out.Secret.LinkLabel = x.PasswordHelp, "How to make one"
		case x.IMAPMustBeEnabled && x.SetupHelp != "":
			out.Secret.Hint = "In the settings of your mailbox at " + who + ", access by IMAP has to be turned on first."
			out.Secret.Link, out.Secret.LinkLabel = x.SetupHelp, "How to turn it on"
		}
	}
	return out
}

func connectMailName(f *managed.ConnectForm) string {
	if name := connectMailNames[f.Provider.ID]; name != "" {
		return name
	}
	return f.Config["imap_host"]
}

// connectMailFacts says where the password goes, as the broker says it.
func connectMailFacts(p managed.ConnectPage) []connectFact {
	out := []connectFact{{"Login", p.Form.Config["login"]}}
	sends := false
	for _, s := range p.Form.Servers {
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		what := "Server for reading"
		if u.Scheme == "submission" {
			what, sends = "Server for sending", true
		}
		out = append(out, connectFact{what, u.Hostname() + ", port " + u.Port()})
	}
	if from := p.Form.Config["from"]; sends && from != "" {
		out = append(out, connectFact{"Sends from", from})
	}
	if !sends {
		out = append(out, connectFact{"Server for sending", "None, so no mail can be sent"})
	}
	return out
}

// connectMailWhy is connectTypedWhy for a mailbox.
func connectMailWhy(p managed.ConnectPage, name string) string {
	f := p.Form
	// Where the broker doesn't say which of the two it was about, the person looks at both.
	hosts := []string{f.Config["imap_host"], f.Config["smtp_host"]}
	switch f.Part {
	case "reading":
		hosts = hosts[:1]
	case "sending":
		hosts = hosts[1:]
	}
	host := strings.Join(slices.Compact(slices.DeleteFunc(hosts, func(s string) bool { return s == "" })), " or ")
	if host == "" {
		host = "your mail provider"
	}
	app := ""
	if f.Provider != nil && f.Provider.AppPassword {
		app = " " + connectMailName(f) + " may want an app password instead of your usual one."
	}
	if f.Provider != nil && f.Provider.IMAPMustBeEnabled {
		app += " Check too that access by IMAP is turned on in your mailbox's settings."
	}
	refused := "Check the login, and that you copied or typed all of the password, with no blank before or after it." + app
	if f.Part == "sending" {
		refused = "Reading worked. " + connectOneLogin + " If yours has one, you can leave the server for sending empty and connect the mailbox without sending."
	}
	// What to do about the servers, or where the person can't choose them, later.
	gone, odd := "Check the server's name and its port. It has to answer over the internet.", "Check the server's name, its port and the encryption, and try again."
	badCert := "Check the server's name and the encryption, or ask your provider about its certificate."
	if f.Fixed {
		gone, odd, badCert = "Please type the password again in a few minutes.", "Please try again in a few minutes.", "Please try again later, or ask your provider about its certificate."
	}
	closed := name + " can't connect mailboxes on " + host + ". Check the server's name, or ask " + name + "'s support to allow this server."
	if other := connectMailPorts(f.Config); other != "" {
		closed = "kelso connects mailboxes only on the usual ports: 993 or 143 for reading, and 465 or 587 for sending. Check the port, or ask " + name + "'s support to allow " + other + "."
	}
	field := map[string]string{"reading": " for reading", "sending": " for sending"}[f.Part]
	return map[string]string{
		"address_invalid":          "That isn't a mail address. Type all of it, such as name@example.com.",
		"login_invalid":            "That isn't a mail address or login name. Type one of them here; a password comes on the next page.",
		"sender_needed":            "Your login isn't a mail address, so kelso has to know which address your mail is sent from. Type it at the end, or leave the server for sending empty to connect the mailbox without sending.",
		"sender_invalid":           "The address to send from isn't a mail address. Type all of it, such as name@example.com.",
		"server_invalid":           "The server" + field + " isn't a server's name. Type only its name, such as mail.example.com, without a port.",
		"port_invalid":             "The port" + field + " isn't a port. Type a number up to 65535, or leave it empty for the usual one.",
		"servers_needed":           "kelso doesn't know the servers of this address. Please type them here.",
		"password_unavailable":     connectMicrosoft + " Nothing was sent. You can use another mailbox.",
		"credentials_rejected":     host + " doesn't accept this login and password. " + refused,
		"password_rejected":        host + " doesn't accept this password. " + refused,
		"name_rejected":            host + " doesn't know this login. Check your mail address. Some providers want a login name instead.",
		"access_denied":            host + " knows this login but doesn't let it in. Your provider has to allow access by IMAP and SMTP first.",
		"server_unreachable":       "kelso can't reach " + host + " right now. " + gone,
		"endpoint_unreachable":     "kelso can't find " + host + " on the internet. Check how you spelled it. Only a server that can be reached from the internet can be connected here.",
		"certificate_invalid":      "kelso can't make a safe connection to " + host + ", so the password wasn't sent to it. " + badCert,
		"probe_failed":             host + " gave no answer that kelso understands. " + odd,
		"submission_lost":          "The connection broke off while kelso asked " + host + ", so nobody knows whether the password works. Please type it again.",
		"destination_not_admitted": closed,
		"entry_ended":              "That took too long, so the password wasn't sent to " + host + ". Please type it again.",
		"seal_mismatch":            "kelso couldn't open the encrypted password, so it wasn't sent to " + host + ". Please type it again.",
		"input_invalid":            "A password can't have a line break. Please type it again.",
	}[f.Code]
}

// connectMailPorts names the servers with a port that only a host's list can open.
func connectMailPorts(config map[string]string) string {
	var out []string
	for _, x := range [][2]string{{"imap", "imap"}, {"smtp", "submission"}} {
		port := config[x[0]+"_port"]
		if n, err := strconv.ParseUint(port, 10, 16); err == nil && !brokerlocal.UsualMailPort(x[1], uint16(n)) {
			out = append(out, config[x[0]+"_host"]+" with port "+port)
		}
	}
	return strings.Join(out, " and ")
}

// connectMailAccount is connectAccount for a mailbox.
func connectMailAccount(p managed.ConnectPage, out connectPage, name string) connectPage {
	out.Title = "Is this the right mailbox?"
	out.Text = []string{"Your mail provider accepted the password. Go back to " + name + " to finish connecting this mailbox."}
	out.Facts = append(connectMailFacts(p), connectFact{"The password's rights", p.Form.Way.Form.Rights})
	return out
}
