package managed

import (
	"maps"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"viakelso.com/kelso/pkg/mailwire"
)

// MailProvider is what the pool's broker says of a provider of mailboxes (api/manifests/mail/providers.json): hints for the
// form, which admit no server.
type MailProvider struct {
	ID                string
	Domains           []string
	Config            map[string]string // servers, ports and TLS
	PasswordHelp      string            // how to make an app password
	AppPassword       bool
	NoPasswords       bool // it takes no password from a program any more
	SetupHelp         string
	IMAPMustBeEnabled bool
}

// Codes of the form for a mailbox, beside those of every form.
const (
	inputAddressInvalid  = "address_invalid"      // what was typed is no mail address
	inputLoginInvalid    = "login_invalid"        // or no login name
	inputPortInvalid     = "port_invalid"         // or no port
	inputServersNeeded   = "servers_needed"       // nobody knows the address's servers, so the person names them
	inputSenderInvalid   = "sender_invalid"       // what was typed as the address to send from is none
	inputSenderNeeded    = "sender_needed"        // the login is no address, so nobody knows which one to send from
	inputPasswordRefused = "password_unavailable" // the provider takes no passwords
)

// noPasswordsAt says that mail at a host is Microsoft's. Microsoft takes no password over IMAP any more, and no app password:
// https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/deprecation-of-basic-authentication-exchange-online
// for Microsoft 365, and the source of the providers' row microsoft-personal for the rest. An organisation's address doesn't show
// that its mail is there, so its server does.
func noPasswordsAt(host string) bool { return mailwire.Microsoft(host) }

const maxMailLogin = 320 // 64 before the @ and 255 behind it (RFC 5321)

// mailConfig is what the broker gets for the mailbox that was typed, or a code that says what the person does next, with what
// of it can stand in the form again. Only the address's domain is looked at, and only here: no other server learns it.
func mailConfig(typed map[string]string, providers []MailProvider) (config map[string]string, code, part string) {
	login := strings.TrimSpace(typed["login"])
	if _, servers := typed["imap_host"]; !servers {
		domain, ok := mailDomain(login)
		if !ok {
			return nil, inputAddressInvalid, ""
		}
		config = map[string]string{"login": login}
		i := slices.IndexFunc(providers, func(p MailProvider) bool { return slices.Contains(p.Domains, domain) })
		switch {
		case i >= 0 && providers[i].NoPasswords || noPasswordsAt(domain):
			return config, inputPasswordRefused, ""
		case i < 0:
			return config, inputServersNeeded, ""
		}
		maps.Copy(config, providers[i].Config)
		return config, "", ""
	}
	config = map[string]string{}
	wrong := func(c, p string) {
		if code == "" {
			code, part = c, p
		}
	}
	if login == "" || len(login) > maxMailLogin || strings.ContainsFunc(login, unicode.IsControl) || mailPasswordShape(login) {
		wrong(inputLoginInvalid, "")
	} else {
		config["login"] = login
	}
	server := func(kind, part, implicit, starttls string) {
		if kind == "smtp" && strings.TrimSpace(typed["smtp_host"]) == "" {
			return // an account that only reads
		}
		mode, port := "implicit", implicit
		if typed[kind+"_tls"] == "starttls" {
			mode, port = "starttls", starttls
		}
		config[kind+"_tls"] = mode
		if host, ok := connectHost(typed[kind+"_host"]); ok {
			config[kind+"_host"] = host
		} else {
			wrong(inputServerInvalid, part)
		}
		if s := strings.TrimSpace(typed[kind+"_port"]); s != "" {
			n, err := strconv.ParseUint(s, 10, 16)
			if err != nil || n == 0 {
				wrong(inputPortInvalid, part)
				return
			}
			port = strconv.FormatUint(n, 10)
		}
		config[kind+"_port"] = port
	}
	server("imap", "reading", "993", "143")
	server("smtp", "sending", "465", "587")
	domain, address := mailDomain(login)
	if from := strings.TrimSpace(typed["from"]); strings.TrimSpace(typed["smtp_host"]) != "" {
		switch _, ok := mailDomain(from); {
		case from == "" && !address && config["login"] != "":
			wrong(inputSenderNeeded, "sending")
		case from != "" && (!ok || mailwire.CheckAddress(from) != nil):
			wrong(inputSenderInvalid, "sending")
		case from != "" && !strings.EqualFold(from, login):
			config["from"] = from
		}
	}
	if noPasswordsAt(config["imap_host"]) || address && noPasswordsAt(domain) {
		wrong(inputPasswordRefused, "")
	}
	return config, code, part
}

var appPassword = regexp.MustCompile(`^[A-Za-z]{4}(-[A-Za-z]{4}){3}$`)

// mailPasswordShape says that a login looks like a password in the wrong field: no address but with blanks, or an app password in its
// four groups of four letters. Sixteen letters in one piece can be a name.
func mailPasswordShape(login string) bool {
	_, address := mailDomain(login)
	return !address && (strings.ContainsFunc(login, unicode.IsSpace) || appPassword.MatchString(login))
}

// mailDomain is the domain of a mail address in lower case.
func mailDomain(address string) (string, bool) {
	a, err := mail.ParseAddress(address)
	if err != nil || a.Name != "" || a.Address != address || len(address) > maxMailLogin {
		return "", false
	}
	domain := strings.ToLower(address[strings.LastIndex(address, "@")+1:])
	return domain, connectHostName.MatchString(domain)
}

// mailProviders are the hints that came with the pool's offer.
func mailProviders(offers []SignInOffer) []MailProvider {
	for _, o := range offers {
		if o.Connector == mailConnector {
			return o.MailProviders
		}
	}
	return nil
}

// mailProviderOf is the provider whose server a mailbox is read from: of the address's own domain, or of an organisation's.
func mailProviderOf(config map[string]string, providers []MailProvider) *MailProvider {
	for _, p := range providers {
		if host := p.Config["imap_host"]; host != "" && host == config["imap_host"] {
			return &p
		}
	}
	return nil
}

const mailConnector = "mail"
