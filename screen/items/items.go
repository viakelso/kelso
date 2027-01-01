// Package items classifies whole items of an op output (10 Item classes). One-time codes are best handled as
// message classification, not span detection: the code may sit in the subject, the snippet, the body or a link. The
// auth_mail class removes the whole item (subject, snippet, body, links, attachments); the filter keeps only the
// fields the connector names (sender, date, labels).
//
// An item is auth_mail when its sender is on the connection's configured list, when its subject names a sign-in code
// or link ("Your temporary Notion login code", "Код для входа", "Login for Linear"), when it carries a sign-in link
// (a sign-in, reset or verification URL), or when any two of these signals hold: a no-reply style sender with
// security keywords in the subject, automation headers (List-Id, Auto-Submitted, X-Auto-Response-Suppress), a
// one-time code near keywords, a weaker auth link (a token under another name, an invite; an unsubscribe link is
// no signal; with a List-Id and no other automation header, the link and the header count as one). Recall comes first: a sign-in code that reaches an agent can't be taken back.
//
// A mail read without its headers (Mail.NoHeaders) may be an automated one: with a code or a reset subject it counts as one.
package items

import (
	"io"
	"mime"
	"net/mail"
	"regexp"
	"slices"
	"strings"

	"viakelso.com/kelso/screen/internal/literal"
)

// Version is the item classifier version, part of the screening block's pipeline string.
const Version = 2

// Signal is one reason an item may be auth mail.
type Signal string

// Signals.
const (
	SignalSenderList      Signal = "sender_list"
	SignalNoReplySecurity Signal = "noreply_security_subject"
	SignalAuthSubject     Signal = "auth_subject"
	SignalAutomated       Signal = "automated_headers"
	SignalCode            Signal = "code_near_keywords"
	SignalAuthLink        Signal = "auth_link"
	// SignalServiceReset is a password set or reset subject from a service's sender (no-reply, an identity
	// subdomain, or automation headers): such a mail carries a reset link, so it classifies on its own, from the
	// sender and subject a list or metadata read already has.
	SignalServiceReset Signal = "service_password_reset"
)

// Header is one mail header.
type Header struct{ Name, Value string }

// Mail is what the classifier needs from one item. HasOTP and HasAuthLink come from the detectors the filter ran
// over the item's subject and text fields; HasSignInLink says one of its auth links is a sign-in grade link
// (detectors.AuthLinkSignIn), which classifies the mail on its own.
type Mail struct {
	Sender        string // "Name <addr>" or a bare address
	Subject       string
	Headers       []Header
	NoHeaders     bool // the mail was read without its headers, so nothing is known of its automation
	HasOTP        bool
	HasAuthLink   bool
	HasSignInLink bool
}

// Result is the classification of one item.
type Result struct {
	AuthMail bool
	Signals  []Signal
	Score    float32
	What     string // "sign-in code", "sign-in link", "security mail": for the marker
	Domain   string // the sender's domain, lower-case; for the marker
	// Unsure says that the mail counts as auth mail only because its headers are unknown.
	Unsure bool
}

// ClassifyAuthMail classifies m. senders is the connection's configured auth-mail sender list (see SenderListed).
func ClassifyAuthMail(m Mail, senders []string) Result {
	r := classify(m, senders)
	if !m.NoHeaders || r.AuthMail {
		return r
	}
	// A weak link alone isn't enough: every newsletter and notification has one.
	if !m.HasOTP && !ResetSubject(m.Subject) {
		return r
	}
	m.Headers = []Header{{Name: "Auto-Submitted", Value: "auto-generated"}}
	r = classify(m, senders)
	r.Unsure = r.AuthMail
	return r
}

func classify(m Mail, senders []string) Result {
	addr := Address(m.Sender)
	r := Result{Domain: domainOf(addr)}
	if addr != "" && SenderListed(m.Sender, senders) {
		r.Signals = append(r.Signals, SignalSenderList)
	}
	if NoReply(addr) && SecuritySubject(m.Subject) {
		r.Signals = append(r.Signals, SignalNoReplySecurity)
	}
	authSubject := AuthSubject(m.Subject)
	if authSubject {
		r.Signals = append(r.Signals, SignalAuthSubject)
	}
	reset := ResetSubject(m.Subject) && (NoReply(addr) || IdentityDomain(r.Domain) || Automated(m.Headers))
	if reset {
		r.Signals = append(r.Signals, SignalServiceReset)
	}
	if Automated(m.Headers) {
		r.Signals = append(r.Signals, SignalAutomated)
	}
	if m.HasOTP {
		r.Signals = append(r.Signals, SignalCode)
	}
	if m.HasAuthLink || m.HasSignInLink {
		r.Signals = append(r.Signals, SignalAuthLink)
	}
	listed := len(r.Signals) > 0 && r.Signals[0] == SignalSenderList
	// A sign-in link is a strong signal, like a sign-in subject: a mail that carries a working sign-in, reset or
	// verification link is auth mail whatever its subject says ("Login for Linear"). A weaker auth link
	// (a token under some other name, an invite) stays one signal of two.
	strong := authSubject || m.HasSignInLink || reset
	// A weak auth link and a List-Id are one signal, not two: list mail (a LinkedIn digest, a GitHub notification)
	// carries a List-Id and a token in its links in every message, and neither says it is a sign-in mail.
	n := len(r.Signals)
	if m.HasAuthLink && !m.HasSignInLink && listOnly(m.Headers) {
		n--
	}
	r.AuthMail = listed || strong || n >= 2
	switch {
	case listed:
		r.Score = 1
	case strong && n == 1:
		r.Score = 0.9
	case n >= 3:
		r.Score = 0.95
	case n == 2:
		r.Score = 0.85
	case n == 1:
		r.Score = 0.4
	}
	switch {
	case m.HasOTP:
		r.What = "sign-in code"
	case m.HasAuthLink || m.HasSignInLink:
		r.What = "sign-in link"
	case authSubject && linkSubject.MatchString(m.Subject), reset:
		r.What = "sign-in link"
	case authSubject:
		r.What = "sign-in code"
	default:
		r.What = "security mail"
	}
	return r
}

// Address returns the lower-case address of a From value: a bare address ("a@b.c"), or exactly one RFC 5322
// mailbox ("Name <a@b.c>", `"Bank <x@y.z>" <a@b.c>`), parsed strictly. A display name never supplies the address:
// a quoted name that contains "<…>" is part of the name. Anything else (several addresses, groups, free text with
// an address somewhere in it) returns "", which callers treat as an unknown sender.
func Address(from string) string {
	from = strings.TrimSpace(from)
	if from == "" || len(from) > maxFromLen {
		return ""
	}
	if groupSyntax(from) {
		return ""
	}
	a, err := mailParser.Parse(from)
	if err != nil {
		return ""
	}
	addr := strings.ToLower(a.Address)
	at := strings.LastIndexByte(addr, '@')
	if at < 1 || at == len(addr)-1 || strings.ContainsAny(addr, " \t\r\n<>\"") {
		return ""
	}
	return addr
}

// groupSyntax reports a ":" or ";" outside quoted strings and angle brackets (an RFC 5322 group, which names no
// single sender).
func groupSyntax(s string) bool {
	quoted, esc, angle := false, false, false
	for _, r := range s {
		switch {
		case esc:
			esc = false
		case quoted && r == '\\':
			esc = true
		case r == '"':
			quoted = !quoted
		case quoted:
		case r == '<':
			angle = true
		case r == '>':
			angle = false
		case !angle && (r == ':' || r == ';'):
			return true
		}
	}
	return false
}

// maxFromLen bounds what Address parses.
const maxFromLen = 4096

// mailParser parses one mailbox. Encoded words in names in any charset are accepted; the name is never used.
var mailParser = &mail.AddressParser{WordDecoder: &mime.WordDecoder{CharsetReader: func(_ string, r io.Reader) (io.Reader, error) {
	return r, nil // the name is never used; any charset reads as its bytes
}}}

func domainOf(addr string) string {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 {
		return ""
	}
	return addr[i+1:]
}

func under(domain, root string) bool { return domain == root || strings.HasSuffix(domain, "."+root) }

// SenderListed reports whether the address of from is on list. An entry "a@b.c" matches that address; "@b.c" or
// "b.c" matches the domain and its subdomains. Matching ignores case and surrounding space.
func SenderListed(from string, list []string) bool {
	addr := Address(from)
	if addr == "" {
		return false
	}
	d := domainOf(addr)
	for _, e := range list {
		x := strings.ToLower(strings.TrimSpace(e))
		switch {
		case x == "":
		case strings.HasPrefix(x, "@"):
			if under(d, x[1:]) {
				return true
			}
		case strings.Contains(x, "@"):
			if x == addr {
				return true
			}
		default:
			if under(d, x) {
				return true
			}
		}
	}
	return false
}

var noReplyLocal = regexp.MustCompile(`^(?:no[-_.]?reply|do[-_.]?not[-_.]?reply|donotreply|security|account[-_.]?security|verify|verification|accounts?|auth|login|signin|sign[-_.]in|identity|id|alerts?|notifications?|notify|notifier|mailer)(?:[-_.+].*)?$`)

// NoReply reports a no-reply style or security sender address.
func NoReply(addr string) bool {
	i := strings.LastIndexByte(addr, '@')
	if i <= 0 {
		return false
	}
	return noReplyLocal.MatchString(addr[:i])
}

// Automated reports automation headers: Auto-Submitted other than "no", X-Auto-Response-Suppress, List-Id.
func Automated(hs []Header) bool {
	for _, h := range hs {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "auto-submitted":
			if v := strings.ToLower(strings.TrimSpace(h.Value)); v != "" && v != "no" {
				return true
			}
		case "x-auto-response-suppress", "list-id":
			if strings.TrimSpace(h.Value) != "" {
				return true
			}
		}
	}
	return false
}

// listOnly reports automation headers that are only a mailing list's: a List-Id, and no Auto-Submitted or
// X-Auto-Response-Suppress (Automated) that a sign-in mail's sender sets.
func listOnly(hs []Header) bool {
	list := false
	for _, h := range hs {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "list-id":
			list = list || strings.TrimSpace(h.Value) != ""
		default:
			if Automated([]Header{h}) {
				return false
			}
		}
	}
	return list
}

// securitySubject are subject patterns for codes, resets, two-factor and sign-in alerts (English, Russian, and the
// other languages of the OTP keywords). They don't match "Код ревью PR 1234" or "Перенос созвона на 1500".
var securitySubject = []*regexp.Regexp{
	regexp.MustCompile(`(?i)verification code|security code|confirmation code|login code|sign[- ]?in code|access code|one[- ]time (?:pass|code)|\botp\b|passcode|your code is|verify your|confirm your (?:email|account|sign[- ]?in)|sign[- ]?in to|log[- ]?in to|magic link`),
	regexp.MustCompile(`(?i)\b2fa\b|two[- ](?:factor|step)|multi[- ]factor|\bmfa\b|authenticat(?:or|ion) code`),
	regexp.MustCompile(`(?i)reset (?:your )?password|password reset|forgot (?:your )?password|change (?:your )?password|new (?:sign[- ]?in|login)|security alert|unusual (?:sign[- ]?in|activity)|suspicious (?:sign[- ]?in|activity)`),
	regexp.MustCompile(`(?i)код (?:подтверждения|для входа|доступа|авторизации|безопасности)|проверочный код|одноразов\S* (?:код|пароль)|ваш код|код из смс`),
	regexp.MustCompile(`(?i)двухфакторн|двухэтапн|сброс\S* пароля|восстановлени\S* (?:пароля|доступа)|смен\S* пароля|новый вход|вход в (?:аккаунт|личный кабинет)|подозрительн\S* (?:вход|активност)`),
	regexp.MustCompile(`(?i)(?:^|[^\p{L}])(?:code|код)\s*[:：]\s*\d{4,8}(?:$|\D)|(?:^|\D)\d{4,8}\s*(?:[—–-]\s*)?(?:ваш |is your |is the )?(?:[\p{L} ]{0,30} )?(?:code|код)(?:$|[^\p{L}])`),
	regexp.MustCompile(`(?i)bestätigungscode|sicherheitscode|anmeldecode|passwort zurücksetzen|anmeldung|code de (?:vérification|confirmation|sécurité)|réinitialis\S* (?:votre )?mot de passe|código de (?:verificación|seguridad|verificação|segurança)|restablecer (?:tu )?contraseña|redefinir (?:sua )?senha|codice di (?:verifica|sicurezza)|reimposta(?:re)? (?:la )?password|認証コード|验证码|인증번호`),
}

// SecuritySubject reports whether a subject is about codes, resets, two-factor or sign-in security.
func SecuritySubject(subject string) bool {
	for _, re := range securitySubject {
		if re.MatchString(subject) {
			return true
		}
	}
	return false
}

// authSubject are subjects that name a sign-in code or link (English, Russian, German, Spanish, Portuguese, French,
// Italian and CJK). One of them classifies an item on its own. They don't match a password reset or a sign-in
// alert from a person, "Code review tomorrow", "Promo code SAVE20" or "Anmeldung zum Workshop".
var authSubject = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:login|log[- ]in|sign[- ]?in|verification|verify|security|confirmation|access|authentication|auth|one[- ]time|2fa|two[- ](?:factor|step)|mfa|otp|temporary|device|approval)\s+(?:pass)?code\b|\bpasscode\b|\bone[- ]time pass(?:word|code)\b`),
	regexp.MustCompile(`(?i)\b(?:magic|sign[- ]?in|log[- ]?in|login) link\b|\bverify your (?:[\p{L}-]+ ){0,2}(?:device|email|e-mail|address|account|identity|login|sign[- ]?in)\b`),
	// An address or forwarding verification ("Gmail Forwarding Confirmation - Receive Mail from …", "Email address
	// verification", "Подтверждение пересылки писем"): its link proves the address or turns forwarding on.
	regexp.MustCompile(`(?i)\bforwarding (?:confirmation|verification)\b|\be-?mail address (?:confirmation|verification)\b|` +
		`\bconfirm your (?:new )?(?:e-?mail(?: address)?|forwarding)\b|` +
		// An account activation ("Activate your account", "Активация аккаунта"): its link proves the address as a
		// verification's does.
		`\bactivate your (?:[\p{L}-]+ ){0,2}account\b|\baccount activation\b|` +
		`активаци\S* (?:аккаунта|учётной записи|учетной записи|профиля)|активируйте (?:ваш |свой )?(?:аккаунт|учётную|учетную|профиль)|` +
		`подтверждени\S* (?:пересылки|адреса электронной почты)|(?:bestätigung|verifizierung) (?:der |ihrer )?(?:e-mail-adresse|weiterleitung)|` +
		`confirmation de (?:l'|l’)?adresse e-?mail|(?:confirmación|verificación) (?:del )?(?:reenvío|correo electrónico)`),
	regexp.MustCompile(`(?i)(?:^|\D)\d{4,8}\s*(?:[—–-]\s*)?(?:is your|ваш|est votre|es tu|es su|ist dein|ist ihr|è il tuo)(?:$|[^\p{L}])`),
	regexp.MustCompile(`(?i)код (?:подтверждения|для входа|входа|доступа|авторизации|безопасности|верификации)|проверочный код|одноразов\S* (?:код|пароль)|ссылк\S* для входа|вход по ссылке|код підтвердження`),
	regexp.MustCompile(`(?i)(?:bestätigungs|sicherheits|verifizierungs|verifikations|anmelde|einmal|zugangs|login-?|authentifizierungs)code|einmal-?passwort|anmelde-?link`),
	regexp.MustCompile(`(?i)código de (?:verificación|seguridad|confirmación|acceso|inicio de sesión|autenticación|un solo uso|verificação|segurança|confirmação|acesso|login)|enlace (?:de inicio de sesión|mágico|para iniciar sesión)|link de (?:acesso|login)`),
	regexp.MustCompile(`(?i)code (?:de vérification|de confirmation|de sécurité|d'accès|d’accès|de connexion|d'authentification|à usage unique)|lien (?:de connexion|magique)|codice di (?:verifica|sicurezza|accesso|conferma)|codice monouso`),
	regexp.MustCompile(`認証コード|確認コード|ワンタイムパスワード|验证码|驗證碼|인증번호|인증 코드`),
	// "Login for Linear", "Sign in to Acme Cloud": the whole subject is a sign-in phrase and a service's name
	// (capitalised words, at most three), so "Login for the new intern" or "Re: Login for Linear doesn't work"
	// don't match. Case matters here, so the pattern spells the cases it takes.
	regexp.MustCompile(`^\s*(?:(?:\[[^\]]{1,40}\]|Fwd?:|FW:)\s*)*(?:[Yy]our )?(?:[Ll]og[- ]?[Ii]n|LOGIN|LOG IN|[Ss]ign[- ]?[Ii]n|SIGN[- ]?IN)` +
		`(?: request| link)? (?:for|to|into|For|To) \p{Lu}[\p{L}\p{N}.&'-]*(?: \p{Lu}[\p{L}\p{N}.&'-]*){0,2}\s*[.!]?\s*$`),
}

// resetSubject is a subject about setting or resetting an account's password ("Set your new Atlassian password",
// "Reset your password", "Password reset", "Сброс пароля"). From a service's sender it classifies the mail: the
// mail carries a reset link, and a list or a metadata read has its sender and subject before any body is read.
//
// It is precise where a phrase is not a reset by itself, as no-reply mail also talks about passwords without
// carrying one: after "set", "set up", "change", "create", "choose", "recover" or "update", between the verb and
// "password" stand only "a", "your", "new", "account" and up to two capitalised names (a service's, "Wi-Fi"), and
// "password" ends the phrase (the subject's end, punctuation, or a word like "for", "to", "with", "now",
// "request"). So "Create a strong password: 5 tips", "Choose a password manager", "Change your password every 90
// days?" and "Password change confirmation" stay readable. A reset ("reset … password", "password reset", "forgot
// your password") is one whatever follows: "Password reset requested", "Reset your account password".
var resetSubject = regexp.MustCompile(`(?i)` +
	`\breset\s+(?:a\s+|your\s+)?(?:new\s+)?(?:[\p{L}\p{N}-]+\s+){0,2}password\b|\bpassword\s+reset\b|` +
	`\bforgot(?:ten)?\s+(?:your\s+)?password\b|(?:` +
	`\b(?:set(?:\s+up)?|change|create|choose|recover|update)\s+(?:a\s+|your\s+)?(?:new\s+)?(?:account\s+)?` +
	`(?:(?-i:\p{Lu})[\p{L}\p{N}-]*\s+){0,2}(?:account\s+)?password|` +
	`\bpassword\s+recovery|\bpassword\s+(?:change|setup)\s+(?:request|link)` +
	`)(?:\s*$|\s*[.!?:;,()|—–-]|\s+(?:for|on|at|to|in|of|with|using|via|by|within|before|below|request|link|code|` +
	`instructions|now|here|required)(?:$|[^\p{L}]))|` +
	`сброс\S* пароля|восстановлени\S* (?:пароля|доступа)|смен\S* пароля|нов(?:ый|ого) парол(?:ь|я)(?:$|[^\p{L}])|` +
	`passwort zurücksetzen|neues passwort|réinitialis\S* (?:votre )?mot de passe|restablecer (?:tu )?contraseña|` +
	`redefinir (?:sua )?senha|reimposta(?:re)? (?:la )?password`)

// ResetSubject reports whether a subject is about setting or resetting a password.
func ResetSubject(subject string) bool { return resetSubject.MatchString(subject) }

// identityLabels are the first labels of a service's sign-in subdomain (id.atlassian.com, accounts.google.com).
var identityLabels = []string{"id", "auth", "account", "accounts", "login", "signin", "sso", "identity", "security", "verify", "passport"}

// IdentityDomain reports a sender domain that is a service's sign-in subdomain: its first label is one of
// identityLabels and a registrable domain follows (id.atlassian.com, not id.com).
func IdentityDomain(domain string) bool {
	first, rest, ok := strings.Cut(domain, ".")
	return ok && strings.Contains(rest, ".") && slices.Contains(identityLabels, first)
}

// linkSubject marks an auth subject about a link rather than a code.
var linkSubject = regexp.MustCompile(`(?i)link|ссылк|lien|enlace|liga`)

// AuthSubject reports whether a subject names a sign-in code or link, which classifies the item as auth mail on its
// own.
func AuthSubject(subject string) bool {
	for _, re := range authSubject {
		if re.MatchString(subject) {
			return true
		}
	}
	return false
}

// signInPrompt is a sign-in call to action in a mail's text: "Click the button below to log in to Linear", "Use the
// link below to sign in". An HTML mail's button often links through a tracking redirect that names no auth action
// (".../ls/click?upn=…"), kept in the HTML part's links apart from its words, so neither the URL nor a label next
// to it gives the link away.
//
// The same holds for a call to confirm or cancel a request, a verification or an address through the mail's link
// ("please click the link below to confirm the request", "click this link to cancel this verification", "подтвердите
// запрос, нажав на ссылку ниже"): a provider's forwarding confirmation, an address verification. Such a link acts on
// the account (it turns forwarding on, it proves the address) as a sign-in link does. An account activation
// ("to activate your account, click here", "для активации учётной записи нажмите на кнопку") is such a call too, in
// either word order.
var signInPrompt = regexp.MustCompile(`(?i)\b(?:click|tap|press|use|follow|open|hit|select)\s+(?:on\s+)?(?:the\s+|this\s+)?` +
	`(?:button|link)(?:\s+(?:below|above|here))?\s+to\s+(?:securely\s+)?(?:log|sign)[- ]?in\b|` +
	`\bclick\s+here\s+to\s+(?:log|sign)[- ]?in\b|` +
	`\b(?:click|tap|press|use|follow|open|hit|select)\s+(?:on\s+)?(?:the\s+|this\s+)?(?:button|link)(?:\s+(?:below|above|here))?\s+` +
	`to\s+(?:(?:confirm|verify|activate)\s+(?:the\s+|this\s+|your\s+)?` + confirmObject + `|cancel\s+(?:the\s+|this\s+)?` + cancelObject + `)|` +
	`\bclick\s+here\s+to\s+(?:confirm|verify|activate)\s+(?:the\s+|this\s+|your\s+)?` + confirmObject + `|` +
	`\bto\s+(?:confirm|verify|activate)\s+(?:the\s+|this\s+|your\s+)?` + confirmObject + `[^.\n]{0,20}?,?\s+(?:click|tap|press|follow|use|open)\s+(?:here|(?:on\s+)?(?:the\s+|this\s+)?(?:button|link))|` +
	`(?:активир\S*|активаци\S*|подтвержд\S*|подтверд\S*)\s+(?:ваш\S*\s+|сво\S*\s+)?` + accountObjectRU + `[^.]{0,40}(?:нажмите|нажав|перейдите|перейдя)[^.]{0,30}(?:кнопк|ссылк)|` +
	`(?:нажмите|перейдите)[^.\n]{0,30}(?:кнопк|ссылк)[^.\n]{0,20}чтобы\s+войти|` +
	`(?:нажмите|нажав|перейдите|перейдя)[^.]{0,40}(?:кнопк|ссылк)[^.]{0,40}(?:подтверд\S*\s+` + confirmObjectRU + `|отмен\S*\s+` + cancelObjectRU + `)|` +
	`(?:подтверд\S*\s+` + confirmObjectRU + `|отмен\S*\s+` + cancelObjectRU + `)\S*,?\s+(?:нажав|перейдя)\s+(?:на|по)\s+(?:кнопк|ссылк)`)

// confirmObject and confirmObjectRU are what a confirmation link acts on: a request, a verification, an e-mail
// address, an account, a forwarding, a sign-in; cancelObject and cancelObjectRU what a cancel link of such a mail
// undoes: the verification or the forwarding. An order, a booking, a delivery address, a subscription or an
// approval at work is none of them. accountObjectRU is what a Russian activation or confirmation acts on: an account,
// a profile, an e-mail address.
const (
	confirmObject   = `(?:request|verification|e-?mail(?:\s+address)?|account|identity|forwarding|sign[- ]?in|login)\b`
	confirmObjectRU = `(?:запрос|адрес\S* электронн|электронн|пересылк|аккаунт|учётн|учетн|вход)`
	cancelObject    = `(?:verification|forwarding)\b`
	cancelObjectRU  = `(?:подтверждени|пересылк|проверк)`
	accountObjectRU = `(?:аккаунт|учётн|учетн|профил|адрес\S* электронн|электронн)`
)

// SignInPrompt reports whether text asks its reader to sign in through a button or link of the mail. With a URL in
// the item, it marks the item's link as a sign-in link (Mail.HasSignInLink).
func SignInPrompt(text string) bool { return signInPrompts.Match(text)[0] }

var signInPrompts = literal.NewPatterns(signInPrompt)
