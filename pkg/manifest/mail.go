package manifest

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/netguard"
)

// Mail connectors (ADR-0060; 32 The broker's mail transport). A mail manifest's routes are verbs of pkg/mailwire
// (Route.Verb), its fence holds imap:// and submission:// entries filled from config, and its identity probe is the
// mail authentication (Probe.Mail). Lint keeps the two worlds apart: a manifest's routes are all verbs or all HTTP.

// MaxFreeConfigBytes bounds a config value no fence template uses.
const MaxFreeConfigBytes = 1024

// mailTemplate splits a mail fence template into its scheme and the rest after "://".
func mailTemplate(tpl string) (scheme, rest string, ok bool) {
	for _, s := range []string{brokerlocal.SchemeIMAP, brokerlocal.SchemeSubmission} {
		if r, found := strings.CutPrefix(tpl, s+"://"); found {
			return s, r, true
		}
	}
	return "", "", false
}

// mailEntry parses a filled mail fence template: scheme://host:port, the host lower case and valid, the port
// explicit.
func mailEntry(filled string) (brokerlocal.FenceEntry, error) {
	scheme, rest, _ := mailTemplate(filled)
	host, port, err := net.SplitHostPort(rest)
	if err != nil {
		return brokerlocal.FenceEntry{}, fmt.Errorf("%w: a %s entry is host:port", ErrFence, scheme)
	}
	h, err := netguard.CheckHost(strings.ToLower(host))
	if err != nil {
		return brokerlocal.FenceEntry{}, fmt.Errorf("%w: %w", ErrFence, err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return brokerlocal.FenceEntry{}, fmt.Errorf("%w: a %s entry needs a port in 1..65535", ErrFence, scheme)
	}
	p := uint16(n)
	e := brokerlocal.FenceEntry{Scheme: scheme, Host: h, Port: &p}
	return e, brokerlocal.ValidateMailFenceEntry(e)
}

// freeConfigValue reports whether v is a valid config value no fence template uses: printable UTF-8 of 1 to
// MaxFreeConfigBytes bytes, without control characters.
func freeConfigValue(v string) bool {
	if v == "" || len(v) > MaxFreeConfigBytes || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

// ConfigField returns the manifest's config field name.
func (m Manifest) ConfigField(name string) (ConfigField, bool) {
	i := slices.IndexFunc(m.Config, func(f ConfigField) bool { return f.Name == name })
	if i < 0 {
		return ConfigField{}, false
	}
	return m.Config[i], true
}

// ConfigValue returns a connection's value of a config field: its own, else the field's default.
func ConfigValue(m Manifest, config map[string]string, name string) (string, bool) {
	if v, ok := config[name]; ok && v != "" {
		return v, true
	}
	if f, ok := m.ConfigField(name); ok && f.Default != "" {
		return f.Default, true
	}
	return "", false
}

// IsMail reports whether the manifest is a mail manifest: its routes are verbs.
func (m Manifest) IsMail() bool {
	for _, op := range m.Ops {
		for _, rt := range op.Routes {
			if rt.Verb != "" {
				return true
			}
		}
	}
	return false
}

// OpVerb reports whether op declares verb as one of its routes, and the route.
func OpVerb(op Op, verb string) (Route, bool) {
	for _, rt := range op.Routes {
		if rt.Verb != "" && rt.Verb == verb {
			return rt, true
		}
	}
	return Route{}, false
}

// MailWrites is the number of verbs a mail write op declares, each counted once: an approved run sends each of
// them at most once (one imap.list for every special folder it needs, one submission, one append, one expunge), so a
// held call's statement allows one grant per verb (06 Approval statement: n is the number of requests the op
// declares). Zero for a read op and for any op without verb routes.
func MailWrites(op Op) int {
	if op.Kind != KindWrite {
		return 0
	}
	seen := map[string]bool{}
	for _, rt := range op.Routes {
		if rt.Verb != "" {
			seen[rt.Verb] = true
		}
	}
	return len(seen)
}

// MailEndpoint returns the fence entry of a mail connection's slot for a verb: the submission entry for smtp.submit,
// the IMAP entry for every other verb. A slot holds at most one of each (lint).
func MailEndpoint(rec brokerlocal.ConnectionRecord, slot, verb string) (brokerlocal.FenceEntry, bool) {
	want := brokerlocal.SchemeIMAP
	if mailwire.IsSMTP(verb) {
		want = brokerlocal.SchemeSubmission
	}
	for _, e := range rec.Fence[slot] {
		if e.Scheme == want && e.Port != nil {
			return e, true
		}
	}
	return brokerlocal.FenceEntry{}, false
}

// MailReceiptHost is the host a receipt v3 names for a mail file step on endpoint e (MailEndpoint): host:port,
// lower case. The broker signs it and the gateway lists it in the call entry's file object, so reconciliation can
// match the two (25 Audit and receipts).
func MailReceiptHost(e brokerlocal.FenceEntry) string {
	if e.Port == nil {
		return ""
	}
	return strings.ToLower(net.JoinHostPort(e.Host, strconv.Itoa(int(*e.Port))))
}

// checkVerbRoute checks a verb route of op for NewRouter: no method or path, a known verb, a read op declaring read
// verbs only, and an op declaring smtp.submit carrying outward.
func checkVerbRoute(op Op, rt Route) error {
	ref := OpRef(op)
	switch {
	case rt.Method != "" || rt.Path != "" || rt.ReadPost || rt.Base != "" || rt.Account != "" ||
		len(rt.Documents) > 0 || rt.Host != "" || rt.Query != "" || rt.DeleteBody:
		return fmt.Errorf("%w: op %q: a verb route has only a verb, a slot, a rate group and a file or upload mark", ErrInvalidRoutes, ref)
	case !mailwire.Known(rt.Verb) || mailwire.IsOwnerVerb(rt.Verb):
		// The owner verbs (the held mail view) are never an op's: only the gateway's owner view signs them.
		return fmt.Errorf("%w: op %q: unknown verb %q", ErrInvalidRoutes, ref, rt.Verb)
	case rt.File && (!mailwire.IsFilePart(rt.Verb) || !IsMailDownload(op)):
		return fmt.Errorf("%w: op %q: file: true marks the %s route of a mail download op only", ErrInvalidRoutes, ref, mailwire.VerbFetchPart)
	case rt.Upload && (!mailwire.HasBody(rt.Verb) || !IsUpload(op)):
		return fmt.Errorf("%w: op %q: upload: true marks the append or submit route of an upload op only", ErrInvalidRoutes, ref)
	case op.Kind == KindRead && !mailwire.IsRead(rt.Verb):
		return fmt.Errorf("%w: read op %q declares a write verb", ErrInvalidRoutes, ref)
	case rt.Verb == mailwire.VerbSubmit && !slices.Contains(op.Effects, EffectOutward):
		return fmt.Errorf("%w: op %q submits mail without the outward effect", ErrInvalidRoutes, ref)
	}
	return nil
}

// lintMail checks a mail manifest: every route is a verb route (checkVerbRoute), every fence entry is imap:// or
// submission:// with at most one of each per slot, the probe is the mail probe; and no HTTP manifest uses a verb,
// a mail fence entry or the mail probe.
func (l *linter) lintMail() {
	m := l.m
	mail := m.IsMail()
	for i, op := range m.Ops {
		for j, rt := range op.Routes {
			p := fmt.Sprintf("ops[%d].routes[%d]", i, j)
			switch {
			case mail && rt.Verb == "":
				l.add(p, "mail_route", "a mail manifest's routes are all verbs")
			case mail:
				if err := checkVerbRoute(op, rt); err != nil {
					l.add(p+".verb", "mail_route", "%v", err)
				}
			}
		}
	}
	for _, slot := range sortedKeys(m.Fence) {
		seen := map[string]bool{}
		for i, tpl := range m.Fence[slot] {
			p := fmt.Sprintf("fence.%s[%d]", slot, i)
			scheme, _, isMail := mailTemplate(tpl)
			switch {
			case mail && !isMail:
				l.add(p, "mail_fence", "a mail manifest's fence entries are imap:// or submission://")
			case !mail && isMail:
				l.add(p, "mail_fence", "only a mail manifest has imap:// or submission:// entries")
			case isMail && seen[scheme]:
				l.add(p, "mail_fence", "a slot has at most one %s entry", scheme)
			}
			seen[scheme] = true
		}
	}
	if m.Account != nil {
		switch pr := m.Account.Probe; {
		case mail && !pr.Mail:
			l.add("account.probe", "mail_probe", "a mail manifest's probe is the mail probe (mail: true)")
		case !mail && pr.Mail:
			l.add("account.probe", "mail_probe", "only a mail manifest has the mail probe")
		}
	}
	for i, v := range m.Auth.Variants {
		if mail && v.Kind != AuthPassword {
			l.add(fmt.Sprintf("auth.variants[%d].kind", i), "mail_auth", "a mail manifest's variants are password variants")
		}
	}
	if mail && (m.Raw != nil || m.GraphQL != nil || len(m.MCP) > 0 || len(m.Patterns) > 0) {
		l.add("ops", "mail_tiers", "a mail manifest has no raw, GraphQL or MCP tier (32 The mail connector)")
	}
	// Attachments (32 Attachments): a mail manifest's files section holds the size caps only; parts stream from
	// the IMAP server itself, with no file host, path credential or redirect.
	if f := m.Files; mail && f != nil && (len(f.Hosts) > 0 || f.Path != nil || f.MaxHops == nil || *f.MaxHops != 0) {
		l.add("files", "mail_tiers", "a mail manifest's files section has max_bytes, max_upload_bytes and max_hops: 0 only")
	}
}
