package manifest

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// Fence templates (09 Manifest, 06 What is broker-local). A template is an absolute https URL without query or
// fragment, e.g. "https://api.github.com/" or "https://{config.host}/rest/". "{config.<name>}" placeholders name a
// declared ConfigField and are filled from the connection's config when the connection is created; the result is
// the resolved fence of the connection record. A template ending in "/" is a prefix at that boundary, any other
// template is an exact URL (the OAuth token endpoint).

// ErrFence is wrapped by fence template and config errors.
var ErrFence = errors.New("manifest: fence")

var placeholderRE = regexp.MustCompile(`\{config\.([a-z][a-z0-9_]*)\}`)

// configValueRE bounds every config value before it is placed into a URL, whatever the field's own pattern says.
var configValueRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,252}$`)

// templatePlaceholders returns the config names a template uses, and whether one is in the authority.
func templatePlaceholders(tpl string) (names []string, inAuthority bool, err error) {
	stripped := placeholderRE.ReplaceAllString(tpl, "")
	if strings.ContainsAny(stripped, "{}") {
		return nil, false, fmt.Errorf("%w: only {config.<name>} placeholders are allowed", ErrFence)
	}
	if scheme, rest, ok := mailTemplate(tpl); ok { // ADR-0060: scheme://host:port, no path
		if strings.ContainsAny(placeholderRE.ReplaceAllString(rest, "x"), "/?#@") {
			return nil, false, fmt.Errorf("%w: a %s template is scheme://host:port only", ErrFence, scheme)
		}
		for _, m := range placeholderRE.FindAllStringSubmatch(rest, -1) {
			names = append(names, m[1])
			inAuthority = true
		}
		return names, inAuthority, nil
	}
	rest, ok := strings.CutPrefix(tpl, "https://")
	if !ok {
		return nil, false, fmt.Errorf("%w: template must start with https://, imap:// or submission://", ErrFence)
	}
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return nil, false, fmt.Errorf("%w: template needs a path", ErrFence)
	}
	for _, m := range placeholderRE.FindAllStringSubmatchIndex(rest, -1) {
		names = append(names, rest[m[2]:m[3]])
		if m[0] < slash {
			inAuthority = true
		}
	}
	return names, inAuthority, nil
}

// fillTemplate substitutes placeholders and parses the result into a fence entry.
func fillTemplate(tpl string, value func(name string) (string, error)) (brokerlocal.FenceEntry, error) {
	var ferr error
	filled := placeholderRE.ReplaceAllStringFunc(tpl, func(ph string) string {
		v, err := value(placeholderRE.FindStringSubmatch(ph)[1])
		if err != nil && ferr == nil {
			ferr = err
		}
		return v
	})
	if ferr != nil {
		return brokerlocal.FenceEntry{}, ferr
	}
	if _, _, ok := mailTemplate(tpl); ok {
		return mailEntry(filled)
	}
	t, err := netguard.ParseURL(filled)
	if err != nil {
		return brokerlocal.FenceEntry{}, fmt.Errorf("%w: %w", ErrFence, err)
	}
	if t.RawQuery != "" {
		return brokerlocal.FenceEntry{}, fmt.Errorf("%w: template must not have a query", ErrFence)
	}
	return brokerlocal.FenceEntryOf(t), nil
}

// CheckFenceTemplate validates a template's shape against the declared config fields, without config values.
func CheckFenceTemplate(tpl string, fields []ConfigField) error {
	names, _, err := templatePlaceholders(tpl)
	if err != nil {
		return err
	}
	for _, n := range names {
		if !slices.ContainsFunc(fields, func(f ConfigField) bool { return f.Name == n }) {
			return fmt.Errorf("%w: placeholder {config.%s} names no config field", ErrFence, n)
		}
	}
	_, err = fillTemplate(tpl, func(n string) (string, error) {
		if _, _, mail := mailTemplate(tpl); mail && strings.HasSuffix(tpl, ":{config."+n+"}") {
			return "1", nil // a mail entry's port
		}
		return "x", nil
	})
	return err
}

// CheckConfig validates config values against the manifest's config fields: every key is declared, every value
// matches the field's pattern (anchored), and a value a fence template uses the URL-safe value grammar; any other
// value is printable text of at most MaxFreeConfigBytes (ADR-0060: sender addresses, a pin, a folder limit). Values
// never appear in errors.
func CheckConfig(m Manifest, config map[string]string) error {
	used := fenceConfig(m)
	for k, v := range config {
		i := slices.IndexFunc(m.Config, func(f ConfigField) bool { return f.Name == k })
		if i < 0 {
			return fmt.Errorf("%w: config %q is not declared", ErrFence, k)
		}
		if slices.Contains(used, k) {
			if !configValueRE.MatchString(v) {
				return fmt.Errorf("%w: config %q has characters a URL can't carry plainly", ErrFence, k)
			}
		} else if !freeConfigValue(v) {
			return fmt.Errorf("%w: config %q is not printable text of at most %d bytes", ErrFence, k, MaxFreeConfigBytes)
		}
		if p := m.Config[i].Pattern; p != "" {
			re, err := regexp.Compile(`^(?:` + p + `)$`)
			if err != nil {
				return fmt.Errorf("%w: config field %q has an invalid pattern", ErrFence, k)
			}
			if !re.MatchString(v) {
				return fmt.Errorf("%w: config %q doesn't match its pattern", ErrFence, k)
			}
		}
	}
	return nil
}

// ResolveFence fills the manifest's fence templates with a connection's config (06 Derived fields): the fence of
// the connection record, per slot. Duplicate entries are dropped. A placeholder without a config value, an
// undeclared config key or a value that doesn't match its pattern is an error. Where the connection states that its one
// client serves the MCP servers too (MCP.OneClient), the default slot reaches them as well, each at its exact URL.
func ResolveFence(m Manifest, config map[string]string) (map[string][]brokerlocal.FenceEntry, error) {
	if err := CheckConfig(m, config); err != nil {
		return nil, err
	}
	if len(m.Fence) == 0 {
		return nil, fmt.Errorf("%w: manifest has no fence", ErrFence)
	}
	out := make(map[string][]brokerlocal.FenceEntry, len(m.Fence))
	for slot, tpls := range m.Fence {
		if len(tpls) == 0 {
			return nil, fmt.Errorf("%w: slot %q has no entries", ErrFence, slot)
		}

		for _, tpl := range tpls {
			if err := CheckFenceTemplate(tpl, m.Config); err != nil {
				return nil, err
			}
			skip := false
			e, err := fillTemplate(tpl, func(name string) (string, error) {
				v, ok := ConfigValue(m, config, name)
				if !ok {
					if f, declared := m.ConfigField(name); declared && f.Optional {
						skip = true // ADR-0060: an entry of an optional field without a value is left out
						return "x", nil
					}
					return "", fmt.Errorf("%w: config %q is required by the fence", ErrFence, name)
				}
				return v, nil
			})
			if skip {
				continue
			}
			if err != nil {
				return nil, err
			}
			if !slices.ContainsFunc(out[slot], func(x brokerlocal.FenceEntry) bool {
				return brokerlocal.EntryCovers(x, e) && brokerlocal.EntryCovers(e, x)
			}) {
				out[slot] = append(out[slot], e)
			}
		}
	}
	for i := range m.MCP {
		if !m.MCP[i].OneClientFor(config) {
			continue
		}
		t, err := netguard.ParseURL(m.MCP[i].URL)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrFence, err)
		}
		if !brokerlocal.InFence(out[brokerlocal.SlotDefault], t) {
			out[brokerlocal.SlotDefault] = append(out[brokerlocal.SlotDefault], brokerlocal.FenceEntryOf(t))
		}
	}
	return out, nil
}

// TakesConfig reports whether the manifest's fence takes config. Over the tunnel, such connections are created
// only on well-known hosts (WellKnownConfig) or with an owner confirmation; otherwise only by the broker's local
// operator (06 Who can change it, 26 Owner-confirmed connections, fence_requires_local).
func TakesConfig(m Manifest) bool {
	for _, tpls := range m.Fence {
		for _, tpl := range tpls {
			if placeholderRE.MatchString(tpl) {
				return true
			}
		}
	}
	return false
}

// hostLabelRE is one lower-case DNS label.
var hostLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// CheckWellKnownPattern validates a well-known host pattern (26 Well-known hosts): a lower-case host name of at
// least two labels, or "*." followed by one, where "*" stands for exactly one label.
func CheckWellKnownPattern(p string) error {
	host, _ := strings.CutPrefix(p, "*.")
	labels := strings.Split(host, ".")
	if len(labels) < 2 || len(p) > 253 {
		return fmt.Errorf("%w: well-known pattern %q needs a host of at least two labels", ErrFence, p)
	}
	for _, lb := range labels {
		if !hostLabelRE.MatchString(lb) {
			return fmt.Errorf("%w: well-known pattern %q is not a lower-case host name, optionally after \"*.\"", ErrFence, p)
		}
	}
	return nil
}

// MatchWellKnown reports whether host matches a well-known pattern: equal, or for "*.<suffix>" exactly one label
// followed by ".<suffix>". Hosts are compared as given (config values are lower case by their pattern).
func MatchWellKnown(pattern, host string) bool {
	suffix, wild := strings.CutPrefix(pattern, "*.")
	if !wild {
		return host == pattern
	}
	label, ok := strings.CutSuffix(host, "."+suffix)
	return ok && hostLabelRE.MatchString(label)
}

// fenceHostConfig returns the config fields some fence template uses in its authority (the host), sorted.
func fenceHostConfig(m Manifest) []string {
	var out []string
	for _, tpls := range m.Fence {
		for _, tpl := range tpls {
			rest, ok := strings.CutPrefix(tpl, "https://")
			if _, mrest, mail := mailTemplate(tpl); mail {
				rest, ok = mrest, true
			}
			if !ok {
				continue
			}
			authority, _, _ := strings.Cut(rest, "/")
			for _, mm := range placeholderRE.FindAllStringSubmatch(authority, -1) {
				out = append(out, mm[1])
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// fenceConfig returns every config field some fence template uses, sorted.
func fenceConfig(m Manifest) []string {
	var out []string
	for _, tpls := range m.Fence {
		for _, tpl := range tpls {
			for _, mm := range placeholderRE.FindAllStringSubmatch(tpl, -1) {
				out = append(out, mm[1])
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// WellKnownConfig reports whether a connection with this config may be created over the tunnel without an owner
// confirmation (26 Well-known hosts): the config is valid for the manifest, and every config field the fence uses
// declares well-known patterns and its value matches one of them. A manifest whose fence takes no config is not
// asked about (TakesConfig); for it, the answer is false.
func WellKnownConfig(m Manifest, config map[string]string) bool {
	used := fenceConfig(m)
	if len(used) == 0 || CheckConfig(m, config) != nil {
		return false
	}
	for _, name := range used {
		i := slices.IndexFunc(m.Config, func(f ConfigField) bool { return f.Name == name })
		v, ok := config[name]
		if i < 0 || !ok || !slices.ContainsFunc(m.Config[i].WellKnown, func(p string) bool { return MatchWellKnown(p, v) }) {
			return false
		}
	}
	return true
}

// ConfigHosts returns the private-allowed hosts of a stored connection record: the hosts whose fence template took
// its host from config (self-hosted services the local operator named), and only those still present in the
// record's fence. These are the only hosts netguard.Dialer.AllowPrivate should list (06 Outbound: private
// addresses only when the fence names the private host). Computed from the verified record, never from a
// proposal's raw config. Sorted, without duplicates.
func ConfigHosts(m Manifest, rec brokerlocal.ConnectionRecord) ([]string, error) {
	if _, err := ResolveFence(m, rec.Config); err != nil {
		return nil, err
	}
	inRecord := map[string]bool{}
	for _, entries := range rec.Fence {
		for _, e := range entries {
			inRecord[e.Host] = true
		}
	}
	var hosts []string
	for _, tpls := range m.Fence {
		for _, tpl := range tpls {
			_, inAuthority, err := templatePlaceholders(tpl)
			if err != nil || !inAuthority {
				continue
			}
			e, err := fillTemplate(tpl, func(name string) (string, error) {
				v, _ := ConfigValue(m, rec.Config, name)
				return v, nil
			})
			if err == nil && inRecord[e.Host] {
				hosts = append(hosts, e.Host)
			}
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts), nil
}

// RecordNarrowing decides whether a NARROW proposal next narrows the stored record prev for a connection of
// manifest m (06 Object formats). It is brokerlocal.IsNarrowingDerived with the manifest's fence derivation, plus:
// the set of private-allowed hosts (ConfigHosts) must not grow ("config"). The broker uses this, not
// brokerlocal.IsNarrowing, whenever a manifest is at hand.
func RecordNarrowing(m Manifest, prev, next brokerlocal.ConnectionRecord) (bool, string) {
	ok, field := brokerlocal.IsNarrowingDerived(prev, next, func(c map[string]string) (map[string][]brokerlocal.FenceEntry, error) {
		return ResolveFence(m, c)
	})
	if !ok {
		return false, field
	}
	// A config value no fence template uses still shapes what the connection reaches (ADR-0060: the sender
	// addresses, the folder limit, the TLS pin): any change of one is a widening, never a narrowing.
	used := fenceConfig(m)
	for _, f := range m.Config {
		if !slices.Contains(used, f.Name) && prev.Config[f.Name] != next.Config[f.Name] {
			return false, "config"
		}
	}
	before, err1 := ConfigHosts(m, prev)
	after, err2 := ConfigHosts(m, next)
	if err1 != nil || err2 != nil {
		return false, "config"
	}
	for _, h := range after {
		if !slices.Contains(before, h) {
			return false, "config"
		}
	}
	return true, ""
}

// Slots returns the credential slots of a connection of this connector (06 Derived fields): the fence slots, plus
// brokerlocal.SlotApp when an auth variant is OAuth 2 (the app's client id and secret), and brokerlocal.SlotMCPApp when
// the MCP servers' sign-in has a client of its own. Sorted.
func Slots(m Manifest) []string {
	var out []string
	for slot := range m.Fence {
		out = append(out, slot)
	}
	for _, v := range m.Auth.Variants {
		if v.Kind == AuthOAuth2 {
			out = append(out, brokerlocal.SlotApp)
			break
		}
	}
	if s := m.MCPSignInServer(); s != nil && s.Client == MCPClientOwn {
		out = append(out, brokerlocal.SlotMCPApp)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// UsedSlots is Slots without those that a connection with config has no use for: with one client for everything
// (MCP.OneClient), the MCP servers' own sign-in and its client.
func UsedSlots(m Manifest, config map[string]string) []string {
	slots := Slots(m)
	if s := m.MCPSignInServer(); s != nil && s.OneClientFor(config) {
		slots = slices.DeleteFunc(slots, func(x string) bool { return x == MCPSignIn || x == brokerlocal.SlotMCPApp })
	}
	return slots
}

// SocketSlot returns the socket-mode stream whose own credential slot (not the default one) is slot (23 Near real
// time: Slack's app-level token in the stream slot). Such a token belongs to the service app, not to an account: no
// identity probe runs with it, so it binds no account pin.
func SocketSlot(m Manifest, slot string) (Stream, bool) {
	if slot == "" || slot == brokerlocal.SlotDefault {
		return Stream{}, false
	}
	for _, st := range m.Streams {
		if st.Slot == slot && st.Mechanism == StreamSocketMode && st.Connect != nil && st.Connect.URLPointer != "" {
			return st, true
		}
	}
	return Stream{}, false
}

// PinChecked reports whether a credential in slot is probed against the connection's account pin: the connector
// declares an identity probe, and the slot is neither the OAuth app's nor a socket-mode stream's own (27 Modes,
// ADR-0039: a local broker re-authorises only such a slot over the tunnel).
func PinChecked(m Manifest, slot string) bool {
	if slot == "" {
		slot = brokerlocal.SlotDefault
	}
	if brokerlocal.IsAppSlot(slot) || m.Account == nil {
		return false
	}
	_, socket := SocketSlot(m, slot)
	// An MCP server's own slot (its sign-in, or a token only it takes) binds no account pin: the service's API, whose
	// identity probe checks the pin, doesn't take that credential.
	return !socket && m.MCPTokenSlot() != slot
}
