package taint

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/inject"
	"viakelso.com/kelso/screen/trust"
)

// Settings is the compiled meaning of the policy document's trust and modes sections (10 Source trust, Modes): who
// is a trusted author per connector or connection, and each connection's screening mode, per scope, with its taint
// switch. The policy package parses the sections and contentcfg hands them to Compile; the zero value (and nil) is what
// a workspace without them gets: nobody is trusted, every connection is in audit mode with taint on.
type Settings struct {
	connectors  map[string]*trust.Matcher // key: connectorKey
	connections map[string]*trust.Matcher
	hosts       map[string][]string // trusted mail domains per connector or connection key, for exfil URLs
	def         inject.Mode
	modes       map[string]compiledMode
}

type compiledMode struct {
	mode   inject.Mode
	scopes []scopeMode
	taint  bool
}

type scopeMode struct {
	partition string
	glob      string
	mode      inject.Mode
}

// Compile validates and compiles the trust and modes sections. Connection keys are connection ids or labels, as
// in the rest of the policy document.
func Compile(t policy.Trust, m policy.Modes) (*Settings, error) {
	s := &Settings{connectors: map[string]*trust.Matcher{}, connections: map[string]*trust.Matcher{},
		hosts: map[string][]string{}, modes: map[string]compiledMode{}}
	for name, all := range t.Connectors {
		for shared, spec := range map[bool]policy.TrustSpec{false: all, true: all.OnShared()} {
			mt, err := trust.Compile(trustSpec(spec))
			if err != nil {
				return nil, fmt.Errorf("trust.connectors.%s: %w", name, err)
			}
			k := connectorKey(screen.Connection{Connector: name, Shared: shared})
			s.connectors[k] = mt
			s.hosts["connector:"+k] = append([]string(nil), spec.Domains...)
		}
	}
	for name, spec := range t.Connections {
		mt, err := trust.Compile(trustSpec(spec))
		if err != nil {
			return nil, fmt.Errorf("trust.connections.%s: %w", name, err)
		}
		s.connections[name] = mt
		s.hosts["connection:"+name] = append([]string(nil), spec.Domains...)
	}
	def, err := mode(m.Default)
	if err != nil {
		return nil, fmt.Errorf("modes.default: %w", err)
	}
	s.def = def
	for name, spec := range m.Connections {
		cm := compiledMode{taint: spec.Taint == nil || *spec.Taint}
		if cm.mode, err = mode(spec.Mode); err != nil {
			return nil, fmt.Errorf("modes.connections.%s.mode: %w", name, err)
		}
		if cm.mode == "" {
			cm.mode = s.def
		}
		keys := make([]string, 0, len(spec.Scopes))
		for k := range spec.Scopes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			part, glob, ok := strings.Cut(k, ":")
			if !ok || part == "" || glob == "" || len(k) > 256 {
				return nil, fmt.Errorf("modes.connections.%s.scopes: %q is not <partition>:<glob>", name, k)
			}
			sm, err := mode(spec.Scopes[k])
			if err != nil || sm == "" {
				return nil, fmt.Errorf("modes.connections.%s.scopes.%s: bad mode", name, k)
			}
			cm.scopes = append(cm.scopes, scopeMode{partition: part, glob: glob, mode: sm})
		}
		s.modes[name] = cm
	}
	return s, nil
}

// connectorKey keys a connector's trust, which may reach further on its shared connections (policy.TrustSpec.Shared).
func connectorKey(con screen.Connection) string {
	if con.Shared {
		return "shared:" + con.Connector
	}
	return con.Connector
}

func trustSpec(t policy.TrustSpec) trust.Spec {
	return trust.Spec{Domains: t.Domains, Authors: t.Authors, Orgs: t.Orgs, Collaborators: t.Collaborators,
		OwnChats: t.OwnChats}
}

func mode(m policy.Mode) (inject.Mode, error) {
	switch m {
	case "":
		return "", nil
	case policy.ModeAudit, policy.ModeEnforce, policy.ModePermissive:
		return inject.Mode(m), nil
	}
	return "", fmt.Errorf("unknown mode %q", m)
}

// restrictiveness orders modes for scope resolution: when several scopes match, the most restrictive wins.
func restrictiveness(m inject.Mode) int {
	switch m {
	case inject.ModeEnforce:
		return 2
	case inject.ModeAudit:
		return 1
	}
	return 0
}

// Mode returns a connection's mode for one call or event: a matching scope's (the most restrictive when several
// match), else the connection's, else modes.default, else audit (10 Modes: new connections start in audit).
// screen.Connection.Mode is not read: the default filter connection says enforce for its data rules, which is not a
// decision about injection screening.
func (s *Settings) Mode(con screen.Connection) inject.Mode {
	if s != nil {
		if cm, ok := s.modeSpec(con); ok {
			best, found := inject.Mode(""), false
			for _, sc := range cm.scopes {
				for _, v := range partitionValues(con.Partition, sc.partition) {
					if trust.Glob(strings.ToLower(sc.glob), strings.ToLower(v)) &&
						(!found || restrictiveness(sc.mode) > restrictiveness(best)) {
						best, found = sc.mode, true
					}
				}
			}
			if found {
				return best
			}
			return cm.mode
		}
	}
	if s != nil && s.def != "" {
		return s.def
	}
	return inject.ModeAudit
}

// TaintOn reports whether reads on a connection taint sessions (modes.connections.<c>.taint; default on).
func (s *Settings) TaintOn(con screen.Connection) bool {
	if s == nil {
		return true
	}
	if cm, ok := s.modeSpec(con); ok {
		return cm.taint
	}
	return true
}

// connectionNames are the names by which a trust section or a mode may refer to con, the one that decides first.
func connectionNames(con screen.Connection) []string {
	return slices.DeleteFunc([]string{con.ID, con.Label}, func(n string) bool { return n == "" })
}

// Trust returns the trust matcher of a connection: its own section, else its connector's, else nil (nobody).
func (s *Settings) Trust(con screen.Connection) *trust.Matcher {
	if s == nil {
		return nil
	}
	for _, k := range connectionNames(con) {
		if m, ok := s.connections[k]; ok {
			return m
		}
	}
	return s.connectors[connectorKey(con)]
}

// KnownHosts returns the trusted mail domains of a connection's trust section: URLs to them are never
// exfiltration-shaped.
func (s *Settings) KnownHosts(con screen.Connection) []string {
	if s == nil {
		return nil
	}
	for _, k := range connectionNames(con) {
		if h, ok := s.hosts["connection:"+k]; ok {
			return h
		}
	}
	return s.hosts["connector:"+connectorKey(con)]
}

func (s *Settings) modeSpec(con screen.Connection) (compiledMode, bool) {
	for _, k := range connectionNames(con) {
		if cm, ok := s.modes[k]; ok {
			return cm, true
		}
	}
	return compiledMode{}, false
}

// partitionValues returns the partition's value of a call; a comma-separated value (labels) gives several.
func partitionValues(p map[string]string, name string) []string {
	v, ok := p[name]
	if !ok || v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// SettingsSource returns a workspace's compiled settings. contentcfg provides the one that reads the active policy
// document; Static serves fixed settings (tests, and workspaces without the sections). An error fails the screening
// closed: nobody trusted, enforce mode.
type SettingsSource interface {
	Settings(ctx context.Context, wsp core.WorkspaceID) (*Settings, error)
}

// Static is a SettingsSource with the same settings for every workspace; a nil *Settings is the default.
type Static struct{ S *Settings }

// Settings implements SettingsSource.
func (s Static) Settings(context.Context, core.WorkspaceID) (*Settings, error) { return s.S, nil }
