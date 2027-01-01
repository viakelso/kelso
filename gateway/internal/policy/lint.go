package policy

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Lint codes (07 Lint). A lint finding is advice: the document is valid and saves, but a rule may not do what its
// author meant.
const (
	// LintNeverMatches: the rule's principal matchers exclude every caller, so the rule never applies.
	LintNeverMatches = "never_matches"
	// LintKindApp: principal.kind lists app, which no caller has; the rule still matches the other kinds listed.
	LintKindApp = "principal_kind_app"
	// LintAppName: a principal.app value is not an app id (an app's name, most likely), so it matches nothing.
	LintAppName = "principal_app_name"
	// LintAppUnknown: a principal.app value is shaped like an app id but no app of the workspace has it.
	LintAppUnknown = "principal_app_unknown"
	// LintCollaboratorsWithoutOrgs: a trust spec trusts collaborators but lists no orgs. A repository association
	// counts only on a repository whose owner orgs lists (10 Source trust), so it trusts nobody by association.
	LintCollaboratorsWithoutOrgs = "trust_collaborators_without_orgs"
)

// LintApp is a registered app the lint knows about: its id and display name.
type LintApp struct {
	ID   core.AppID
	Name string
}

// LintFinding is one lint finding. Path names the matcher (as a ParseError path does); Rule is the rule's deciding
// id. The message quotes no value from the source; Fix, when set, carries the value to replace and its replacement.
type LintFinding struct {
	Code    string
	Path    string
	Rule    string
	Message string
	Fix     *LintFix
	// Value is the list value the finding is about (principal.app findings), to place it on its own token; it is
	// not shown.
	Value string
}

// MaxLintFindings bounds the findings of one document: past it they are counted, not listed, so a document with a
// rule per line costs no more to lint than one with a hundred findings.
const MaxLintFindings = 100

// LintFix replaces one list value of the finding's path.
type LintFix struct {
	Value       string
	Replacement string
}

// callerKinds are the leaf kinds a caller can have when the policy decides: a user (web session, device token,
// personal access token, or acting through a registered app), a device, an agent and a service. No token's leaf is
// an app: an app acts as the user who consented to it (kind user, principal.app set to the app id), and an agent an
// app mints is kind agent with the same principal.app (ADR-0031).
var callerKinds = []string{string(ids.KindUser), string(ids.KindDevice), string(ids.KindAgent), string(ids.KindService)}

// appKinds are the leaf kinds that carry principal.app.
var appKinds = []string{string(ids.KindUser), string(ids.KindAgent)}

// Lint checks a parsed document for rules that may not work as written. apps are the workspace's registered apps (nil
// when unknown: then principal.app values are checked for their shape only). Findings come in document order:
// workspace-wide rules, then connections by label; at most MaxLintFindings are listed, and omitted counts the rest.
func Lint(doc *Document, apps []LintApp) (findings []LintFinding, omitted int) {
	if doc == nil {
		return nil, 0
	}
	l := linter{known: apps != nil, ids: map[string]bool{}, names: map[string][]LintApp{}, folded: map[string][]LintApp{}}
	for _, a := range apps {
		l.ids[string(a.ID)] = true
		l.names[a.Name] = append(l.names[a.Name], a)
		l.folded[strings.ToLower(a.Name)] = append(l.folded[strings.ToLower(a.Name)], a)
	}
	for i := range doc.Rules {
		r := &doc.Rules[i]
		l.rule(r, r.ID, fmt.Sprintf("rules[%d]", i))
	}
	labels := make([]string, 0, len(doc.Connections))
	for label := range doc.Connections {
		labels = append(labels, label)
	}
	slices.Sort(labels)
	for _, label := range labels {
		cp := doc.Connections[label]
		for i := range cp.Rules {
			r := &cp.Rules[i]
			l.rule(r, "connections."+label+"."+r.ID, fmt.Sprintf("connections.%s.rules[%d]", label, i))
		}
	}
	if doc.Trust != nil {
		l.trust("trust.connectors", doc.Trust.Connectors)
		l.trust("trust.connections", doc.Trust.Connections)
	}
	return l.out, l.omitted
}

// trust checks one map of trust specs, by key.
func (l *linter) trust(path string, specs map[string]TrustSpec) {
	for _, k := range slices.Sorted(maps.Keys(specs)) {
		if s := specs[k].OnShared(); s.Collaborators && len(s.Orgs) == 0 {
			l.add(LintCollaboratorsWithoutOrgs, path+"."+k+".collaborators", "",
				"collaborators trusts nobody here: a repository's collaborators count only on repositories whose "+
					"owner orgs lists (an organisation or your own login)", nil, "")
		}
	}
}

type linter struct {
	// known: the workspace's apps were given; ids, names and folded (lower-cased names) index them.
	known         bool
	ids           map[string]bool
	names, folded map[string][]LintApp
	out           []LintFinding
	omitted       int
}

func (l *linter) add(code, path, rule, msg string, fix *LintFix, value string) {
	if len(l.out) >= MaxLintFindings {
		l.omitted++
		return
	}
	l.out = append(l.out, LintFinding{Code: code, Path: path, Rule: rule, Message: msg, Fix: fix, Value: value})
}

func (l *linter) rule(r *Rule, id, path string) {
	p := r.Match.Principal
	if p == nil {
		return
	}
	mp := path + ".match.principal"
	if len(p.Of) > 0 && !slices.Contains(p.Of, core.OfPerson) {
		switch {
		case len(p.App) > 0:
			l.add(LintNeverMatches, mp+".of", id, "an agent of the workspace comes from no app, so with principal.app the rule never applies", nil, "")
		case len(p.Roles) > 0 && r.Outcome == core.OutcomeAllow:
			l.add(LintNeverMatches, mp+".of", id, "an agent of the workspace has no role, so a rule that allows by principal.roles never "+
				"applies to it", nil, "")
		}
	}
	if len(p.Kind) > 0 {
		reachable := callerKinds
		if len(p.App) > 0 {
			reachable = appKinds
		}
		if len(p.Of) > 0 && !slices.Contains(p.Of, core.OfPerson) {
			reachable = []string{string(ids.KindAgent)}
		}
		switch {
		case !slices.ContainsFunc(p.Kind, func(k string) bool { return slices.Contains(reachable, k) }):
			msg := "no caller has the kinds listed in principal.kind, so the rule never applies"
			if slices.Contains(p.Kind, string(ids.KindApp)) {
				msg = "no caller has kind app, so the rule never applies: an app's calls are made as the user who consented " +
					"to it (kind user) or as an agent it minted (kind agent); match the app with principal.app alone"
			} else if len(p.Of) > 0 && !slices.Contains(p.Of, core.OfPerson) {
				msg = "principal.of workspace is an agent of the workspace, which has kind agent, so with the kinds listed the rule " +
					"never applies"
			} else if len(p.App) > 0 {
				msg = "principal.app is set only for kinds user and agent, so with the kinds listed the rule never applies"
			}
			l.add(LintNeverMatches, mp+".kind", id, msg, nil, "")
		case slices.Contains(p.Kind, string(ids.KindApp)):
			l.add(LintKindApp, mp+".kind", id, "kind app matches no caller (an app acts as kind user or agent); "+
				"the rule applies to the other kinds listed only", nil, string(ids.KindApp))
		}
	}
	for _, v := range p.App {
		l.app(v, mp+".app", id)
	}
}

// app checks one principal.app value. Values are app ids, never names: a name is a display label that can change
// and that several apps may share, so a rule written for a name could come to match another app (07 Lint).
func (l *linter) app(v, path, id string) {
	if ids.Check(ids.PrefixApp, v) == nil {
		if !l.known || l.ids[v] {
			return
		}
		l.add(LintAppUnknown, path, id, "no registered app has this id, so this value matches no caller", nil, v)
		return
	}
	named := slices.Clone(l.names[v])
	if len(named) == 0 {
		named = slices.Clone(l.folded[strings.ToLower(v)])
	}
	sort.Slice(named, func(i, j int) bool { return named[i].ID < named[j].ID })
	switch len(named) {
	case 0:
		l.add(LintAppName, path, id, "principal.app takes an app id (app_…), and this value is none, so it matches no caller", nil, v)
	case 1:
		l.add(LintAppName, path, id, "principal.app takes an app id (app_…), not an app's name, so this value matches no caller; "+
			"use the id of the app with this name", &LintFix{Value: v, Replacement: string(named[0].ID)}, v)
	default:
		l.add(LintAppName, path, id, "principal.app takes an app id (app_…), not an app's name, so this value matches no caller; "+
			"several apps have this name: pick the id on the Apps page", nil, v)
	}
}
