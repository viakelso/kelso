package policy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// UpgradeMigration is the migration whose update stores documents with ids (store.Conversion).
const UpgradeMigration = 48

// upgradeActor is who stores a converted version, in the version and in the audit log.
const upgradeActor = "gateway"

// upgradePlan is what the update changes in a workspace.
type upgradePlan struct {
	from    store.PolicyUpgradeActiveRow
	version *upgradedVersion // nil: nothing in the active version names a connection
	entries []store.PolicyUpgradeEntryParams
	owners  []string // whose entry each of entries is
}

type upgradedVersion struct {
	hash      [32]byte
	canonical []byte
	source    string
}

// CheckUpgrade reports, as *store.Unconvertible, everything Upgrade would stop at. It changes nothing and reads a database
// of an older release too.
func CheckUpgrade(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) error {
	_, err := planUpgrade(ctx, q, wsp)
	return err
}

// Upgrade stores the active version of wsp anew with the ids of the connections it names, and what owners wrote for their
// personal connections likewise: each name becomes the connection that has it now, so the update changes nobody's rights.
// Inactive versions stay as they are and no longer load. A document that can't be converted as it stands changes nothing
// (*store.Unconvertible).
func Upgrade(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, log core.AuditLog, now time.Time) error {
	plan, err := planUpgrade(ctx, q, wsp)
	if err != nil {
		return err
	}
	fields := map[string]any{"actor": upgradeActor}
	if v := plan.version; v != nil {
		if err := q.PolicyLock(ctx, string(wsp)); err != nil {
			return err
		}
		next, err := q.PolicyNextVersion(ctx, string(wsp))
		if err != nil {
			return err
		}
		row, err := q.PolicyInsertVersion(ctx, store.PolicyInsertVersionParams{WorkspaceID: string(wsp),
			ID: ids.New(ids.PrefixPolicyVersion), Version: next, Hash: v.hash[:], Document: v.canonical, Source: v.source,
			AuthorID: upgradeActor, CreatedAt: now, Format: formatCurrent})
		if err != nil {
			return err
		}
		if err := q.PolicySetActive(ctx, string(wsp), row.ID, upgradeActor, now); err != nil {
			return err
		}
		fields["version"], fields["previous"], fields["hash"] = row.Version, plan.from.Version, hex.EncodeToString(v.hash[:])
	}
	var entries []string
	for i, e := range plan.entries {
		if err := q.PersonalPolicySetActor(ctx, plan.owners[i], string(wsp)); err != nil {
			return err
		}
		e.UpdatedAt = now
		if n, err := q.PolicyUpgradeEntry(ctx, e); err != nil {
			return err
		} else if n != 1 {
			return fmt.Errorf("policy: the entry of connection %s changed during the update", e.ConnectionID)
		}
		entries = append(entries, e.ConnectionID)
	}
	if len(entries) > 0 {
		fields["personal"] = entries
	}
	if plan.version == nil && len(entries) == 0 {
		return nil
	}
	return log.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditConfig, Event: "policy.converted", Time: now, Fields: fields})
}

func planUpgrade(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (upgradePlan, error) {
	var plan upgradePlan
	active, err := q.PolicyUpgradeActive(ctx, string(wsp))
	if err != nil {
		return plan, err
	}
	rows, err := q.PolicyUpgradeConnections(ctx, string(wsp))
	if err != nil {
		return plan, err
	}
	cons := make([]ConnectionName, len(rows))
	for i, c := range rows {
		cons[i] = ConnectionName{ID: core.ConnectionID(c.ID), Label: c.Label, Connector: c.Connector, Removed: c.Removed}
	}
	var problems []string
	note := func(where string, errs []*ParseError) {
		for _, e := range errs {
			at := where
			if e.Path != "" {
				at += ", " + e.Path
			}
			problems = append(problems, at+": "+e.Msg)
		}
	}
	if len(active) > 0 && active[0].Format < formatCurrent {
		plan.from = active[0]
		v, errs := upgradeVersion(active[0], cons)
		note(fmt.Sprintf("policy version %d", active[0].Version), errs)
		plan.version = v
	}
	entries, err := q.PolicyUpgradeEntries(ctx, string(wsp))
	if err != nil {
		return plan, err
	}
	for _, e := range entries {
		doc, changed, errs := convertEntry(e.Document, cons)
		note("the owner's rules for connection "+e.Label, errs)
		if changed && len(errs) == 0 {
			plan.entries = append(plan.entries, store.PolicyUpgradeEntryParams{Document: doc, WorkspaceID: string(wsp), ConnectionID: e.ConnectionID, Version: e.Version})
			plan.owners = append(plan.owners, e.UpdatedBy)
		}
	}
	if len(problems) > 0 {
		return plan, &store.Unconvertible{Workspace: wsp, Problems: problems}
	}
	return plan, nil
}

// upgradeVersion converts the active version, or returns nil when it reads the same without.
func upgradeVersion(row store.PolicyUpgradeActiveRow, cons []ConnectionName) (*upgradedVersion, []*ParseError) {
	if ok := storedByName(row.Document, row.Hash); !ok {
		// Converted, a document that somebody changed in the database would become a version that loads.
		return nil, []*ParseError{{Msg: "it doesn't match its stored hash, so it doesn't load in this release either; restore a backup, or activate another version first"}}
	}
	doc, errs := ConvertByName(row.Document, cons)
	if len(errs) > 0 {
		return nil, errs
	}
	d, canonical, err := readConverted(doc)
	if err != nil {
		return nil, []*ParseError{parseProblem(err)}
	}
	v := &upgradedVersion{hash: sha256.Sum256(canonical), canonical: canonical, source: string(canonical)}
	if subtle.ConstantTimeCompare(v.hash[:], row.Hash) == 1 {
		return nil, nil
	}
	o := newOptions([]Option{loading(func(error) {})})
	if err := compileRules(o, d); err != nil {
		return nil, []*ParseError{parseProblem(err)}
	}
	// The source as its author wrote it, with its comments, where it says the same.
	if src, errs := ResolveNames([]byte(row.Source), cons); len(errs) == 0 {
		if _, c, err := readConverted(src); err == nil && string(c) == string(canonical) {
			v.source = string(src)
		}
	}
	return v, nil
}

func parseProblem(err error) *ParseError {
	var pe *ParseError
	if errors.As(err, &pe) {
		return pe
	}
	return &ParseError{Msg: "the converted document can't be written"}
}

func readConverted(src []byte) (*Document, []byte, error) {
	d, err := parseDocument(src)
	if err != nil {
		return nil, nil, err
	}
	c, err := d.Canonical()
	return d, c, err
}

// compileRules checks that every rule of d loads. What else a version needs to load depends on the connectors, and the
// conversion doesn't touch it.
func compileRules(o *options, d *Document) error {
	for i := range d.Rules {
		if _, err := compileRule(o, &d.Rules[i], d.Rules[i].ID, "", fmt.Sprintf("rules[%d]", i)); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(d.Connections)) {
		rules := d.Connections[id].Rules
		for i := range rules {
			if _, err := compileRule(o, &rules[i], "connections."+id+"."+rules[i].ID, id, fmt.Sprintf("connections.%s.rules[%d]", id, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// storedByName reports whether stored, a document that may name connections by their labels, has the hash it was stored
// with. The document type holds ids, so the names make room for ids that sort as they do, and come back into the canonical
// form.
func storedByName(stored, hash []byte) bool {
	names := map[string]bool{}
	if _, _, errs := rewriteNames(stored, "label", "label", func(name string) (string, string) { names[name] = true; return name, "" }); len(errs) > 0 {
		return false
	}
	sorted := slices.Sorted(maps.Keys(names))
	idOf, nameOf := map[string]string{}, map[string]string{}
	for i, n := range sorted {
		id := []byte(string(ids.PrefixConnection) + "aaaaaaaaaaaaaaaaaaaaaaaaaa")
		for at := len(id) - 1; i > 0; at, i = at-1, i/26 {
			id[at] = byte('a' + i%26)
		}
		idOf[n], nameOf[string(id)] = string(id), n
	}
	src, _, errs := rewriteNames(stored, "label", "id", func(name string) (string, string) { return idOf[name], "" })
	if len(errs) > 0 {
		return false
	}
	_, canonical, err := readConverted(src)
	if err != nil {
		return false
	}
	back, _, errs := rewriteNames(canonical, "id", "label", func(id string) (string, string) { return nameOf[id], "" })
	if len(errs) > 0 {
		return false
	}
	h := sha256.Sum256(back)
	return subtle.ConstantTimeCompare(h[:], hash) == 1
}
