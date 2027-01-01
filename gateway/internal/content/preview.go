package content

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/taint"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// MaxPreviewRunes bounds the value shown to the approver.
const MaxPreviewRunes = 4000

// riskNote is what every release preview says.
const riskNote = "Approving gives this value to the agent that asked, once. Its session stays tainted."

// goneNote is what a release preview says when its value can't be shown: it was released, denied or expired, or
// it can't be screened.
const goneNote = "The value can't be shown: it is gone or couldn't be screened."

// hiddenNote is what a release preview adds when the agent gets more than it shows.
const hiddenNote = "Something here looks like a sign-in code, a sign-in link or a key. It is hidden from you, and the agent gets it."

// screenProfile is how a value is screened: for whom (the requester, or the approver viewing the preview) and
// with which of the connection's rules (as the request saw them).
type screenProfile struct {
	op   screen.Op
	conn screen.Connection
}

// agentProfile screens for an agent nothing more is known about (the WithheldStore port).
var agentProfile = screen.Op{ID: OpID, Version: OpVersion, PrincipalKind: string(ids.KindAgent)}

// profileOf is p's screening profile for a released value: p's kind, roles, app and whose it is, so rules scoped to them apply
// as to any read of p's. The op is the original read's (screenValue takes it from the value's context).
func profileOf(p core.Principal) screen.Op {
	return screen.Op{ID: OpID, Version: OpVersion, PrincipalKind: string(p.Kind), Roles: p.Roles, App: p.App, Of: p.Of()}
}

// currentStricter is the stricter of then (the configuration a request recorded) and the connection's current one.
func (s *Service) currentStricter(ctx context.Context, wsp core.WorkspaceID, then screen.Connection) (screen.Connection, error) {
	now, err := s.screenConfig(ctx, wsp, core.ConnectionRef{ID: core.ConnectionID(then.ID), Label: then.Label,
		Connector: then.Connector})
	if err != nil {
		return screen.Connection{}, err
	}
	return stricter(then, now), nil
}

// screenConfig is the connection's screening configuration now: its data rules and locks, or the defaults when it
// has none. A configuration that can't be read refuses the request: nothing is released, or shown, unscreened.
func (s *Service) screenConfig(ctx context.Context, wsp core.WorkspaceID, ref core.ConnectionRef) (screen.Connection, error) {
	conn := pipeline.DefaultFilterConnection(ref, "")
	if s.cfg.Filters == nil {
		return conn, nil
	}
	c, err := s.cfg.Filters.For(ctx, wsp, ref)
	switch {
	case errors.Is(err, core.ErrNoFilterRules):
		return conn, nil
	case err != nil:
		return screen.Connection{}, kelso.Wrap(problem.Internal, err, "the connection's data rules")
	}
	return c, nil
}

// lifted is conn with every decision to withhold lifted: the withhold rules are removed, nothing else changes.
// Drop, mask and flag rules, keeps, the detectors' defaults and the locks apply as they did, so a broad mask under
// a narrower withhold still masks (a withhold turned into a keep would cancel it).
func lifted(conn screen.Connection) screen.Connection {
	out := conn
	out.Rules = make([]screen.DataRule, 0, len(conn.Rules))
	for _, r := range conn.Rules {
		if r.Action != screen.ActionWithhold {
			out.Rules = append(out.Rules, r)
		}
	}
	return out
}

// stricter combines the configuration a request recorded with the connection's current one, so tightening a rule
// while a release is pending applies to it and loosening one doesn't (re-checked at release and at every preview):
// the restricting rules and the locks of both, the keeps only where both have them, enforce when either does, and
// sensitive text let through only when both do.
func stricter(then, now screen.Connection) screen.Connection {
	key := func(r screen.DataRule) string { b, _ := json.Marshal(r); return string(b) }
	inThen, inNow := map[string]bool{}, map[string]bool{}
	for _, r := range then.Rules {
		inThen[key(r)] = true
	}
	for _, r := range now.Rules {
		inNow[key(r)] = true
	}
	out := now
	out.Rules = nil
	seen := map[string]bool{}
	for _, r := range append(slices.Clone(now.Rules), then.Rules...) {
		k := key(r)
		if seen[k] || (r.Action == screen.ActionKeep && (!inThen[k] || !inNow[k])) {
			continue
		}
		seen[k] = true
		out.Rules = append(out.Rules, r)
	}
	out.Locks = append(slices.Clone(now.Locks), then.Locks...)
	out.Senders = append(slices.Clone(now.Senders), then.Senders...)
	if then.Mode == "enforce" {
		out.Mode = "enforce"
	}
	if then.Sensitive != now.Sensitive {
		out.Sensitive = "" // held back by either
	}
	return out
}

// screenValue screens a stored value (its envelope) for sp in its reading context: the document it was read in,
// under the original op and field map and the value's partitions, with sp's principal and rules and only the
// decision to withhold lifted; then takes the value back out at path. Rules scoped by path, op, scope or author
// apply as on the original read. A screening that would withhold anything or leave anything unscreened (the
// filter could not run) refuses: nothing leaves unscreened.
func (s *Service) screenValue(ctx context.Context, sp screenProfile, path string, pt []byte) (json.RawMessage, error) {
	var env envelope
	if err := json.Unmarshal(pt, &env); err != nil || env.Context == nil {
		return nil, kelso.Wrap(problem.Internal, errors.New("content: the value has no reading context"), "")
	}
	wc := env.Context
	conn := lifted(sp.conn)
	conn.Partition = wc.Partition
	op := sp.op
	op.ID, op.Version = wc.Op.ID, wc.Op.Version
	doc, err := filter.ContextDoc(wc, path)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, errors.New("content: the value's reading context is unreadable"), "")
	}
	f, sc := s.cfg.Filter.FilterResponse(ctx, conn, op, wc.FieldMap, doc)
	if len(f.Withheld) > 0 || len(sc.Unscreened) > 0 {
		return nil, kelso.Wrap(problem.Internal, errors.New("content: the value could not be screened"), "")
	}
	v, err := filter.ValueAt(f.JSON, path)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, errors.New("content: the screened value is unreadable"), "")
	}
	return v, nil
}

// delimit wraps every string of a screened value in untrusted delimiters with a fresh key (10 Markers), the same
// delimiters the injection layer puts around free text, and returns the note that names the key. A released value
// is service content an approver let through, often text the injection layer blocked: the agent is told it is
// data. Inside a string the delimiters' bracket and the key are escaped (taint.Wrap).
func (s *Service) delimit(v json.RawMessage) (json.RawMessage, string, error) {
	key, err := delimiterKey(s.cfg.Rand)
	if err != nil {
		return nil, "", err
	}
	dec := json.NewDecoder(bytes.NewReader(v))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, "", err
	}
	root = wrapStrings(key, root)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return nil, "", err
	}
	return json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n")), fmt.Sprintf(taint.DelimNote, key), nil
}

func wrapStrings(key string, v any) any {
	switch x := v.(type) {
	case string:
		return taint.Wrap(key, x)
	case []any:
		for i := range x {
			x[i] = wrapStrings(key, x[i])
		}
	case map[string]any:
		for k, e := range x {
			x[k] = wrapStrings(key, e)
		}
	}
	return v
}

const keyAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// delimiterKey is a delimiter key of taint.KeyLen characters of [A-Za-z0-9], uniform (rejection sampling).
func delimiterKey(r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	out := make([]byte, 0, taint.KeyLen)
	var b [taint.KeyLen]byte
	for len(out) < taint.KeyLen {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", fmt.Errorf("content: delimiter key: %w", err)
		}
		for _, c := range b {
			if c < 248 && len(out) < taint.KeyLen {
				out = append(out, keyAlphabet[int(c)%len(keyAlphabet)])
			}
		}
	}
	return string(out), nil
}

// storedPreview is the preview stored with a release's approval: no content, only the risk. The value itself is
// shown at view time (ViewPreview) from the sealed row, so it goes when the value goes.
func storedPreview() kit.Preview { return kit.Preview{RiskNotes: []string{riskNote}} }

// ViewPreview implements approvals.PreviewSource: what a decider of a release sees (08 Withheld-content release),
// rendered when they look. The value is opened from its sealed row and screened in its reading context for the
// viewer, by their own profile (kind, roles, app) and the stricter of the rules the request recorded and the current
// ones, with only the decision to withhold lifted: what the agent will get, as that approver may see it. Sensitive text
// that the connection lets through is left out and named. Once the value is gone (released, denied, expired
// or shredded) nothing is shown.
func (s *Service) ViewPreview(ctx context.Context, viewer core.Principal, a core.Approval) (kit.Preview, bool) {
	if a.Op != OpName {
		return kit.Preview{}, false
	}
	gone := kit.Preview{RiskNotes: []string{riskNote, goneNote}}
	wsp := a.Workspace
	var pt []byte
	var sp screenProfile
	var path string
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ContentReleasePreview(ctx, string(wsp), string(a.ID))
		if err != nil || len(rows) == 0 {
			return errors.Join(errSealed, err)
		}
		w := rows[0].WithheldItem
		if w.ShreddedAt != nil || !s.cfg.Clock.Now().Before(w.ExpiresAt) {
			return errSealed
		}
		if err := json.Unmarshal(rows[0].Screen, &sp.conn); err != nil {
			return err
		}
		path = w.Path
		pt, err = s.open(ctx, q, wsp, w)
		return err
	})
	defer clear(pt)
	if err != nil {
		return gone, true
	}
	sp.op = profileOf(viewer)
	if sp.conn, err = s.currentStricter(ctx, wsp, sp.conn); err != nil {
		return gone, true
	}
	v, err := s.screenValue(ctx, sp, path, pt)
	if err != nil {
		return gone, true
	}
	notes := []string{riskNote}
	if sp.conn.Sensitive != "" {
		// A code or a key isn't shown to those who approve: they are told that it is there.
		sp.conn.Sensitive = ""
		held, err := s.screenValue(ctx, sp, path, pt)
		if err != nil {
			return gone, true
		}
		if !bytes.Equal(held, v) {
			v, notes = held, append(notes, hiddenNote)
		}
	}
	return kit.Preview{Text: clip(displayText(v), MaxPreviewRunes), RiskNotes: notes}, true
}

// displayText is a screened value as text: a JSON string unquoted, any other JSON value as its JSON text.
func displayText(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	return string(v)
}
