package files

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/taint"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/trust"
)

// Taint of delivered file content (25 Taint), decided before the first content byte reaches the requester:
//
//	Delivered        | author trusted              | author untrusted or unknown
//	text content     | as the screen decides       | base, or high on hits (the screen decides)
//	binary content   | base                        | high (unscreened)
//
// Gate runs on the sniffed head of a handle fetch, before anything is committed or written: it applies the
// allowlist after the sniff (CheckSniffed; a refusal is file_type_refused and nothing is delivered) and returns the
// binary floor to commit before the response headers: the class's column above for binary content, including text
// disguised as binary, and none for text, whose level the deliverer's screen decides and commits before its first
// byte. The author is the metadata step's uploader, judged against the connection's trust section.

// FileRulesSource returns the files rules in force on a connection (*policy.Engine).
type FileRulesSource interface {
	FileRules(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef) (policy.FileRules, error)
}

// ContentGate decides on a fetched file's head before the taint commit (files.FetchConfig.Content).
type ContentGate interface {
	Gate(ctx context.Context, p core.Principal, def core.OpDef, meta kit.FileMeta, head []byte) (core.Taint, error)
}

// Content is the gateway's ContentGate.
type Content struct {
	Rules FileRulesSource
	// Trust is the connections' trust sections; nil trusts nobody.
	Trust taint.SettingsSource
}

var _ ContentGate = (*Content)(nil)

// Gate implements ContentGate.
func (c *Content) Gate(ctx context.Context, p core.Principal, def core.OpDef, meta kit.FileMeta, head []byte) (core.Taint, error) {
	if c == nil || c.Rules == nil {
		return "", kelso.New(problem.Internal, "files: no content gate")
	}
	s := Sniff(meta.Type, head)
	rules, err := c.Rules.FileRules(ctx, p.Workspace, def.Connection)
	if err != nil {
		return "", kelso.Wrap(problem.Internal, err, "files policy")
	}
	if err := CheckSniffed(rules, s); err != nil {
		return "", err
	}
	if s.Class == core.FileClassText {
		return core.TaintNone, nil
	}
	trusted, err := c.trusted(ctx, p.Workspace, def.Connection, meta.Author)
	if err != nil {
		return "", err
	}
	return BinaryTaint(trusted), nil
}

// BinaryTaint is the taint of binary content (25 Taint): base from a trusted author, high otherwise.
func BinaryTaint(trusted bool) core.Taint {
	if trusted {
		return core.TaintBase
	}
	return core.TaintHigh
}

// trusted reports whether the connection's trust section trusts author. A failure to load the settings fails
// closed: nobody is trusted.
func (c *Content) trusted(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, author string) (bool, error) {
	if c.Trust == nil || strings.TrimSpace(author) == "" {
		return false, nil
	}
	st, err := c.Trust.Settings(ctx, wsp)
	if err != nil {
		return false, nil //nolint:nilerr // fails closed: an unknown trust section trusts nobody
	}
	sc := screen.Connection{ID: string(con.ID), Label: con.Label, Connector: con.Connector, Shared: con.Scope == "shared"}
	return st.Trust(sc).Trusted(trust.Author{Value: author}), nil
}

// FileItemType is the item type of a file's item reference: "<connector>.file".
func FileItemType(connector string) string { return connector + ".file" }

// FileItemRef is a file's itm_ reference (25 Taint: "the file's itm_ reference, item type <connector>.file, is
// recorded with its taint"). The item id is the file route's bound path parameters (the op's manifest bind, which
// name the file the decision saw) as a JSON object with sorted keys, so the same file has the same reference
// through every handle and call on the connection.
func FileItemRef(def core.OpDef, bind map[string]string) (core.Ref, error) {
	keys := make([]string, 0, len(bind))
	for k := range bind {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var sb strings.Builder
	sb.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			sb.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		vb, _ := json.Marshal(bind[k])
		sb.Write(kb)
		sb.WriteByte(':')
		sb.Write(vb)
	}
	sb.WriteByte('}')
	ref, err := eventref.ItemRef(eventref.Item{Connection: string(def.Connection.ID),
		Type: FileItemType(def.Connection.Connector), ID: sb.String()})
	if err != nil {
		return "", kelso.New(problem.Internal, "file item reference")
	}
	return core.Ref(ref), nil
}
