package audit

import (
	"context"
	"encoding/hex"
	"slices"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/grant"
)

// Building the file entries of a download (25 Audit and receipts). kinds_files.go defines the kinds and the file
// object; this file fills them from what the gateway knows of a transfer, and adds the execution fields (broker, grant,
// receipt, result) that reconciliation reads (pkg/tlog ParseCallEntry and Record.FileObject): every file step's grant is
// logged on exactly one entry that also carries the file object, so a receipt v3 is compared with the hosts and the
// source digest the gateway logged.

// FileFacts is what the gateway knows of a file and its transfer. Name is the service's name in clear: it reaches
// the entry only as FileNameDigest's length and keyed hash. SHA256 and SHA256Source are raw digests (nil when
// unknown); Size is -1 when unknown.
type FileFacts struct {
	Deliver      string
	Name         string
	TypeDeclared string
	TypeSniffed  string
	Class        string
	Size         int64
	SHA256       []byte
	SHA256Source []byte
	Hosts        []string
	Binding      string
	Screened     bool
	Taint        core.Taint
}

// FileNamer digests file names (*Log implements it with the workspace's MAC key).
type FileNamer interface {
	FileNameDigest(ctx context.Context, wsp core.WorkspaceID, name string) (QueryDigest, error)
}

// FileObject builds the entry's file object. With namer nil or an empty name the name is left out; a digest that
// fails leaves it out too (the entry still records the transfer; the name is never written in clear).
func FileObject(ctx context.Context, namer FileNamer, wsp core.WorkspaceID, f FileFacts) File {
	out := File{Deliver: f.Deliver, Ext: FileExt(f.Name), TypeDeclared: f.TypeDeclared, TypeSniffed: f.TypeSniffed,
		Class: f.Class, Hosts: slices.Clone(f.Hosts), Binding: f.Binding, Screened: f.Screened, Taint: string(f.Taint)}
	if f.Size >= 0 {
		s := f.Size
		out.Size = &s
	}
	if len(f.SHA256) > 0 {
		out.SHA256 = hex.EncodeToString(f.SHA256)
	}
	if len(f.SHA256Source) > 0 {
		out.SHA256Source = hex.EncodeToString(f.SHA256Source)
	}
	if namer != nil && f.Name != "" {
		if d, err := namer.FileNameDigest(ctx, wsp, f.Name); err == nil {
			out.Name = &d
		}
	}
	return out
}

// ChainField is a call entry's chain: who asked, through whom, and the hash that the call's grants carry.
func ChainField(c core.Chain) map[string]any {
	idsOut := chainIDs(c)
	m := map[string]any{"root": string(c.Root()), "leaf": string(c.Leaf()), "ids": idsOut}
	if len(idsOut) > 0 {
		if h, err := grant.ChainHash(idsOut...); err == nil {
			m["hash"] = hex.EncodeToString(h)
		}
	}
	return m
}

// AddAccess names in f the access that a call, a refusal or an approval rested on (12 Entry shape). Without one, as for a
// web session, f gets no member: an empty id would read like an access that can't be found.
func AddAccess(f map[string]any, access core.FamilyID) {
	if access != "" {
		f["access"] = string(access)
	}
}

func chainIDs(c core.Chain) []string {
	out := make([]string, len(c.IDs))
	for i, id := range c.IDs {
		out[i] = string(id)
	}
	return out
}

// WithCaller adds who fetched and on which connection and op (12 Entry shape) to a file entry.
func WithCaller(e core.AuditEntry, p core.Principal, con core.ConnectionID, op string) core.AuditEntry {
	if e.Fields == nil {
		e.Fields = map[string]any{}
	}
	idsOut := chainIDs(p.Chain)
	e.Fields["chain"] = map[string]any{"root": string(p.Chain.Root()), "leaf": string(p.Chain.Leaf()), "ids": idsOut}
	AddAccess(e.Fields, p.Access)
	AddOrigin(e.Fields, core.Origin{Consumer: p.Consumer()})
	if p.Session != "" {
		e.Fields["session"] = string(p.Session)
	}
	if con != "" {
		e.Fields["connection"] = string(con)
	}
	if op != "" {
		e.Fields["op"] = op
	}
	return e
}
