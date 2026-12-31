package audit

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/tlog"
)

// File download entries (docs/design/25-files.md, Audit and receipts). No content, no clear file names and no file
// secrets reach the log: a name is its length and a keyed hash (FileNameDigest), with the extension kept when it is 1–8
// ASCII alphanumerics.
const (
	EventFileHandle  = "file.handle"  // AuditCall: a handle was created, with the call id and expiry
	EventFileFetched = "file.fetched" // AuditCall: a transfer completed, failed or was cut, with bytes, sha256, taint and outcome
	EventFileRefused = "file.refused" // AuditRefusal: type, size, file_changed, file_not_in_target, secret_in_file; class, never the name
)

// fileNameLabel is the MAC label of file names, distinct from query text's.
const fileNameLabel = "audit.file_name"

// File is the file object of a download's call entry and of the file.* entries.
type File struct {
	Deliver      string       `json:"deliver"`
	Name         *QueryDigest `json:"name,omitempty"` // length and keyed hash, never the name
	Ext          string       `json:"ext,omitempty"`
	TypeDeclared string       `json:"type_declared,omitempty"`
	TypeSniffed  string       `json:"type_sniffed,omitempty"`
	Class        string       `json:"class,omitempty"`
	Size         *int64       `json:"size,omitempty"`
	SHA256       string       `json:"sha256,omitempty"`        // hex, of the bytes delivered
	SHA256Source string       `json:"sha256_source,omitempty"` // hex, of the bytes the broker streamed (the receipt's respd)
	Hosts        []string     `json:"hosts,omitempty"`         // every host the transfer reached, in order (receipt v3)
	Binding      string       `json:"binding,omitempty"`       // route | metadata | connection
	Screened     bool         `json:"screened"`
	Taint        string       `json:"taint,omitempty"`
}

// FileNameDigest returns the length and keyed hash of a file name under the workspace's MAC key. Like KeyedHash it
// runs its own transaction: call it before store.WithWorkspace, not inside.
func (l *Log) FileNameDigest(ctx context.Context, wsp core.WorkspaceID, name string) (QueryDigest, error) {
	mac, k, err := l.km.MAC(ctx, wsp, fileNameLabel, []byte(name))
	if err != nil {
		return QueryDigest{}, fmt.Errorf("audit: file name digest: %w", err)
	}
	return QueryDigest{Len: utf8.RuneCountInString(name), MAC: hex.EncodeToString(mac), Key: k.Version}, nil
}

// FileExt returns a file name's extension, lower-cased, when it is 1–8 ASCII alphanumerics; "" otherwise.
func FileExt(name string) string {
	i := strings.LastIndexByte(name, '.')
	if i < 0 || i == len(name)-1 {
		return ""
	}
	ext := name[i+1:]
	if len(ext) > 8 {
		return ""
	}
	for j := 0; j < len(ext); j++ {
		c := ext[j]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return ""
		}
	}
	return strings.ToLower(ext)
}

// FileHandleCreated builds the file.handle entry.
func FileHandleCreated(wsp core.WorkspaceID, call core.CallID, handle core.FileHandleID, exp, at time.Time) core.AuditEntry {
	return core.AuditEntry{Workspace: wsp, Kind: core.AuditCall, Event: EventFileHandle, Time: at, Fields: map[string]any{
		"call": string(call), "handle": string(handle), "expires_at": exp.UTC().Format(time.RFC3339),
	}}
}

// FileStep is the execution of one file step, as a call entry records it, so that reconciliation reads a file.fetched
// entry like a call entry (pkg/tlog ParseCallEntry): with deliver handle the file step, its grant and its receipt
// happen at fetch time, after the call entry committed.
type FileStep struct {
	Broker        core.BrokerID
	Op            string            // the download op's ref ("github.file.download@1"), as the grant and receipt name it
	Connection    core.ConnectionID // the connection, as the receipt names it
	Grant         []byte            // the grant id (gid) sent
	Receipt       []byte            // SHA-256 of the broker's signed receipt, when one came back
	Openings      []tlog.Opening    // the receipt's opening (Openings)
	Consumer      string            // for whom the grant was signed
	Status        string            // the receipt's outcome: "ok", "refused" or "failed" (a download is never "unknown")
	Refusal       string            // the gateway's error code, when the step failed
	BrokerRefusal string            // the broker's own code (secret_in_file, stalled, redirect_refused, …), when it sent one
}

// FileFetched builds the file.fetched entry of one fetch attempt that sent a file step: the attempt's outcome, the
// file object (bytes, sha256, sha256_source, hosts, the taint committed before the first byte) and the step's
// broker, grant, receipt hash and result status in the shape of a call entry, so reconcile matches the step's
// receipt to it. A fetch refused before any file step is sent is file.refused instead.
func FileFetched(wsp core.WorkspaceID, call core.CallID, handle core.FileHandleID, outcome core.FileOutcome, step FileStep,
	f File, at time.Time) core.AuditEntry {
	fields := map[string]any{"call": string(call), "outcome": string(outcome), "file": f,
		"broker": string(step.Broker), "grant": hex.EncodeToString(step.Grant), "op": step.Op,
		"connection": string(step.Connection), "result": map[string]any{"status": step.Status}}
	if handle != "" {
		fields["handle"] = string(handle)
	}
	if len(step.Receipt) > 0 {
		fields["receipt"] = hex.EncodeToString(step.Receipt)
	}
	AddExecution(fields, step.Consumer, step.Openings)
	if step.Refusal != "" || step.BrokerRefusal != "" {
		r := map[string]any{"code": step.Refusal}
		if step.BrokerRefusal != "" {
			r["broker"] = step.BrokerRefusal
		}
		fields["refusal"] = r
	}
	// Kind call, as a call entry: reconcile reports an erased or pruned call entry as entry_unreadable, while a content
	// entry's header can't say it held a file step.
	return core.AuditEntry{Workspace: wsp, Kind: core.AuditCall, Event: EventFileFetched, Time: at, Fields: fields}
}

// FileRefused builds the file.refused entry: the refusal code and the file's class, never its name. f's Name is
// dropped whatever the caller set.
func FileRefused(wsp core.WorkspaceID, call core.CallID, handle core.FileHandleID, code string, f File, at time.Time) core.AuditEntry {
	f.Name = nil
	fields := map[string]any{"call": string(call), "code": code, "file": f}
	if handle != "" {
		fields["handle"] = string(handle)
	}
	return core.AuditEntry{Workspace: wsp, Kind: core.AuditRefusal, Event: EventFileRefused, Time: at, Fields: fields}
}
