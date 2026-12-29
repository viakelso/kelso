// Package attribution says who made a change a service event reports, as far as kelso knows (23 Who made a change):
//
//   - subject.args: the op input fields that address an event's item (manifest.WatchSubject), so an app turns an
//     event into the input of a write without parsing the service's id;
//   - actor.self: whether the service names the connection's own account as the actor;
//   - actor.via: whether kelso itself executed a write on that item, for another chain of the subscriber's user,
//     close to the change, and through what (an app, an agent, a device, a PAT).
//
// Writes are remembered as write marks: the connection, a digest of the item's subject (its item type and subject
// fields, never their values in the clear), the writing chain's owner key, the via kind and the time, for a day.
// Nothing here carries service content: only ids an op input already holds go into a digest.
package attribution

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/pkg/manifest"
)

// Window is how close to an event's change time a write mark must be to explain the change: a write executed
// within Window before or after the time the service gives for the change. It covers the time between the
// service applying a write and kelso recording it, and a small clock difference.
const Window = 2 * time.Minute

// Retention is how long a write mark is kept: longer than any source's cap and backoff, so a batch that arrives
// late still finds the marks of the writes it reports.
const Retention = 24 * time.Hour

// MaxValueLen bounds a subject field value; a longer one gives no subject.args.
const MaxValueLen = 1024

// Via kinds (actor.via.kind): what kelso executed a write through.
const (
	ViaApp    = "app"
	ViaAgent  = "agent"
	ViaDevice = "device"
	ViaPAT    = "pat"
)

// Via is an event's actor.via: the kind of client a write went through, and the registered app behind it, if any.
type Via struct {
	Kind string `json:"kind"`
	App  string `json:"app,omitempty"`
}

// ViaOf classifies a writer principal. A user acting in their own web session or with no client (the user
// themself) has no via: such a write is the user's own change. Services and brokers have none either.
func ViaOf(p core.Principal) (Via, bool) {
	switch {
	case p.Kind == ids.KindAgent:
		return Via{Kind: ViaAgent, App: p.App}, true
	case p.App != "":
		return Via{Kind: ViaApp, App: p.App}, true
	case p.Kind == ids.KindDevice:
		return Via{Kind: ViaDevice}, true
	case strings.HasPrefix(p.ClientID, string(ids.PrefixPAT)):
		return Via{Kind: ViaPAT}, true
	}
	return Via{}, false
}

// Key is the digest of an item's subject: SHA-256 over "kelso-subject-v1", the connection, the item type, and each
// field's name and canonical value (Scalar) in name order, every part length-prefixed.
func Key(con core.ConnectionID, itemType string, fields map[string]string) [32]byte {
	h := sha256.New()
	lp := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	lp("kelso-subject-v1")
	lp(string(con))
	lp(itemType)
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		lp(k)
		lp(fields[k])
	}
	return [32]byte(h.Sum(nil))
}

// Scalar renders a subject value canonically: a string as itself, an integer in decimal, a boolean as true or
// false. Anything else (a fraction, a list, an object, null, an over-long or invalid string) is not a subject value.
func Scalar(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		if t == "" || len(t) > MaxValueLen || !utf8.ValidString(t) {
			return "", false
		}
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	case int:
		return strconv.Itoa(t), true
	case int32:
		return strconv.FormatInt(int64(t), 10), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case uint32:
		return strconv.FormatUint(uint64(t), 10), true
	case uint64: // CBOR-decoded source arguments (pkg/brokerlocal.DecodeArgs)
		if t > math.MaxInt64 {
			return "", false
		}
		return strconv.FormatUint(t, 10), true
	case float64:
		if t != math.Trunc(t) || math.Abs(t) > 1<<53 {
			return "", false
		}
		return strconv.FormatInt(int64(t), 10), true
	case json.Number:
		n, err := strconv.ParseInt(t.String(), 10, 64)
		if err != nil {
			return "", false
		}
		return strconv.FormatInt(n, 10), true
	}
	return "", false
}

// native returns a scalar as subject.args carries it: integers as int64, strings and booleans as themselves.
func native(v any) (any, bool) {
	if _, ok := Scalar(v); !ok {
		return nil, false
	}
	switch t := v.(type) {
	case json.Number:
		n, _ := strconv.ParseInt(t.String(), 10, 64)
		return n, true
	case float64:
		return int64(t), true
	case int:
		return int64(t), true
	case int32:
		return int64(t), true
	case uint32:
		return int64(t), true
	case uint64:
		return int64(t), true //nolint:gosec // Scalar refused values above MaxInt64
	}
	return v, true
}

// SubjectArgs computes an event's subject.args from the kind's subject, the source's canonical arguments and the
// event's item (the read op's output shape, before screening). It is all or nothing: a field whose source is
// missing or not a scalar gives no args. item is untrusted service JSON.
func SubjectArgs(s *manifest.WatchSubject, watchArgs map[string]any, item json.RawMessage) (map[string]any, bool) {
	if s == nil || len(s.Args) == 0 {
		return nil, false
	}
	var doc any
	parsed := false
	out := make(map[string]any, len(s.Args))
	for f, raw := range s.Args {
		src, ok := manifest.ParseSubjectSource(raw)
		if !ok {
			return nil, false
		}
		var v any
		if src.Arg != "" {
			if v, ok = watchArgs[src.Arg]; !ok {
				return nil, false
			}
		} else {
			if !parsed {
				if doc, ok = decode(item); !ok {
					return nil, false
				}
				parsed = true
			}
			if v, ok = at(doc, src.Pointer); !ok {
				return nil, false
			}
		}
		if out[f], ok = native(v); !ok {
			return nil, false
		}
	}
	return out, true
}

// Survives reports whether every field of args sourced from the item still has the same value at its pointer in
// the screened item, the item as the subscriber receives it: a value a field map, a data rule or a detector
// masked, withheld or removed is not repeated outside the item.
func Survives(s *manifest.WatchSubject, args map[string]any, screened json.RawMessage) bool {
	var doc any
	parsed := false
	for f, raw := range s.Args {
		src, ok := manifest.ParseSubjectSource(raw)
		if !ok {
			return false
		}
		if src.Pointer == "" {
			continue
		}
		if !parsed {
			if doc, ok = decode(screened); !ok {
				return false
			}
			parsed = true
		}
		v, ok := at(doc, src.Pointer)
		if !ok {
			return false
		}
		a, ok1 := native(v)
		b, ok2 := native(args[f])
		if !ok1 || !ok2 || a != b {
			return false
		}
	}
	return true
}

// Fields renders subject args as Key takes them.
func Fields(args map[string]any) (map[string]string, bool) {
	out := make(map[string]string, len(args))
	for k, v := range args {
		s, ok := Scalar(v)
		if !ok {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

// maxItemBytes bounds the item SubjectArgs decodes (pages are bounded by pkg/watchwire already).
const maxItemBytes = 4 << 20

// decode parses JSON with numbers kept exact.
func decode(b []byte) (any, bool) {
	if len(b) == 0 || len(b) > maxItemBytes {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		return nil, false
	}
	return v, true
}

// at resolves a JSON pointer (RFC 6901) in a decoded value.
func at(v any, p string) (any, bool) {
	if p == "" {
		return v, true
	}
	if !strings.HasPrefix(p, "/") {
		return nil, false
	}
	for _, tok := range strings.Split(p[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch t := v.(type) {
		case map[string]any:
			x, ok := t[tok]
			if !ok {
				return nil, false
			}
			v = x
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(t) || (len(tok) > 1 && tok[0] == '0') || tok[0] == '+' {
				return nil, false
			}
			v = t[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// IsSelf reports whether an event's actor is the connection's account: by the kind's own rule when it implements
// kit.SelfActor, else when the actor id equals the account id or, for a manifest whose account id joins several
// pointers with ":" ("team:user"), its last part. Empty values are never self. The last-part rule assumes the
// last pointer is the user's id and that it is unique across the service, not only within the first part's scope:
// true for Slack (user ids are global, including in shared channels) and Linear (viewer ids are UUIDs). A
// connector for which that doesn't hold implements kit.SelfActor instead.
func IsSelf(k kit.WatchKind, m *manifest.Manifest, account, actor string) bool {
	if account == "" || actor == "" {
		return false
	}
	if s, ok := k.(kit.SelfActor); ok {
		return s.IsSelf(account, actor)
	}
	if actor == account {
		return true
	}
	if m != nil && m.Account != nil && len(m.Account.ID) > 1 && !strings.Contains(actor, ":") {
		i := strings.LastIndexByte(account, ':')
		return i >= 0 && account[i+1:] == actor
	}
	return false
}
