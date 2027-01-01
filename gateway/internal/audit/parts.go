package audit

import (
	"encoding/json"
	"regexp"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/tlog"
)

// The two parts of an entry (12 The entry). What stays is the entry itself, which the log commits to; everything else is
// its content, which can be deleted later while the entry, the chain and the tree stay. An entry can't be split again after
// it was written, so a member that isn't listed here is content, and so is a listed one whose value has another form: a
// name that means an id in one entry can be free text in another.

// form is what a member that stays may look like.
type form func(json.RawMessage) bool

// members lists what stays of an object: a form, or members for an object that lies in both parts.
type members map[string]any

// stays is the table of 12 What stays. A member may be added; one that is removed was already written in the clear.
var stays = members{
	// Every entry, with the members Append writes itself (reserved).
	"connection": isID, "connector": isWord, "consumer": isWord, "use": isWord, "way": isWord,
	// Who.
	"chain":       members{"root": isID, "leaf": isID, "hash": isHex},
	"access":      isID,
	"acting_user": members{"id": isID, "stated_by": isID},
	"session":     isID, "client_id": isClient, "app": isID,
	"pool": isID,
	// Call, refusal, declared read. refusal.broker decides whether reconciliation expects a refused receipt.
	"call": isID, "op": isOp, "tier": isWord, "broker": isID, "approval": isID, "read_approval": isID,
	"grant": isHex, "grants": listOf(isHex), "receipt": isHex, "receipts": listOf(isHex),
	"status": isWord, "outcome": isWord, "code": isWord,
	"result":  members{"status": isWord, "http": isNumber, "answered": isBool, "last": isWord},
	"refusal": members{"code": isWord, "broker": isWord},
	// Decision: a call's is an object, an approval's a word.
	"decision": either{isWord, members{"outcome": isWord}}, "decider": isID, "credential_id": isCredential,
	// File step.
	"file": members{"direction": isWord, "side": isWord, "binding": isWord, "unfinished": isBool},
	// Poll.
	"source": isID, "polls": isNumber, "first_receipt": isNumber, "last_receipt": isNumber, "receipts_hash": isHex,
}

// recordsRemoval names the events that say what was removed from the log: all of such an entry stays.
var recordsRemoval = map[string]bool{EventErased: true, EventPruned: true, EventSealedContentDeleted: true}

// either is a member that is a value in some entries and an object in others.
type either struct {
	value  form
	object members
}

// matches is a string of the form re with at most limit bytes.
func matches(re string, limit int) form {
	r := regexp.MustCompile(`^` + re + `$`)
	return func(v json.RawMessage) bool {
		var s string
		return len(v) > 0 && v[0] == '"' && json.Unmarshal(v, &s) == nil && len(s) <= limit && r.MatchString(s)
	}
}

var (
	isID = matches(`[a-z]{1,8}_[A-Za-z0-9_-]+`, 80)
	// isWord is a tier, a code, a state, an outcome or a connector's id. It has no dot and no @, so that no host and no
	// address is one.
	isWord = matches(`[A-Za-z0-9][A-Za-z0-9_-]*`, 64)
	// isOp is an op with its version, or one of the ops that have none. A name with dots alone could be a host.
	isOp = matches(`(?:[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+@[0-9]{1,9}|`+
		regexp.QuoteMeta(manifest.OpHTTPRaw)+`|`+regexp.QuoteMeta(manifest.OpGraphQLRaw)+`|`+regexp.QuoteMeta(manifest.ToolOp)+`)`, 200)
	isHex = matches(`(?:[0-9a-f]{2})*`, 128)
	// isCredential is a passkey's id (CredentialKey), empty for a decision without one.
	isCredential = matches(`[A-Za-z0-9_-]*`, 1400)
	// isClient is an OAuth client id, which can be a URL.
	isClient = matches(`[!-~]+`, 2048)
	isNumber = form(func(v json.RawMessage) bool { return len(v) > 0 && (v[0] == '-' || v[0] >= '0' && v[0] <= '9') })
	isBool   = form(func(v json.RawMessage) bool { return string(v) == "true" || string(v) == "false" })
)

func listOf(f form) form {
	return func(v json.RawMessage) bool {
		var l []json.RawMessage
		if json.Unmarshal(v, &l) != nil || l == nil {
			return false
		}
		for _, x := range l {
			if !f(x) {
				return false
			}
		}
		return true
	}
}

// object is v's members, nil when v isn't an object.
func object(v json.RawMessage) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if len(v) == 0 || v[0] != '{' || json.Unmarshal(v, &m) != nil {
		return nil
	}
	return m
}

// split divides the members of an entry with this event into the part that stays and the content.
func split(event string, fields map[string]json.RawMessage) (entry, content map[string]json.RawMessage) {
	if recordsRemoval[event] {
		return fields, map[string]json.RawMessage{}
	}
	return stays.split(fields)
}

func (s members) split(fields map[string]json.RawMessage) (entry, content map[string]json.RawMessage) {
	entry, content = map[string]json.RawMessage{}, map[string]json.RawMessage{}
	for name, v := range fields {
		rule := s[name]
		if e, ok := rule.(either); ok {
			rule = e.value
			if object(v) != nil {
				rule = e.object
			}
		}
		switch rule := rule.(type) {
		case form:
			if rule(v) {
				entry[name] = v
				continue
			}
		case members:
			if a, b := rule.split(object(v)); len(a) > 0 {
				entry[name] = encodeMembers(a)
				if len(b) > 0 {
					content[name] = encodeMembers(b)
				}
				continue
			}
		}
		content[name] = v
	}
	return entry, content
}

// encodeMembers encodes an object whose values are JSON already.
func encodeMembers(m map[string]json.RawMessage) json.RawMessage {
	raw, _ := json.Marshal(m)
	return raw
}

// kept are the members of a content that are never cut, whatever the entry: they prove something only while they are whole.
var kept = map[string]bool{tlog.MemberOpenings: true}
