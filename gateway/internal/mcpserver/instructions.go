package mcpserver

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// This file is what the server says about itself (24 Server instructions): instructions generated from the request's
// view and the principal's accounts, and kelso_session_info, which says the same in full.

// MaxInstructions bounds the server instructions an agent reads: about 400 tokens at the conservative estimate of
// bytes/3, including the notice `kelso mcp` puts before them (cli/internal/mcpshim, at most MaxNotice bytes). The
// gateway's own instructions keep within MaxInstructions-MaxNotice.
const MaxInstructions = 1200

// MaxNotice is the room kept for the kelso mcp notice.
const MaxNotice = 200

// minAccounts is the room the account list keeps when the instructions are cut.
const minAccounts = 120

// instructions are the server instructions of a session: the gateway, the profile and its note, the accounts per
// service with their defaults, in discovery mode how to find ops, then the fixed part (results, markers, held
// calls, delimiters). They hold no catalog. When they would exceed MaxInstructions the note is cut first, then the
// account list; kelso_session_info has both in full.
func (sess *session) instructions(set *toolSet) string {
	head := "kelso gateway"
	if u, err := url.Parse(sess.s.origin); err == nil && u.Host != "" {
		head += " " + u.Host
	}
	head += ": each tool runs an operation on the user's services under kelso's policy."
	if v := sess.view; v != nil && v.Profile != "" {
		head += " Profile " + v.Profile + "."
	}
	fixed := serverInstructions()
	var ops string
	if set.discovery {
		ops = " Find ops with " + ToolOpsSearch + ", read one with " + ToolOpDescribe + ", call it with " + ToolOpRead +
			", " + ToolOpWrite + " or " + ToolOpCritical + " {op, account, input}."
		if len(set.pinned) > 0 {
			names := make([]string, 0, len(set.pinned))
			for _, ref := range set.pinned {
				names = append(names, set.byRef[ref].name)
			}
			ops += " Also tools: " + strings.Join(names, ", ") + "."
		}
	}
	accounts := accountsLine(set)
	if len(set.barred) > 0 {
		ops += " Some operations aren't open to AI agents: the service's own rule keeps them off its API, and kelso has these only by the API. " + ToolSessionInfo + " lists them."
	}
	var note string
	if v := sess.view; v != nil && v.Note != "" {
		note = " Note from the user: " + v.Note
	}
	fixed = " " + strings.TrimPrefix(fixed, " ")
	room := MaxInstructions - MaxNotice - len(head) - len(ops) - len(fixed)
	if len(accounts)+len(note) > room {
		// The account list gives way first, down to a share that still names a few (every tool's account
		// argument lists its own), then the note.
		accounts = cutBytes(accounts, max(room-len(note), min(len(accounts), minAccounts, room)), " … (see "+ToolSessionInfo+")")
	}
	if len(accounts)+len(note) > room {
		note = cutBytes(note, room-len(accounts), " (cut; see "+ToolSessionInfo+")")
	}
	return head + note + accounts + ops + fixed
}

// accountsLine names each service's accounts, the default that applies marked, and says when a call must name one.
func accountsLine(set *toolSet) string {
	if len(set.accounts) == 0 {
		return ""
	}
	var parts []string
	choose := false
	for _, sa := range set.accounts {
		refs := make([]string, 0, len(sa.Accounts))
		for _, a := range sa.Accounts {
			r := a.Ref
			switch {
			case a.Identity != "" && a.Kind == "bot":
				r += " (" + a.Identity + "; a bot)"
			case a.Identity != "":
				r += " (" + a.Identity + ")"
			case a.Kind == "bot":
				r += " (a bot)"
			}
			if a.Ref == sa.Default {
				r += " default from " + sa.DefaultFrom
			}
			refs = append(refs, r)
		}
		parts = append(parts, strings.Join(refs, ", "))
		if len(sa.Accounts) > 1 && sa.Default == "" {
			choose = true
		}
	}
	s := " Accounts: " + strings.Join(parts, "; ") + "."
	if choose {
		s += " Where a service has several accounts and no default, pass account."
	}
	return s
}

// cutBytes cuts s to at most n bytes, on a rune boundary, ending with suffix; "" when not even the suffix fits.
func cutBytes(s string, n int, suffix string) string {
	if len(s) <= n {
		return s
	}
	n -= len(suffix)
	if n <= 0 {
		return ""
	}
	for n > 0 && !isRuneStart(s[n]) {
		n--
	}
	return s[:n] + suffix
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

// sessionInfo is kelso_session_info: the counterpart of `kelso status` (24 The shape). It names the profile, the
// note, the focus and the accounts per service with their defaults as the view supplied them, the tool mode and
// budget, and the work session.
func (sess *session) sessionInfo(ctx context.Context, set *toolSet) *mcp.CallToolResult {
	out := map[string]any{"session": nil}
	if sess.p.Session != "" && sess.s.cfg.Sessions != nil {
		ws, err := sess.s.cfg.Sessions.GetSession(ctx, sess.p, sess.p.Session)
		if err != nil {
			return sess.errorResult(ctx, err)
		}
		out["session"] = ws
	}
	mode := "direct"
	if set.discovery {
		mode = "discovery"
	}
	tools := map[string]any{"mode": mode, "budget": set.budget, "estimated_tokens": set.tokens,
		"count": len(set.entries)}
	if set.discovery {
		tools["pinned"] = nonNil(set.pinned)
	}
	if len(set.unpinned) > 0 {
		tools["pins_not_served"] = set.unpinned
	}
	out["tools"] = tools
	if !set.noCatalog {
		out["accounts"] = set.accounts
		if off := set.notOffered(nil); len(off) > 0 {
			out["not_offered"] = off
		}
	}
	if v := sess.view; v != nil {
		out["view"] = true
		if v.Profile != "" {
			out["profile"] = v.Profile
		}
		if v.Note != "" {
			out["note"] = v.Note
		}
		focus := map[string]any{}
		if v.Services != nil {
			focus["services"] = nonNil(v.Services)
		}
		if v.Ops != nil {
			focus["ops"] = nonNil(v.Ops)
		}
		if v.Accounts != nil {
			focus["accounts"] = nonNil(v.Accounts)
		}
		out["focus"] = focus
	} else {
		out["view"] = false
	}
	return structured(out, sessionText(sess, set))
}

// sessionText is kelso_session_info's text: the same in a few lines.
func sessionText(sess *session, set *toolSet) string {
	var b strings.Builder
	if v := sess.view; v != nil && v.Profile != "" {
		b.WriteString("Profile " + v.Profile + ".")
	} else if sess.view == nil {
		b.WriteString("No profile view: the token's whole catalog.")
	}
	if l := accountsLine(set); l != "" {
		b.WriteString(l)
	}
	if set.discovery {
		b.WriteString(" Discovery mode: find ops with " + ToolOpsSearch + ".")
	} else {
		b.WriteString(" Every op is a tool.")
	}
	for _, off := range set.notOffered(nil) {
		b.WriteString(" Not offered here: " + strings.Join(off.Ops, ", ") + ". " + off.Why + ".")
	}
	if sess.p.Session == "" {
		b.WriteString(" This token has no work session.")
	}
	return strings.TrimSpace(b.String())
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// fields is an op's compact signature: the required input properties in the schema's order, then the optional ones by
// name in brackets, each with its type (36 The agent catalog, simplified).
func fields(raw json.RawMessage) string {
	var s struct {
		Properties map[string]struct {
			Type any `json:"type"`
		} `json:"properties"`
		Required []string `json:"required"`
	}
	if json.Unmarshal(raw, &s) != nil || len(s.Properties) == 0 {
		return "-"
	}
	typ := func(name string) string {
		switch t := s.Properties[name].Type.(type) {
		case string:
			return name + ":" + t
		case []any:
			var ts []string
			for _, x := range t {
				if str, ok := x.(string); ok && str != "null" {
					ts = append(ts, str)
				}
			}
			return name + ":" + strings.Join(ts, "|")
		}
		return name
	}
	var parts []string
	for _, r := range s.Required {
		if _, ok := s.Properties[r]; ok {
			parts = append(parts, typ(r))
		}
	}
	var opt []string
	for n := range s.Properties {
		if !slices.Contains(s.Required, n) {
			opt = append(opt, n)
		}
	}
	sort.Strings(opt)
	for _, n := range opt {
		parts = append(parts, "["+typ(n)+"]")
	}
	return strings.Join(parts, " ")
}
