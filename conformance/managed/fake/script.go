package fake

import (
	"net/http"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
)

// Script is the answers prepared with managed.NextAnswer. The fake takes them, and so does what stands in front of a real
// gateway in a test.
type Script []managed.Answer

// Take takes the next prepared answer for a request, which has one of the names, if it is a raw one or not, as asked.
func (s *Script) Take(raw bool, e *managed.Entry, names ...string) *managed.Answer {
	for i, a := range *s {
		if slices.Contains(names, a.Operation) {
			if !raw && a.User != "" && (a.User != e.User || a.Workspace != e.Workspace) {
				continue
			}
			if (a.Raw != nil) != raw {
				return nil // its turn comes at the other place
			}
			if (*s)[i].Times--; (*s)[i].Times <= 0 {
				*s = slices.Delete(*s, i, i+1)
			}
			return &a
		}
	}
	return nil
}

// Refuse writes the refusal a asks for, in the form of the token endpoint or of every other one, and returns the status.
// History is the gateway's and pasts are its earlier ones, oldest first.
func Refuse(w http.ResponseWriter, a *managed.Answer, token bool, history string, pasts []string) int {
	bad := scripted(a, history, pasts).finish(history)
	if token {
		return bad.writeOAuth(w)
	}
	return bad.writeProblem(w)
}

func (g *Gateway) script(a *managed.Answer) *refusal {
	return g.finish(scripted(a, g.s.History, g.pasts))
}

func scripted(a *managed.Answer, history string, pasts []string) *refusal {
	bad := &refusal{code: problem.Code(a.Code), detail: a.Detail, canPass: a.CanPass}
	if bad.detail == "" { // these always have one
		bad.detail = map[problem.Code]string{problem.AssertionInvalid: "exp", problem.WorkspaceSuspended: "by_operator",
			problem.WorkspaceDeleting: "by_operator", problem.CeilingDenied: "ops:write", problem.AppLimitReached: "users"}[bad.code]
	}
	switch a.History {
	case "":
	case "current":
		bad.history = history
	case "previous":
		if len(pasts) > 0 {
			bad.history = pasts[len(pasts)-1]
			break
		}
		fallthrough
	case "unseen":
		bad.history = "hst_" + managed.Random(26)
	default:
		bad.history = "none"
	}
	return bad
}
