package managed

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Work keys (37 Which work session a token has), and the agents whose sessions they separate.

const mintScope = "agents:mint"

// workCeiling lets the app derive agents' tokens too.
func (r *run) workCeiling() {
	c := ceiling()
	c.Scopes = append(c.Scopes, mintScope)
	r.order(Order{Do: SetCeiling, App: r.App.ClientID, Ceiling: c})
}

// worked asks for a user's token for a piece of work, "" for none.
func (r *run) worked(ws, user, scope, key string) answer {
	return r.token("token of "+user+" for a piece of work", func() url.Values {
		f := r.userForm(r.App, r.App.Act, r.assertion(r.App, r.App.Act, ws, user, scope, nil))
		if key != "" {
			f.Set("kelso_work", key)
		}
		return f
	})
}

// working is worked with the state the answer has to have, and returns the token and the session.
func (r *run) working(ws, user, key, state string) (access, session string) {
	a := r.is(r.worked(ws, user, allScopes+" "+mintScope, key), http.StatusOK)
	r.check(a.text("kelso_session") != "", "%s: no kelso_session", a.what)
	r.check(a.text("kelso_work_state") == state, "%s: the work is %q, want %q", a.what, a.text("kelso_work_state"), state)
	return a.text("access_token"), a.text("kelso_session")
}

// helper is an agent of a user, with a key of its own.
type helper struct {
	id  string
	key *Key
}

func (r *run) helper(access string) helper {
	key, err := NewKey("", "ES256")
	r.must(err, "agent's key")
	return helper{r.is(r.api(access, post, "/v1/agents", object{"name": "helper-" + Random(6), "jkt": key.Public.Thumbprint()}), http.StatusCreated).text("id"), key}
}

// derive exchanges a user's token for one of the agent's.
func (r *run) derive(access string, h helper, session string) answer {
	u := r.url("/oauth2/token")
	return r.send("agent's token", "oauthToken", post, u, func(nonce string) (http.Header, []byte) {
		now := time.Now().Unix()
		public := h.key.Public
		public.Kid = ""
		actor, err := h.key.Sign(map[string]any{"typ": "kelso-actor+jwt", "alg": h.key.Alg, "jwk": public},
			map[string]any{"sub": h.id, "aud": u.String(), "iat": now, "exp": now + 50, "jti": jti(), "cnf": object{"jkt": h.key.Public.Thumbprint()}})
		r.must(err, "actor token")
		f := r.manageForm(r.App, r.App.Act)
		for k, v := range map[string]string{"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "scope": "ops:read", // #nosec G101 -- names, no credentials
			"subject_token": access, "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
			"actor_token": actor, "actor_token_type": "urn:ietf:params:oauth:token-type:jwt", "kelso_session": session, "resource": r.URL + "/v1"} {
			f.Set(k, v)
		}
		return http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Dpop": {r.proofFor(r.dpop, post, u, access, nonce, nil)}}, []byte(f.Encode())
	})
}

func (r *run) agents(access string, h helper) string {
	s := r.is(r.derive(access, h, "child"), http.StatusOK).text("kelso_session")
	r.check(s != "", "an agent's token without a session")
	return s
}

func caseWork(r *run) {
	r.workCeiling()
	ws := r.workspace()
	chat, other := "chat."+Random(20)+"_~-A", "chat."+Random(20)+"_~-B"

	// The product begins a piece of work until an agent's token exists, and a lost answer hides nothing.
	access, own := r.working(ws, "u1", chat, "new")
	_, again := r.working(ws, "u1", chat, "new")
	r.check(own == again, "two tokens for one piece of work have different sessions")
	h := r.helper(access)
	agents := r.agents(access, h)
	r.check(agents != own, "an agent works in the session of the user's own token")
	access, _ = r.working(ws, "u1", chat, "continued")
	r.check(r.agents(access, h) == agents, "an agent's next token is in another session of the same work")
	r.check(r.agents(access, r.helper(access)) == agents, "another agent of the same work has another session")

	seen := map[string]string{agents: "the same work"}
	begins := func(what, user, key, state string) {
		access, _ := r.working(ws, user, key, state)
		s := r.agents(access, r.helper(access))
		r.check(seen[s] == "", "agents of %s share the session of %s", what, seen[s])
		seen[s] = what
	}
	begins("another key", "u1", other, "new")
	begins("no key", "u1", "", "")
	begins("another user's equal key", "u2", chat, "new")
	r.working(ws, "u1", "", "")
	ws = r.workspace()
	begins("an equal key in another workspace", "u1", chat, "new")

	a := r.derive(access, h, "new")
	r.check(a.status == http.StatusBadRequest && a.text("code") == "insufficient_scope" && a.text("detail") == "kelso_session",
		"an agent begins a session of its own: status %d %s", a.status, a.text("code"))

	for what, key := range map[string]string{"short": strings.Repeat("a", 15), "long": strings.Repeat("a", 129), "with a space": "chat 0123456789abcdef",
		"with a slash": "chat/0123456789abcdef", "with a letter of two bytes": "chät-0123456789abcdef"} {
		r.refusedWork(r.worked(ws, "u1", "ops:read", key), "a key that is "+what, key)
	}
	r.working(ws, "u1", strings.Repeat("a", 16), "new")
	r.working(ws, "u1", strings.Repeat("a", 128), "new")
	r.refusedWork(r.token("a key for a management token", func() url.Values {
		f := r.manageForm(r.App, r.App.Manage)
		f.Set("kelso_work", chat)
		return f
	}), "a key beside client_credentials", chat)
}

func (r *run) refusedWork(a answer, what, key string) {
	r.check(a.status == http.StatusBadRequest && a.text("error") == "invalid_request" && a.text("code") == "invalid_input" &&
		a.text("detail") == "kelso_work" && a.body["can_pass"] == false, "%s isn't refused as invalid_input: status %d %s", what, a.status, a.text("code"))
	r.check(!strings.Contains(a.raw, key), "the refusal of %s repeats it", what)
}

// The end of a session doesn't end the work, and only time without a request lets kelso forget the key.
func caseWorkOverTime(r *run) {
	r.workCeiling()
	ws := r.workspace()
	chat := "chat-" + Random(20)
	access, own := r.working(ws, "u1", chat, "new")
	h := r.helper(access)
	agents := r.agents(access, h)
	r.order(Order{Do: Advance, Seconds: 8 * day})
	access, next := r.working(ws, "u1", chat, "continued")
	r.check(next != own && r.agents(access, h) != agents, "a session lives longer than 7 days")
	r.order(Order{Do: Advance, Seconds: 89 * day})
	r.working(ws, "u1", chat, "continued")
	r.order(Order{Do: Advance, Seconds: 91 * day})
	r.working(ws, "u1", chat, "new")
}

// What a key had read after the backup is lost. So every key is new again, and the product names a starting taint.
func caseWorkRestored(r *run) {
	r.workCeiling()
	ws := r.workspace()
	chat := "chat-" + Random(20)
	access, _ := r.working(ws, "u1", chat, "new")
	r.agents(access, r.helper(access))
	r.working(ws, "u1", chat, "continued")
	r.operator(Backup)
	r.operator(Rollback)
	r.operator(Start)
	r.working(ws, "u1", chat, "new")
}
