package managed

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Gateway runs every case of GatewayCases against a gateway and returns what it found.
func Gateway(ctx context.Context, t Target) ([]Failure, error) {
	contract, err := LoadContract()
	if err != nil {
		return nil, err
	}
	if t.URL == "" || t.HTTP == nil || t.Operator == nil || t.App.Spare == nil || t.Other.Manage == nil {
		return nil, errors.New("a target needs URL, HTTP, ReturnURL, Operator and both apps' keys")
	}
	dpop, err := NewKey("", "ES256")
	if err != nil {
		return nil, err
	}
	nonces := map[string]string{}
	return runCases(ctx, GatewayCases, func(r *run) {
		r.Target, r.contract, r.dpop, r.nonces = t, contract, dpop, nonces
		for _, a := range []Credentials{t.App, t.Other} {
			r.order(Order{Do: Start, App: a.ClientID})
			r.order(Order{Do: SetCeiling, App: a.ClientID, Ceiling: ceiling()})
		}
		for _, do := range []string{See, Release, BrokerOn, ReadLog} {
			r.operator(do)
		}
	}), nil
}

// ceiling allows what the cases use; outward actions ask. It is a product's default too.
func ceiling() *Ceiling {
	return &Ceiling{Scopes: strings.Fields(allScopes), Connectors: []string{"github"},
		Permissions: map[string]string{"read": "allow", "write": "allow", "outward": "ask", "high_risk": "ask"}}
}

const (
	get, post, put, del = http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete
	day                 = 24 * 60 * 60
)

// GatewayCases are the rules of design 37 that can be seen from outside.
var GatewayCases = []Case{
	{"discovery", caseDiscovery}, {"key sets", caseKeySets}, {"client authentication", caseClient}, {"proof", caseProof},
	{"assertion", caseAssertion}, {"token expiry", caseExpiry}, {"ownership", caseOwnership}, {"stop", caseStop},
	{"no live check", caseBlind}, {"creating", caseCreating}, {"suspending", caseSuspending}, {"deleting", caseDeleting},
	{"deleting at once", caseWithoutGrace}, {"users", caseUsers}, {"ceiling", caseCeiling}, {"policy", casePolicy},
	{"hourly limits", caseLimits}, {"a call and its outcome", caseCall}, {"events", caseEvents}, {"connecting", caseConnecting}, {"choosing how to sign in", caseSignInChoice}, {"own accounts and identity", caseAccountReads},
	{"the link", caseLink}, {"a stranger's browser", caseStranger}, {"another person completes", caseOtherPerson},
	{"the code's deadline", caseCodeDeadline}, {"a sign-in that fails", caseSignInFails}, {"reconnecting", caseReconnecting},
	{"an account the operator limits", caseLimitedAccount},
	{"two sign-ins to one account", caseTwoSignIns}, {"a newer sign-in", caseNewerSignIn},
	{"two sign-ins while the broker is away", caseTwoSignInsWait}, {"disconnecting while a sign-in waits", caseDisconnectWhileWaiting},
	{"catalog and watch kinds", caseCatalog},
	{"broker away", caseBrokerAway}, {"a suspension ends open work", caseOpenWork}, {"retiring a key", caseRetire},
	{"work keys", caseWork}, {"work keys over time", caseWorkOverTime}, {"work keys after a restore", caseWorkRestored},
	{"a restored backup", caseRestored},
}

func caseDiscovery(r *run) {
	a := r.is(r.send("discovery", "getDiscovery", get, r.url("/.well-known/kelso"), func(string) (http.Header, []byte) { return nil, nil }), http.StatusOK)
	features, _ := a.body["features"].([]any)
	for _, f := range []string{"managed_workspaces", "connect_sessions", "user_assertion_v1"} {
		r.check(slices.Contains(features, any(f)), "features has no %s", f)
	}
	list := r.is(r.manage(get, "", nil), http.StatusOK)
	r.check(a.text("history") != "" && a.text("history") == list.text("history"), "discovery and the list have different histories")
}

func caseKeySets(r *run) {
	r.refused(r.token("management token with an act key", func() url.Values { return r.manageForm(r.App, r.App.Act) }), "invalid_client", "")
	ws := r.workspace()
	r.refused(r.token("user token with a manage key", func() url.Values {
		return r.userForm(r.App, r.App.Manage, r.assertion(r.App, r.App.Act, ws, "u1", "ops:read", nil))
	}), "invalid_client", "")
	a := r.api(r.acting(ws, "u1"), get, "/v1/managed-workspaces/"+ws, nil)
	r.refused(a, "unauthenticated", "") // of another workspace than home
	a = r.api(r.managing(r.App), get, "/v1/connections", nil)
	r.check(a.status == http.StatusForbidden, "a management token opens a user's route: status %d", a.status)
}

func caseClient(r *run) {
	try := func(what string, jwt func() string) {
		r.refused(r.token(what, func() url.Values {
			f := r.manageForm(r.App, r.App.Manage)
			f.Set("client_assertion", jwt())
			return f
		}), "invalid_client", "")
	}
	try("client assertion with another key's signature", func() string {
		wrong := *r.Other.Manage
		wrong.Public.Kid = r.App.Manage.Public.Kid
		return r.clientJWT(r.App, &wrong, nil)
	})
	try("client assertion for another audience", func() string {
		return r.clientJWT(r.App, r.App.Manage, func(c map[string]any) { c["aud"] = r.URL + "/oauth2/token" })
	})
	try("client assertion that has just expired", func() string {
		return r.clientJWT(r.App, r.App.Manage, func(c map[string]any) {
			now := time.Now().Unix()
			c["iat"], c["exp"] = now-60, now-1
		})
	})
	once := r.clientJWT(r.App, r.App.Manage, nil)
	first := true
	r.is(r.token("client assertion", func() url.Values {
		f := r.manageForm(r.App, r.App.Manage)
		if !first { // a nonce was asked for
			once = r.clientJWT(r.App, r.App.Manage, nil)
		}
		first = false
		f.Set("client_assertion", once)
		return f
	}), http.StatusOK)
	try("client assertion used twice", func() string { return once })
}

func caseProof(r *run) {
	token, other := r.managing(r.App), r.managing(r.App)
	u := r.url("/v1/managed-workspaces")
	try := func(what string, make func(nonce string) string) {
		a := r.send(what, "listManagedWorkspaces", get, u, func(nonce string) (http.Header, []byte) {
			return http.Header{"Authorization": {"DPoP " + token}, "Dpop": {make(nonce)}}, nil
		})
		r.refused(a, "unauthenticated", "")
	}
	r.is(r.api(token, get, "/v1/managed-workspaces", nil), http.StatusOK)
	stranger, err := NewKey("", "EdDSA")
	r.must(err, "key")
	edit := func(k string, v any) func(string) string {
		return func(n string) string {
			return r.proofFor(r.dpop, get, u, token, n, func(c map[string]any) { c[k] = v })
		}
	}
	try("proof with another key", func(n string) string { return r.proofFor(stranger, get, u, token, n, nil) })
	try("proof signed by another key", func(n string) string {
		forged := *stranger
		forged.Public, forged.Alg = r.dpop.Public, stranger.Alg
		return r.proofFor(&forged, get, u, token, n, nil)
	})
	try("proof for another method", edit("htm", post))
	try("proof for another address", edit("htu", u.String()+"/x"))
	try("proof for another token", edit("ath", Hash(other)))
	try("no proof", func(string) string { return "" })
	p := r.proofFor(r.dpop, get, u, token, r.nonces["api"], nil)
	r.is(r.send("proof", "listManagedWorkspaces", get, u, func(string) (http.Header, []byte) {
		return http.Header{"Authorization": {"DPoP " + token}, "Dpop": {p}}, nil
	}), http.StatusOK)
	try("proof used twice", func(string) string { return p })
}

func caseAssertion(r *run) {
	ws := r.workspace()
	now := time.Now().Unix()
	try := func(what, detail string, key *Key, edit func(h, c map[string]any)) {
		r.refused(r.token(what, func() url.Values {
			return r.userForm(r.App, r.App.Act, r.assertion(r.App, key, ws, "u1", "ops:read", edit))
		}), "assertion_invalid", detail)
	}
	head := func(k string, v any) func(h, c map[string]any) { return func(h, _ map[string]any) { h[k] = v } }
	claim := func(k string, v any) func(h, c map[string]any) { return func(_, c map[string]any) { c[k] = v } }
	try("assertion of type JWT", "typ", r.App.Act, head("typ", "JWT"))
	try("assertion of the next version", "typ", r.App.Act, head("typ", "kelso-user-assertion-v2+jwt"))
	try("assertion without a signature", "alg", r.App.Act, head("alg", "none"))
	try("assertion with a manage key", "kid", r.App.Manage, nil)
	otherDetail := "kid"
	// A kid belongs to its app. The same spelling in another app selects our key, then fails its signature.
	if r.Other.Act.Public.Kid == r.App.Act.Public.Kid || r.App.Spare != nil && r.Other.Act.Public.Kid == r.App.Spare.Public.Kid {
		otherDetail = "signature"
	}
	try("assertion with another app's key", otherDetail, r.Other.Act, nil)
	forged := *r.Other.Act
	forged.Public.Kid = r.App.Act.Public.Kid
	try("assertion signed by another key", "signature", &forged, nil)
	try("assertion with a header member more", "claims", r.App.Act, head("jku", "https://keys.example"))
	try("assertion with a claim more", "claims", r.App.Act, claim("act", object{"sub": "u2"}))
	try("assertion of another issuer", "iss", r.App.Act, claim("iss", r.Other.ClientID))
	try("assertion for another audience", "aud", r.App.Act, claim("aud", r.URL+"/oauth2/token"))
	try("assertion for an e-mail address", "sub", r.App.Act, claim("sub", "person@example.com"))
	try("assertion without a workspace", "wsp", r.App.Act, func(_, c map[string]any) { delete(c, "wsp") })
	try("assertion without a scope", "scope", r.App.Act, claim("scope", ""))
	try("assertion from the future", "iat", r.App.Act, func(_, c map[string]any) { c["iat"], c["exp"] = now+60, now+90 })
	try("assertion for too long", "exp", r.App.Act, claim("exp", now+400))
	try("assertion that has expired", "exp", r.App.Act, func(_, c map[string]any) { c["iat"], c["exp"] = now-120, now-60 })
	try("assertion with a short jti", "jti", r.App.Act, claim("jti", "short"))

	once := r.assertion(r.App, r.App.Act, ws, "u1", "ops:read", nil)
	form := func() url.Values { return r.userForm(r.App, r.App.Act, once) }
	r.is(r.token("assertion", form), http.StatusOK)
	r.refused(r.token("assertion used twice", form), "assertion_invalid", "jti")

	a := r.token("a scope beside the assertion", func() url.Values {
		f := r.userForm(r.App, r.App.Act, r.assertion(r.App, r.App.Act, ws, "u1", "ops:read", nil))
		f.Set("scope", "ops:read ops:write")
		return f
	})
	r.check(a.status == http.StatusBadRequest, "a scope beside the assertion: status %d", a.status)
	a = r.is(r.exchange(r.App, ws, "u1", "ops:read"), http.StatusOK)
	r.check(a.body["refresh_token"] == nil && a.text("token_type") == "DPoP" && a.text("history") != "" && a.text("scope") == "ops:read",
		"the token answer isn't a DPoP token with this scope, a history and no refresh token")
	act := a.text("access_token")
	me := r.is(r.api(act, get, "/v1/me", nil), http.StatusOK)
	user := r.is(r.manage(get, "/"+ws+"/users/u1", nil), http.StatusOK).text("id")
	r.check(me.text("workspace") == ws && me.text("principal") == user, "the user token describes another identity")
	r.check(len(r.is(r.api(act, get, "/v1/connections", nil), http.StatusOK).items()) == 0, "an unconnected user sees accounts")
	r.refused(r.api(act, get, "/v1/connections/con_"+strings.Repeat("a", 26), nil), "not_found", "")

}

func caseExpiry(r *run) {
	ws := r.workspace()
	token := r.acting(ws, "u1")
	r.is(r.api(token, get, "/v1/connections", nil), http.StatusOK)
	r.order(Order{Do: Advance, Seconds: 60 * 60})
	r.refused(r.api(token, get, "/v1/connections", nil), "unauthenticated", "")
}

func caseOwnership(r *run) {
	ws := r.workspace()
	foreign := func(method, path string, body any) answer {
		return r.api(r.managing(r.Other), method, "/v1/managed-workspaces"+path, body)
	}
	r.refused(foreign(get, "/"+ws, nil), "workspace_unknown", "")
	r.refused(foreign(post, "/"+ws+"/suspend", nil), "workspace_unknown", "")
	r.refused(foreign(del, "/"+ws, nil), "workspace_unknown", "")
	r.refused(foreign(put, "/"+ws+"/users/u9", nil), "workspace_unknown", "")
	r.refused(foreign(get, "/connectors?workspace="+ws, nil), "workspace_unknown", "")
	r.refused(r.exchange(r.Other, ws, "u1", "ops:read"), "workspace_unknown", "")
	r.refused(r.exchange(r.App, "wsp_"+strings.Repeat("a", 26), "u1", "ops:read"), "workspace_unknown", "")
	for _, w := range r.is(foreign(get, "", nil), http.StatusOK).items() {
		r.check(w["id"] != ws, "the list shows another app's workspace")
	}
	// Whatever else is wrong, the answer tells nothing about a workspace of another app.
	r.order(Order{Do: Suspend, Workspace: ws})
	r.refused(r.exchange(r.Other, ws, "nobody", "ops:read"), "workspace_unknown", "")
	r.order(Order{Do: Resume, Workspace: ws})
	token := r.managing(r.Other)
	r.order(Order{Do: Stop, App: r.Other.ClientID})
	r.refused(r.api(token, get, "/v1/managed-workspaces/"+ws, nil), "workspace_unknown", "")
	r.refused(r.exchange(r.Other, ws, "u1", "ops:read"), "workspace_unknown", "")
}

func caseStop(r *run) {
	ws := r.workspace()
	manage, act := r.managing(r.App), r.acting(ws, "u1")
	// A stopped app cannot read its workspace, and a short stop does not end the token permanently.
	r.is(r.api(act, get, "/v1/catalog", nil), http.StatusOK)
	r.operator(Stop)
	r.refused(r.exchange(r.App, ws, "u1", "ops:read"), "app_stopped", "")
	r.refused(r.token("management token", func() url.Values { return r.manageForm(r.App, r.App.Manage) }), "app_stopped", "")
	r.refused(r.api(manage, get, "/v1/managed-workspaces/"+ws, nil), "app_stopped", "")
	r.refused(r.api(manage, get, "/v1/managed-workspaces", nil), "app_stopped", "")
	r.refused(r.api(act, get, "/v1/catalog", nil), "app_stopped", "")
	r.operator(Start)
	r.is(r.api(act, get, "/v1/catalog", nil), http.StatusOK)
}

func caseBlind(r *run) {
	ws := r.workspace()
	manage, act := r.managing(r.App), r.acting(ws, "u1")
	r.operator(Blind)
	r.refused(r.exchange(r.App, ws, "u1", "ops:read"), "check_unavailable", "")
	r.refused(r.api(manage, get, "/v1/managed-workspaces/"+ws, nil), "check_unavailable", "")
	r.refused(r.api(act, get, "/v1/connections", nil), "check_unavailable", "")
	r.operator(See)
}

func caseCreating(r *run) {
	r.operator(Hold)
	id := "suite-" + Random(12)
	a := r.is(r.manage(post, "", object{"external_id": id, "policy": object{"write": "ask"}}), http.StatusAccepted)
	ws := a.text("id")
	r.check(a.text("state") == "creating" && a.object("policy")["write"] == "ask" && a.object("policy")["read"] == "allow",
		"a new workspace is %s with policy %v", a.text("state"), a.object("policy"))
	r.is(r.manage(put, "/"+ws+"/users/u1", nil), http.StatusCreated)
	r.refused(r.exchange(r.App, ws, "u1", "ops:read"), "workspace_creating", "")
	r.refused(r.manage(post, "/"+ws+"/suspend", nil), "workspace_creating", "")
	s := r.session(ws, "u1")
	b := r.browser()
	b.open(s.text("url"))
	r.check(b.code == http.StatusOK && !strings.Contains(b.page, `value="start"`), "the page doesn't wait for the workspace")
	r.order(Order{Do: Advance, Seconds: 60})
	r.operator(Release)
	b.open(s.text("url"))
	b.signIn(octocat)

	again := r.is(r.manage(post, "", object{"external_id": id, "policy": object{"write": "deny"}}), http.StatusOK)
	r.check(again.text("id") == ws && again.object("policy")["write"] == "ask", "creating it again changes the workspace or makes another")
	found := r.is(r.manage(get, "?external_id="+id, nil), http.StatusOK).items()
	r.check(len(found) == 1 && found[0]["id"] == ws, "the workspace isn't found by its external_id")
	r.refusedInput(r.manage(post, "", object{"external_id": "person@example.com"}))
	r.refusedInput(r.manage(post, "", object{"external_id": id, "name": "Customer"}))
}

// refusedInput checks a request that doesn't fit the contract.
func (r *run) refusedInput(a answer) {
	r.check(a.status == http.StatusBadRequest && a.text("code") == "invalid_input", "%s: status %d %s, want 400 invalid_input", a.what, a.status, a.text("code"))
}

func caseSuspending(r *run) {
	ws := r.workspace()
	act := r.acting(ws, "u1")
	a := r.is(r.manage(post, "/"+ws+"/suspend", nil), http.StatusOK)
	r.check(a.text("state") == "suspended" && a.text("suspended_by") == "by_app", "after suspending: %s %s", a.text("state"), a.text("suspended_by"))
	r.is(r.manage(post, "/"+ws+"/suspend", nil), http.StatusOK)
	r.refused(r.exchange(r.App, ws, "u1", "ops:read"), "workspace_suspended", "by_app")
	r.refused(r.api(act, get, "/v1/connections", nil), "workspace_suspended", "by_app")
	r.refused(r.manage(post, "/"+ws+"/connect-sessions", object{"user": "u1", "connector": "github", "return_url": r.ReturnURL,
		"state": sessionState}), "workspace_suspended", "by_app")
	r.order(Order{Do: Suspend, Workspace: ws})
	r.refused(r.exchange(r.App, ws, "u1", "ops:read"), "workspace_suspended", "by_operator")
	r.refused(r.manage(post, "/"+ws+"/resume", nil), "workspace_suspended", "by_operator")
	r.order(Order{Do: Resume, Workspace: ws})
	a = r.is(r.manage(get, "/"+ws, nil), http.StatusOK)
	r.check(a.text("suspended_by") == "by_app", "the operator's resuming lifts the app's own suspension")
	a = r.is(r.manage(post, "/"+ws+"/resume", nil), http.StatusOK)
	r.check(a.text("state") == "active", "after resuming: %s", a.text("state"))
	r.is(r.api(act, get, "/v1/connections", nil), http.StatusOK)
}

func caseDeleting(r *run) {
	ws := r.workspace()
	external := r.is(r.manage(get, "/"+ws, nil), http.StatusOK).text("external_id")
	act := r.acting(ws, "u1")
	con := r.connected(ws, "u1", octocat)
	a := r.is(r.manage(del, "/"+ws, nil), http.StatusAccepted)
	until := a.text("restorable_until")
	r.check(a.text("state") == "deleting" && a.text("deleted_by") == "by_app" && until != "", "after deleting: %v", a.body)
	r.check(a.text("external_id") == external, "a workspace that can be restored has no external_id")
	refusal := r.refused(r.exchange(r.App, ws, "u1", "ops:read"), "workspace_deleting", "by_app")
	r.check(refusal.body["can_pass"] == true, "can_pass is false while the workspace can be restored")
	r.refused(r.api(act, get, "/v1/connections", nil), "workspace_deleting", "by_app")
	r.refused(r.manage(put, "/"+ws+"/users/u3", nil), "workspace_deleting", "by_app")
	r.order(Order{Do: Advance, Seconds: day})
	a = r.is(r.manage(del, "/"+ws, nil), http.StatusAccepted)
	r.check(a.text("restorable_until") == until, "deleting again moves the grace period")
	a = r.is(r.manage(post, "/"+ws+"/restore", nil), http.StatusOK)
	r.check(a.text("state") == "active", "after restoring: %s", a.text("state"))
	c := r.connection(ws, con)
	r.check(c["state"] == "destroyed", "restoring brings a credential back: %v", c["state"])
	kept := c["backup_days"]

	r.order(Order{Do: Delete, Workspace: ws})
	r.refused(r.manage(post, "/"+ws+"/restore", nil), "workspace_deleting", "by_operator")
	r.order(Order{Do: Advance, Seconds: 8 * day})
	r.gone(ws, external)
	proof := r.is(r.manage(get, "/"+ws, nil), http.StatusOK).body["backup_days"]
	r.check(proof == kept, "the destroyed connection says backups are kept %v days, its workspace %v", kept, proof)
}

// connection reads one from the list.
func (r *run) connection(ws, id string) map[string]any {
	list := r.is(r.manage(get, "/"+ws+"/connections", nil), http.StatusOK).items()
	i := slices.IndexFunc(list, func(c map[string]any) bool { return c["id"] == id })
	r.check(i >= 0, "the connection isn't listed")
	return list[i]
}

// gone checks a deleted workspace: its proof, and what it answers. Nothing knows its external_id any more.
func (r *run) gone(ws, external string) {
	a := r.is(r.manage(get, "/"+ws, nil), http.StatusOK)
	r.check(a.text("state") == "deleted" && a.text("credentials") == "destroyed" && a.text("credentials_destroyed_at") != "" && a.text("rows_removed_at") != "",
		"a deleted workspace has no proof: %v", a.body)
	r.refused(r.exchange(r.App, ws, "u1", "ops:read"), "workspace_deleted", "")
	r.refused(r.manage(get, "/"+ws+"/connections", nil), "workspace_deleted", "")
	r.refused(r.manage(post, "/"+ws+"/restore", nil), "workspace_deleted", "")
	list := r.is(r.manage(get, "?state=deleted", nil), http.StatusOK).items()
	i := slices.IndexFunc(list, func(w map[string]any) bool { return w["id"] == ws })
	r.check(i >= 0, "the deleted workspace isn't in the list")
	for _, m := range []map[string]any{a.body, r.is(r.manage(del, "/"+ws, nil), http.StatusOK).body, list[i]} {
		_, named := m["external_id"]
		r.check(!named, "a deleted workspace still has its external_id: %v", m)
	}
	found := r.is(r.manage(get, "?external_id="+external, nil), http.StatusOK).items()
	r.check(len(found) == 0, "a deleted workspace is still found by its external_id: %v", found)
	again := r.is(r.manage(post, "", object{"external_id": external}), http.StatusAccepted)
	r.check(again.text("id") != ws, "a new workspace has the id of a deleted one")
	r.is(r.manage(del, "/"+ws, nil), http.StatusOK)
	found = r.is(r.manage(get, "?external_id="+external, nil), http.StatusOK).items()
	r.check(len(found) == 1 && found[0]["id"] == again.text("id") && found[0]["state"] != "deleting",
		"deleting the old workspace again changes the new one: %v", found)
}

func caseWithoutGrace(r *run) {
	ws := r.workspace()
	external := r.is(r.manage(get, "/"+ws, nil), http.StatusOK).text("external_id")
	r.refused(r.manage(del, "/"+ws+"?grace=none", nil), "ceiling_denied", "grace")
	c := ceiling()
	c.WithoutGrace = true
	r.order(Order{Do: SetCeiling, Ceiling: c})
	r.is(r.manage(del, "/"+ws+"?grace=none", nil), http.StatusAccepted)
	r.gone(ws, external)
}

func caseUsers(r *run) {
	ws := r.workspace()
	path := "/" + ws + "/users/u1"
	first := r.is(r.manage(put, path, nil), http.StatusOK)
	act := r.acting(ws, "u1")
	con := r.connected(ws, "u1", octocat)
	r.refused(r.exchange(r.App, ws, "nobody", "ops:read"), "user_unknown", "")

	r.order(Order{Do: Disable, Workspace: ws, User: "u1"})
	r.refused(r.exchange(r.App, ws, "u1", "ops:read"), "user_disabled", "")
	r.refused(r.api(act, get, "/v1/connections", nil), "user_disabled", "")
	r.is(r.manage(get, path, nil), http.StatusOK)
	r.order(Order{Do: Enable, Workspace: ws, User: "u1"})
	r.is(r.api(act, get, "/v1/connections", nil), http.StatusOK)

	gone := r.is(r.manage(del, path, nil), http.StatusOK)
	r.check(gone.text("id") == first.text("id") && gone.text("removed_at") != "", "removing answers with %v", gone.body)
	r.refused(r.exchange(r.App, ws, "u1", "ops:read"), "user_unknown", "")
	r.refused(r.api(act, get, "/v1/connections", nil), "user_unknown", "")
	r.refused(r.manage(get, path, nil), "user_unknown", "")
	left := r.connection(ws, con)
	r.check(left["state"] == "destroyed", "removing a user leaves a credential")
	access, _ := left["service_access"].(map[string]any)
	r.check(access["state"] == "not_attempted" && access["reason"] == "user_removed", "removing a user states the service outcome %v", access)
	r.is(r.manage(del, path, nil), http.StatusOK)
	r.refused(r.manage(del, "/"+ws+"/users/nobody", nil), "user_unknown", "")

	next := r.is(r.manage(put, path, nil), http.StatusCreated)
	r.check(next.text("id") != first.text("id"), "a new user has the kelso id of a removed one")
	r.check(len(r.is(r.api(r.acting(ws, "u1"), get, "/v1/connections", nil), http.StatusOK).items()) == 0, "a new user has the connections of a removed one")
	r.refusedInput(r.manage(put, "/"+ws+"/users/person@example.com", nil))
}

func caseCeiling(r *run) {
	ws := r.workspace()
	con := r.connected(ws, "u1", octocat)
	act := r.acting(ws, "u1")
	op := "/v1/connections/" + con + "/ops/github.issue.get"
	r.is(r.api(act, post, op, object{}), http.StatusOK)
	r.refused(r.exchange(r.App, ws, "u1", "ops:read admin:audit"), "ceiling_denied", "admin:audit")
	a := r.manage("PATCH", "/"+ws, object{"policy": object{"read": "ask", "outward": "allow"}})
	r.refused(a, "ceiling_denied", "outward")
	r.check(r.is(r.manage(get, "/"+ws, nil), http.StatusOK).object("policy")["read"] == "allow", "a refused policy was set in part")
	r.refused(r.manage(post, "/"+ws+"/connect-sessions", object{"user": "u1", "connector": "slack", "return_url": r.ReturnURL,
		"state": sessionState}), "ceiling_denied", "slack")

	c := ceiling()
	c.Scopes = []string{"ops:write"}
	r.order(Order{Do: SetCeiling, Ceiling: c})
	r.refused(r.api(act, post, op, object{}), "ceiling_denied", "ops:read")
	c = ceiling()
	c.Connectors = nil
	r.order(Order{Do: SetCeiling, Ceiling: c})
	r.refused(r.api(act, post, op, object{}), "ceiling_denied", "github")
	for _, query := range []string{"", "?workspace=" + ws} {
		for _, k := range r.is(r.manage(get, "/connectors"+query, nil), http.StatusOK).items() {
			r.check(k["offered"] == false && k["not_offered"] != nil, "a connector outside the ceiling is offered")
		}
	}
	r.order(Order{Do: SetCeiling, Ceiling: ceiling()})
	for _, k := range r.is(r.manage(get, "/connectors", nil), http.StatusOK).items() {
		r.check(k["connector"] != "github" || k["offered"] == nil, "without a workspace a connector's availability is guessed")
	}
	for _, k := range r.is(r.manage(get, "/connectors?workspace="+ws, nil), http.StatusOK).items() {
		r.check(k["connector"] != "github" || k["offered"] == true && k["oauth_app"] != nil, "a connector that works in the workspace isn't offered")
	}
}

func casePolicy(r *run) {
	ws := r.workspace()
	con := r.connected(ws, "u1", octocat)
	act := r.acting(ws, "u1")
	op := func(name string) answer {
		return r.api(act, post, "/v1/connections/"+con+"/ops/"+name, object{"title": "x"})
	}
	r.operatorLog()
	a := r.is(op("github.issue.create"), http.StatusAccepted)
	r.check(r.ran("github.issue.create") == 0, "an action that asks was sent before anybody decided")
	id, _ := a.object("approval")["id"].(string)
	wait := "/v1/approvals/" + id + "/wait?timeout=0"
	r.check(r.is(r.api(act, get, wait, nil), http.StatusOK).object("approval")["status"] == "pending", "the requester cannot wait for its approval")
	stranger := r.acting(ws, "u2")
	r.refused(r.api(stranger, get, wait, nil), "not_found", "")
	r.refused(r.api(stranger, post, "/v1/approvals/"+id+"/cancel", nil), "not_found", "")
	cancelled := r.is(r.api(act, post, "/v1/connections/"+con+"/ops/github.issue.create", object{"owner": "octocat", "name": "hello", "title": "cancel this request"}), http.StatusAccepted).object("approval")["id"].(string)
	r.check(r.is(r.api(act, post, "/v1/approvals/"+cancelled+"/cancel", nil), http.StatusOK).text("status") == "cancelled", "the requester cannot cancel its approval")
	r.check(r.is(r.api(act, get, "/v1/approvals/"+cancelled+"/wait?timeout=0", nil), http.StatusOK).object("approval")["status"] == "cancelled", "the cancelled approval remains pending")
	r.order(Order{Do: Decide, Approval: id})
	r.check(r.ran("github.issue.create") == 1, "an approved action wasn't sent once")
	r.is(r.manage("PATCH", "/"+ws, object{"policy": object{"shortcut": "read-only"}}), http.StatusOK)
	a = op("github.issue.update")
	r.check(a.status == http.StatusForbidden && r.ran("github.issue.update") == 0, "a forbidden action: status %d", a.status)
}

func caseLimits(r *run) {
	r.order(Order{Do: Advance, Seconds: 2 * 60 * 60})
	one, two := r.workspace(), r.workspace()
	c := ceiling()
	c.Users, c.Destructions = 1, 1
	r.order(Order{Do: SetCeiling, Ceiling: c})
	r.is(r.exchange(r.App, one, "u1", "ops:read"), http.StatusOK)
	r.refused(r.exchange(r.App, one, "u2", "ops:read"), "app_limit_reached", "users")
	r.order(Order{Do: Advance, Seconds: 40 * 60})
	r.is(r.exchange(r.App, one, "u1", "ops:read"), http.StatusOK)
	r.order(Order{Do: Advance, Seconds: 40 * 60}) // the place holds for an hour from the last token, not the first
	r.refused(r.exchange(r.App, one, "u2", "ops:read"), "app_limit_reached", "users")
	r.is(r.exchange(r.App, one, "u1", "ops:read"), http.StatusOK)
	r.is(r.manage(del, "/"+one+"/users/u1", nil), http.StatusOK)
	r.is(r.manage(del, "/"+one, nil), http.StatusAccepted)
	r.refused(r.manage(del, "/"+two, nil), "app_limit_reached", "destructions")
	r.refused(r.manage(del, "/"+two+"/users/u1", nil), "app_limit_reached", "destructions")
	r.is(r.manage(post, "/"+two+"/suspend", nil), http.StatusOK)
	r.is(r.manage(post, "/"+two+"/resume", nil), http.StatusOK)
	r.order(Order{Do: Advance, Seconds: 61 * 60})
	r.is(r.exchange(r.App, two, "u2", "ops:read"), http.StatusOK)
	r.is(r.manage(del, "/"+two, nil), http.StatusAccepted)
}

func caseCall(r *run) {
	ws := r.workspace()
	con := r.connected(ws, "u1", octocat)
	user := r.is(r.manage(get, "/"+ws+"/users/u1", nil), http.StatusOK).text("id")
	second := r.is(r.manage(get, "/"+ws+"/users/u2", nil), http.StatusOK).text("id")
	path := "/v1/connections/" + con + "/ops/github.issue.update"
	call := func(key string, body object) answer {
		return r.api(r.acting(ws, "u1"), post, path, body, "Idempotency-Key", key)
	}
	r.operatorLog()
	key := jti()
	a := r.is(call(key, object{"title": "a"}), http.StatusOK)
	who := a.object("acting_user")
	r.check(who["id"] == user && who["external_id"] == "u1" && who["stated_by"] == r.App.ClientID, "acting_user is %v", who)
	// A new token of the same user: the key belongs to the user and the app.
	r.is(call(key, object{"title": "a"}), http.StatusOK)
	r.check(r.ran("github.issue.update") == 1, "a repeated Idempotency-Key ran the call again, or never")
	lookupOwn := func(user string) answer {
		return r.api(r.acting(ws, user), get, "/v1/idempotency-key", nil, "Idempotency-Key", key)
	}
	r.check(r.is(lookupOwn("u1"), http.StatusOK).text("state") == "done", "the user cannot find its request outcome")
	r.refused(lookupOwn("u2"), "not_found", "")
	other := call(key, object{"title": "b"})
	r.check(other.status == http.StatusConflict, "the key with another request: status %d", other.status)

	lookup := func(who, key string) answer {
		return r.manage(get, "/"+ws+"/outcome?user="+who, nil, "Idempotency-Key", key)
	}
	a = r.is(lookup(user, key), http.StatusOK)
	r.check(a.text("state") == "done" && a.text("status") == "ok" && a.text("history") != "", "the outcome is %v", a.body)
	for _, missing := range []answer{lookup(second, key), lookup(user, "never-used"), lookup("usr_"+strings.Repeat("a", 26), key)} {
		r.check(missing.status == http.StatusNotFound && missing.text("code") == "not_found" && missing.text("history") != "",
			"an outcome that isn't there: status %d %v", missing.status, missing.body)
	}
	r.refused(r.api(r.acting(ws, "u2"), post, path, object{}), "not_found", "")
}

func caseEvents(r *run) {
	ws := r.workspace()
	act := r.acting(ws, "u1")
	q := "/v1/subscriptions/" + r.is(r.api(act, post, "/v1/subscriptions", object{"name": "suite"}), http.StatusCreated).text("id")
	r.is(r.api(act, get, q, nil), http.StatusOK)
	r.check(len(r.is(r.api(act, get, "/v1/subscriptions", nil), http.StatusOK).items()) == 1, "the user cannot list its subscription")
	second := r.acting(ws, "u2")
	r.check(len(r.is(r.api(second, get, "/v1/subscriptions", nil), http.StatusOK).items()) == 0, "another user sees the subscription")
	r.refused(r.api(second, get, q, nil), "not_found", "")
	for _, n := range []string{"one", "two"} {
		r.order(Order{Do: Deliver, Workspace: ws, User: "u1", Event: object{"type": "issue.updated", "n": n}})
	}
	read := func() ([]any, string) {
		a := r.is(r.api(act, get, q+"/events?limit=1", nil), http.StatusOK)
		list, _ := a.body["events"].([]any)
		return list, a.text("cursor")
	}
	_, _ = read()
	list, cursor := read()
	r.check(len(list) == 1 && list[0].(map[string]any)["n"] == "one", "an event that isn't acknowledged doesn't come again")
	r.is(r.api(act, post, q+"/ack", object{"cursor": cursor}), http.StatusNoContent)
	list, _ = read()
	r.check(len(list) == 1 && list[0].(map[string]any)["n"] == "two", "after an acknowledgement the next event doesn't come")
	r.refused(r.api(r.acting(ws, "u2"), get, q+"/events", nil), "not_found", "")
}

func caseConnecting(r *run) {
	ws := r.workspace()
	b := r.browser()
	id, back := b.connect(ws, "u1", octocat)
	code := back.Get("code")
	r.check(code != "", "a success brings no code")
	a := r.read(ws, id)
	r.ended(a, "awaiting_completion", "")
	r.check(!strings.Contains(a.raw, code) && a.body["code"] == nil, "reading the session gives the code")
	list := r.is(r.manage(get, "/"+ws+"/connections", nil), http.StatusOK)
	r.check(len(list.items()) == 0 && !strings.Contains(list.raw+a.raw, octocat.Label), "the account is named before the session is completed")
	r.codeRefused(r.complete(ws, id, "wrong-code", "u1"))
	r.ended(r.read(ws, id), "awaiting_completion", "")

	a = r.is(r.complete(ws, id, code, "u1"), http.StatusOK)
	r.ended(a, "completed", "")
	account := a.object("connection")
	r.check(a.body["reconnected"] == false && account["account_id"] == octocat.Account && account["account_label"] == octocat.Label, "completed with %v", a.body)
	// GitHub's ids are its own numbers for the accounts. An app that isn't told takes them for ids that can change.
	r.check(account["account_id_steady"] == true, "a completed session doesn't say that a GitHub account's id is steady")
	for who, list := range map[string]answer{"the app's": r.manage(get, "/"+ws+"/connections", nil),
		"the user's": r.api(r.acting(ws, "u1"), get, "/v1/connections", nil)} {
		items := r.is(list, http.StatusOK).items()
		r.check(len(items) == 1 && items[0]["account_id_steady"] == true, "%s list doesn't say it: %v", who, items)
	}
	again := r.is(r.complete(ws, id, code, "u1"), http.StatusOK)
	r.check(again.object("connection")["id"] == account["id"], "completing again makes another connection")
	r.codeRefused(r.complete(ws, id, code, "u2"))
	r.codeRefused(r.complete(ws, id, "wrong-code", "u1"))
	r.ended(r.is(r.manage(del, "/"+ws+"/connect-sessions/"+id, nil), http.StatusOK), "completed", "")
	r.ended(r.read(ws, id), "completed", "")
	con, _ := account["id"].(string)
	r.is(r.api(r.acting(ws, "u1"), post, "/v1/connections/"+con+"/ops/github.issue.get", object{}), http.StatusOK)

	gone := r.is(r.manage(del, "/"+ws+"/connections/"+con, nil), http.StatusOK)
	r.check(gone.text("state") == "destroyed" && gone.object("service_access")["state"] == "not_attempted" && gone.object("service_access")["reason"] == "individual_disconnect_not_supported", "disconnecting answers with %v", gone.body)
	r.refused(r.api(r.acting(ws, "u1"), post, "/v1/connections/"+con+"/ops/github.issue.get", object{}), "not_found", "")

	bad := r.manage(post, "/"+ws+"/connect-sessions", object{"user": "u1", "connector": "github", "return_url": r.ReturnURL + "/x", "state": sessionState})
	r.refusedInput(bad)
	r.refusedInput(r.manage(post, "/"+ws+"/connect-sessions", object{"user": "u1", "connector": "github", "return_url": r.ReturnURL, "state": "short"}))
	r.refused(r.manage(get, "/"+ws+"/connect-sessions/cse_"+strings.Repeat("a", 26), nil), "not_found", "")
	r.order(Order{Do: Advance, Seconds: 8 * day})
	r.refused(r.manage(get, "/"+ws+"/connect-sessions/"+id, nil), "not_found", "")
}

func caseSignInChoice(r *run) {
	ws := r.workspace()
	list := r.is(r.manage(get, "/connectors?workspace="+ws, nil), http.StatusOK)
	create := object{"user": "u1", "connector": "github", "return_url": r.ReturnURL, "state": sessionState}
	with := func(way string) object { o := maps.Clone(create); o["sign_in"] = way; return o }
	path := "/" + ws + "/connect-sessions"
	found := false
	for _, k := range list.items() {
		ways, _ := k["sign_ins"].([]any)
		r.check((len(ways) > 0) == (k["offered"] == true), "%v is offered: %v, with %d ways to sign in", k["connector"], k["offered"], len(ways))
		defaults := 0
		for _, v := range ways {
			way, _ := v.(map[string]any)
			if way["default"] == true {
				defaults++
			}
			if id, _ := way["id"].(string); k["connector"] == "github" {
				found = true
				a := r.is(r.manage(post, path, with(id)), http.StatusCreated)
				r.check(a.text("sign_in") == id, "the session has sign_in %q, chosen was %q", a.text("sign_in"), id)
				r.check(r.read(ws, a.text("id")).text("sign_in") == id, "reading the session doesn't give the chosen sign_in")
			}
		}
		r.check(defaults <= 1, "%v has %d defaults", k["connector"], defaults)
	}
	r.check(found, "GitHub has no way to sign in")
	for _, k := range r.is(r.manage(get, "/connectors", nil), http.StatusOK).items() {
		ways, _ := k["sign_ins"].([]any)
		r.check(k["connector"] != "github" || len(ways) > 0, "without a workspace nobody learns what GitHub asks for")
	}
	a := r.is(r.manage(post, path, create), http.StatusCreated)
	r.check(a.body["sign_in"] == nil, "a session without a choice names one")
	r.check(a.text("new_accounts") == list.text("new_accounts"), "the session says new_accounts %q, the list %q", a.text("new_accounts"), list.text("new_accounts"))
	r.refusedInput(r.manage(post, path, with("no_such_way")))

	// A pasted token has no way to keep, and waiting gives it none.
	again := maps.Clone(create)
	again["connection"] = r.connected(ws, "u1", octocat)
	r.order(Order{Do: PasteToken, Account: octocat.Account})
	r.refusedInput(r.manage(post, path, again))
	again["sign_in"] = "oauth_app"
	r.is(r.manage(post, path, again), http.StatusCreated)
}

func (r *run) codeRefused(a answer) { r.refused(a, "connect_code_invalid", "") }

func caseLink(r *run) {
	ws := r.workspace()
	s := r.session(ws, "u1")
	link := s.text("url")
	preview, person, thief := r.browser(), r.browser(), r.browser()
	preview.open(link)
	r.ended(r.read(ws, s.text("id")), "created", "")
	person.open(link)
	back := person.signIn(octocat)
	thief.open(link)
	r.check(thief.left == nil && !strings.Contains(thief.page, `value="start"`), "a used link still works")
	r.ended(r.read(ws, back.Get("session")), "awaiting_completion", "")

	late := r.session(ws, "u1")
	r.order(Order{Do: Advance, Seconds: 11 * 60})
	person.open(late.text("url"))
	r.check(person.left == nil && !strings.Contains(person.page, `value="start"`), "an expired link still works")
	r.ended(r.read(ws, late.text("id")), "expired", "")
}

func caseStranger(r *run) {
	ws := r.workspace()
	s := r.session(ws, "u1")
	b := r.browser()
	b.open(s.text("url"))
	b.do(post, s.text("url"), url.Values{"do": {"start"}}, "https://evil.example")
	r.ended(r.read(ws, s.text("id")), "created", "")

	// The person's sign-in is stopped before kelso's callback, which then opens in another browser.
	var callback string
	follow := b.http.CheckRedirect
	b.http.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Query().Has("state") && len(via) > 1 {
			callback = req.URL.String()
			return http.ErrUseLastResponse
		}
		return follow(req, via)
	}
	in := octocat
	r.order(Order{Do: NextSignIn, SignIn: &in})
	b.open(s.text("url"))
	b.press("start")
	r.check(callback != "", "no callback was seen")
	thief := r.browser()
	thief.open(callback)
	r.check(thief.left == nil, "the callback works in a browser that didn't start")
	r.ended(r.read(ws, s.text("id")), "started", "")
	b.http.CheckRedirect = follow
	b.open(callback)
	r.check(b.returned().Get("code") != "", "the person's own browser can't finish any more")
}

func caseOtherPerson(r *run) {
	ws := r.workspace()
	id, back := r.browser().connect(ws, "u1", octocat)
	code := back.Get("code")
	r.ended(r.is(r.complete(ws, id, code, "u2"), http.StatusOK), "failed", "other_person")
	r.codeRefused(r.complete(ws, id, code, "u1"))
	r.ended(r.is(r.complete(ws, id, code, "u2"), http.StatusOK), "failed", "other_person")
	r.check(len(r.is(r.manage(get, "/"+ws+"/connections", nil), http.StatusOK).items()) == 0, "the account was connected all the same")
}

func caseCodeDeadline(r *run) {
	ws := r.workspace()
	id, back := r.browser().connect(ws, "u1", octocat)
	r.order(Order{Do: Advance, Seconds: 6 * 60})
	r.ended(r.is(r.complete(ws, id, back.Get("code"), "u1"), http.StatusOK), "expired", "")
	r.codeRefused(r.complete(ws, id, back.Get("code"), "u2"))
	r.check(len(r.is(r.manage(get, "/"+ws+"/connections", nil), http.StatusOK).items()) == 0, "a late code connected the account")

	s, b := r.session(ws, "u1"), r.browser()
	b.open(s.text("url"))
	b.press("start") // no sign-in was prepared: the service asks, and nobody answers
	r.order(Order{Do: Advance, Seconds: 11 * 60})
	r.ended(r.read(ws, s.text("id")), "expired", "")
}

func caseSignInFails(r *run) {
	ws := r.workspace()
	for _, reason := range []string{"declined", "service_refused", "service_unavailable", "refresh_required", "setup_error", "kelso_error"} {
		id, back := r.browser().connect(ws, "u1", SignIn{Result: reason})
		r.check(!back.Has("code"), "a sign-in that failed brings a code")
		r.ended(r.read(ws, id), "failed", reason)
	}
	s := r.session(ws, "u1")
	b := r.browser()
	b.open(s.text("url"))
	b.press("back")
	r.check(!b.returned().Has("code"), "Back brings a code")
	r.ended(r.read(ws, s.text("id")), "cancelled", "by_person")
	r.codeRefused(r.complete(ws, s.text("id"), "no-code-exists", "u1"))
	s = r.session(ws, "u1")
	r.ended(r.is(r.manage(del, "/"+ws+"/connect-sessions/"+s.text("id"), nil), http.StatusOK), "cancelled", "by_app")
}

func caseReconnecting(r *run) {
	ws := r.workspace()
	con := r.connected(ws, "u1", octocat)
	id, back := r.browser().connect(ws, "u1", octocat)
	a := r.is(r.complete(ws, id, back.Get("code"), "u1"), http.StatusOK)
	r.check(a.object("connection")["id"] == con && a.body["reconnected"] == true, "the same account isn't reconnected: %v", a.body)

	hubot := SignIn{Result: "ok", Account: "480938", Label: "hubot"}
	id, back = r.browser().connect(ws, "u1", hubot, con)
	r.check(!back.Has("code"), "another account brings a code")
	r.ended(r.read(ws, id), "failed", "other_account")

	id, back = r.browser().connect(ws, "u2", octocat)
	r.check(!back.Has("code"), "another user's account brings a code")
	a = r.read(ws, id)
	r.ended(a, "failed", "already_connected")
	r.check(!strings.Contains(a.raw, "u1") && !strings.Contains(a.raw, con), "the refusal names the other connection")

	first, old := r.browser().connect(ws, "u1", octocat, con)
	second, next := r.browser().connect(ws, "u1", octocat, con)
	r.ended(r.read(ws, first), "cancelled", "superseded")
	r.ended(r.is(r.complete(ws, first, old.Get("code"), "u1"), http.StatusOK), "cancelled", "superseded")
	r.ended(r.is(r.complete(ws, second, next.Get("code"), "u1"), http.StatusOK), "completed", "")
	r.refused(r.manage(post, "/"+ws+"/connect-sessions", object{"user": "u2", "connector": "github", "return_url": r.ReturnURL,
		"state": sessionState, "connection": con}), "not_found", "")
}

// The reason is the same whoever has the account connected: it must not tell the person about anybody else.
func caseLimitedAccount(r *run) {
	limit := func(do string) { r.order(Order{Do: do, Account: octocat.Account}) }
	defer limit(Unlimit)
	ws := r.workspace()
	con := r.connected(ws, "u1", octocat)
	waiting, back := r.browser().connect(ws, "u1", octocat)
	limit(Limit)
	r.ended(r.is(r.complete(ws, waiting, back.Get("code"), "u1"), http.StatusOK), "failed", "account_limited")
	r.check(r.oneActive(ws) == con, "the connection that worked is gone")

	for _, user := range []string{"u1", "u2"} {
		id, back := r.browser().connect(ws, user, octocat)
		r.check(!back.Has("code"), "a sign-in to a limited account brings a code")
		a := r.read(ws, id)
		r.ended(a, "failed", "account_limited")
		r.check(!strings.Contains(a.raw, con) && !strings.Contains(a.raw, octocat.Account), "the refusal names the connection or the account")
	}
	other := r.workspace()
	id, _ := r.browser().connect(other, "u1", octocat)
	r.ended(r.read(other, id), "failed", "account_limited")

	limit(Unlimit)
	id, back = r.browser().connect(ws, "u1", octocat)
	a := r.is(r.complete(ws, id, back.Get("code"), "u1"), http.StatusOK)
	r.ended(a, "completed", "")
	r.check(a.object("connection")["id"] == con, "the connection didn't keep its id")
}

// Two sessions for a new connection, both signed in to one account: one connection stays, with the newer sign-in.
func caseTwoSignIns(r *run) {
	completed := func(a answer, reconnected bool) any {
		r.ended(r.is(a, http.StatusOK), "completed", "")
		r.check(a.body["reconnected"] == reconnected, "%s: reconnected isn't %t", a.what, reconnected)
		return a.object("connection")["id"]
	}
	one := func(ws string, con any) {
		r.check(r.oneActive(ws) == con, "the one connection isn't the first")
	}

	ws := r.workspace()
	first, back1 := r.browser().connect(ws, "u1", octocat)
	second, back2 := r.browser().connect(ws, "u1", octocat)
	con := completed(r.complete(ws, first, back1.Get("code"), "u1"), false)
	r.check(completed(r.complete(ws, second, back2.Get("code"), "u1"), true) == con, "the newer sign-in made another connection")
	one(ws, con)

	ws = r.workspace()
	first, back1 = r.browser().connect(ws, "u1", octocat)
	second, back2 = r.browser().connect(ws, "u1", octocat)
	con = completed(r.complete(ws, second, back2.Get("code"), "u1"), false)
	r.ended(r.is(r.complete(ws, first, back1.Get("code"), "u1"), http.StatusOK), "cancelled", "superseded")
	r.ended(r.read(ws, second), "completed", "")
	one(ws, con)

	// The older one is still at the service when the newer one is connected.
	ws = r.workspace()
	slow, b := r.atService(ws)
	con = r.connected(ws, "u1", octocat)
	r.check(!b.signInLate(octocat).Has("code"), "a sign-in that was superseded brings a code")
	r.ended(r.read(ws, slow), "cancelled", "superseded")
	one(ws, con)

	ws = r.workspace()
	first, back1 = r.browser().connect(ws, "u1", octocat)
	second, back2 = r.browser().connect(ws, "u2", octocat)
	con = completed(r.complete(ws, first, back1.Get("code"), "u1"), false)
	r.ended(r.is(r.complete(ws, second, back2.Get("code"), "u2"), http.StatusOK), "failed", "already_connected")
	one(ws, con)
}

// oneActive returns the only connection of a workspace that isn't disconnected.
func (r *run) oneActive(ws string) (con any) {
	n := 0
	for _, k := range r.is(r.manage(get, "/"+ws+"/connections", nil), http.StatusOK).items() {
		if k["state"] == "active" {
			con = k["id"]
			n++
		}
	}
	r.check(n == 1, "%d active connections to one account, want one", n)
	return con
}

// A newer sign-in keeps an older, slower one out while it waits, and also after it has ended.
func caseNewerSignIn(r *run) {
	for _, ends := range []bool{false, true} {
		ws := r.workspace()
		con := r.connected(ws, "u1", octocat)
		slow, b := r.atService(ws)
		newer, back := r.browser().connect(ws, "u1", octocat)
		if ends {
			r.ended(r.is(r.manage(del, "/"+ws+"/connect-sessions/"+newer, nil), http.StatusOK), "cancelled", "by_app")
		}
		r.check(!b.signInLate(octocat).Has("code"), "a sign-in brings a code though a newer one was made")
		r.ended(r.read(ws, slow), "cancelled", "superseded")
		if !ends {
			a := r.is(r.complete(ws, newer, back.Get("code"), "u1"), http.StatusOK)
			r.ended(a, "completed", "")
			r.check(a.object("connection")["id"] == con, "the newer sign-in made another connection")
		}
		r.check(r.oneActive(ws) == con, "the connection didn't keep its id")
	}

	// The connection is made while a newer sign-in waits. That one counts, also once it has ended.
	ws := r.workspace()
	first, back := r.browser().connect(ws, "u1", octocat)
	slow, b := r.atService(ws)
	newest, _ := r.browser().connect(ws, "u1", octocat)
	r.ended(r.is(r.complete(ws, first, back.Get("code"), "u1"), http.StatusOK), "completed", "")
	r.is(r.manage(del, "/"+ws+"/connect-sessions/"+newest, nil), http.StatusOK)
	r.check(!b.signInLate(octocat).Has("code"), "a sign-in brings a code though a newer one waited when the connection was made")
	r.ended(r.read(ws, slow), "cancelled", "superseded")

	// A newer click that isn't signed in has no account yet, so it keeps nobody out.
	ws = r.workspace()
	first, back = r.browser().connect(ws, "u1", octocat)
	slow, b = r.atService(ws)
	r.atService(ws)
	con := r.is(r.complete(ws, first, back.Get("code"), "u1"), http.StatusOK).object("connection")["id"]
	a := r.is(r.complete(ws, slow, b.signInLate(octocat).Get("code"), "u1"), http.StatusOK)
	r.ended(a, "completed", "")
	r.check(a.object("connection")["id"] == con, "the newer sign-in made another connection")

	// Without a connection there is nothing newer to keep.
	ws = r.workspace()
	first, back = r.browser().connect(ws, "u1", octocat)
	newest, _ = r.browser().connect(ws, "u1", octocat)
	r.is(r.manage(del, "/"+ws+"/connect-sessions/"+newest, nil), http.StatusOK)
	r.ended(r.is(r.complete(ws, first, back.Get("code"), "u1"), http.StatusOK), "completed", "")
}

// The account is compared when a credential goes live, not when the product's call is accepted.
func caseTwoSignInsWait(r *run) {
	ws := r.workspace()
	first, back1 := r.browser().connect(ws, "u1", octocat)
	second, back2 := r.browser().connect(ws, "u1", octocat)
	r.operator(BrokerOff)
	r.ended(r.is(r.complete(ws, first, back1.Get("code"), "u1"), http.StatusAccepted), "completing", "")
	r.ended(r.is(r.complete(ws, second, back2.Get("code"), "u1"), http.StatusAccepted), "completing", "")
	r.operator(BrokerOn)
	a := r.read(ws, second)
	r.ended(a, "completed", "")
	con := r.oneActive(ws)
	r.check(a.object("connection")["id"] == con, "the newer sign-in isn't in the connection")
	// The order of the two is open. The older one may have made the connection, or come too late.
	if a = r.read(ws, first); a.text("state") == "completed" {
		r.check(a.object("connection")["id"] == con, "the older sign-in has another connection")
	} else {
		r.ended(a, "cancelled", "superseded")
	}
}

// No open tab brings a disconnected account back, whether the broker is there or not. Signing in afterwards does.
func caseDisconnectWhileWaiting(r *run) {
	for _, away := range []bool{false, true} {
		ws := r.workspace()
		first, back1 := r.browser().connect(ws, "u1", octocat)
		waiting, back2 := r.browser().connect(ws, "u1", octocat) // staged before the connection exists
		con, _ := r.is(r.complete(ws, first, back1.Get("code"), "u1"), http.StatusOK).object("connection")["id"].(string)
		named := r.session(ws, "u1", con)
		open, b := r.atService(ws)
		status := http.StatusOK
		if away {
			r.operator(BrokerOff)
			status = http.StatusAccepted
		}
		r.is(r.manage(del, "/"+ws+"/connections/"+con, nil), status)
		r.ended(r.read(ws, waiting), "cancelled", "access_ended")
		r.ended(r.is(r.complete(ws, waiting, back2.Get("code"), "u1"), http.StatusOK), "cancelled", "access_ended")
		r.ended(r.read(ws, named.text("id")), "cancelled", "access_ended")
		if away {
			r.operator(BrokerOn)
		}
		for _, k := range r.is(r.manage(get, "/"+ws+"/connections", nil), http.StatusOK).items() {
			r.check(k["state"] != "active", "a disconnected account is back")
		}
		a := r.is(r.complete(ws, open, b.signInLate(octocat).Get("code"), "u1"), http.StatusOK)
		r.ended(a, "completed", "")
		r.check(a.body["reconnected"] == false && a.object("connection")["id"] != con, "a new sign-in revived the old connection")

		// A repeated order is about the old connection only.
		id, _ := r.browser().connect(ws, "u1", octocat)
		r.is(r.manage(del, "/"+ws+"/connections/"+con, nil), http.StatusOK)
		r.ended(r.read(ws, id), "awaiting_completion", "")
	}

	// The product has completed the session already, and its activation waits for the broker with the destruction.
	ws := r.workspace()
	first, back1 := r.browser().connect(ws, "u1", octocat)
	waiting, back2 := r.browser().connect(ws, "u1", octocat)
	old, _ := r.is(r.complete(ws, first, back1.Get("code"), "u1"), http.StatusOK).object("connection")["id"].(string)
	r.operator(BrokerOff)
	r.ended(r.is(r.complete(ws, waiting, back2.Get("code"), "u1"), http.StatusAccepted), "completing", "")
	r.is(r.manage(del, "/"+ws+"/connections/"+old, nil), http.StatusAccepted)
	r.operator(BrokerOn)
	r.ended(r.read(ws, waiting), "cancelled", "access_ended")
	for _, k := range r.is(r.manage(get, "/"+ws+"/connections", nil), http.StatusOK).items() {
		r.check(k["state"] != "active", "a completed sign-in brought a disconnected account back")
	}

	// A sign-in for a named connection, signed in when the connection goes.
	ws = r.workspace()
	con := r.connected(ws, "u1", octocat)
	id, back := r.browser().connect(ws, "u1", octocat, con)
	r.is(r.manage(del, "/"+ws+"/connections/"+con, nil), http.StatusOK)
	r.ended(r.is(r.complete(ws, id, back.Get("code"), "u1"), http.StatusOK), "cancelled", "access_ended")
}

func caseCatalog(r *run) {
	ws := r.workspace()
	con := r.connected(ws, "u1", octocat)
	act := r.acting(ws, "u1")
	ops := r.is(r.api(act, get, "/v1/catalog", nil), http.StatusOK)
	r.check(strings.Contains(ops.raw, con) && strings.Contains(ops.raw, "github.issue.get"), "the catalog lacks the connection's operations")
	r.is(r.api(act, get, "/v1/connections/"+con+"/watch-kinds", nil), http.StatusOK)

	other := r.acting(ws, "u2")
	r.check(!strings.Contains(r.is(r.api(other, get, "/v1/catalog", nil), http.StatusOK).raw, con), "the catalog shows another user's connection")
	r.refused(r.api(other, get, "/v1/connections/"+con+"/watch-kinds", nil), "not_found", "")
	narrow := r.is(r.exchange(r.App, ws, "u1", "events:read"), http.StatusOK).text("access_token")
	r.refused(r.api(narrow, get, "/v1/catalog", nil), "insufficient_scope", "")
	r.refused(r.api(narrow, get, "/v1/connections/"+con+"/watch-kinds", nil), "insufficient_scope", "")
}

func caseBrokerAway(r *run) {
	ws := r.workspace()
	id, back := r.browser().connect(ws, "u1", octocat)
	r.operator(BrokerOff)
	r.ended(r.is(r.complete(ws, id, back.Get("code"), "u1"), http.StatusAccepted), "completing", "")
	r.ended(r.is(r.complete(ws, id, back.Get("code"), "u1"), http.StatusAccepted), "completing", "")
	r.codeRefused(r.complete(ws, id, back.Get("code"), "u2"))
	r.operator(BrokerOn)
	con, _ := r.read(ws, id).object("connection")["id"].(string)
	r.check(con != "", "the session isn't completed once the broker is back")

	r.operator(BrokerOff)
	r.check(r.is(r.manage(del, "/"+ws+"/connections/"+con, nil), http.StatusAccepted).text("state") == "destruction_pending", "a destruction is confirmed without the broker")
	r.refused(r.api(r.acting(ws, "u1"), post, "/v1/connections/"+con+"/ops/github.issue.get", object{}), "not_found", "")
	id, _ = r.browser().connect(ws, "u1", octocat)
	r.ended(r.read(ws, id), "failed", "account_busy")
	r.operator(BrokerOn)
	r.check(r.connection(ws, con)["state"] == "destroyed", "the destruction isn't carried out once the broker is back")
	first := r.connection(ws, con)["destroyed_at"]
	r.operator(BrokerOff)
	again := r.is(r.manage(del, "/"+ws+"/connections/"+con, nil), http.StatusAccepted)
	r.check(again.text("state") == "destroyed" && again.text("destroyed_at") == first, "a repeated order takes the first confirmation back")
	r.operator(BrokerOn)

	id, back = r.browser().connect(ws, "u1", octocat)
	r.operator(BrokerOff)
	r.is(r.complete(ws, id, back.Get("code"), "u1"), http.StatusAccepted)
	r.is(r.manage(post, "/"+ws+"/suspend", nil), http.StatusOK)
	r.operator(BrokerOn)
	r.ended(r.read(ws, id), "cancelled", "access_ended")
}

func caseOpenWork(r *run) {
	ws := r.workspace()
	user := r.is(r.manage(get, "/"+ws+"/users/u1", nil), http.StatusOK).text("id")
	con := r.connected(ws, "u1", octocat)
	id, back := r.browser().connect(ws, "u2", SignIn{Result: "ok", Account: "480938", Label: "hubot"})
	key := jti()
	held := r.api(r.acting(ws, "u1"), post, "/v1/connections/"+con+"/ops/github.issue.create", object{"title": "x"}, "Idempotency-Key", key)
	r.is(held, http.StatusAccepted)
	lookup := func() answer { return r.manage(get, "/"+ws+"/outcome?user="+user, nil, "Idempotency-Key", key) }
	r.check(r.is(lookup(), http.StatusOK).text("state") == "held", "a held call isn't held")
	r.operatorLog()
	r.is(r.manage(post, "/"+ws+"/suspend", nil), http.StatusOK)
	r.ended(r.read(ws, id), "cancelled", "access_ended")
	r.ended(r.is(r.complete(ws, id, back.Get("code"), "u2"), http.StatusOK), "cancelled", "access_ended")
	a := r.is(lookup(), http.StatusOK)
	r.check(a.text("state") == "done" && a.text("status") == "cancelled", "a suspension leaves an approval open: %v", a.body)
	r.is(r.manage(post, "/"+ws+"/resume", nil), http.StatusOK)
	r.is(r.manage(del, "/"+ws+"/users/u1", nil), http.StatusOK)
	r.is(lookup(), http.StatusOK)
	r.is(r.manage(del, "/"+ws, nil), http.StatusAccepted)
	r.is(lookup(), http.StatusOK)
	r.check(r.ran("github.issue.create") == 0, "a cancelled action was sent")
}

func caseRetire(r *run) {
	ws := r.workspace()
	r.operator(Backup) // the key comes back at the end
	spare := r.App.Spare
	token := func() answer {
		return r.token("token with the spare key", func() url.Values {
			return r.userForm(r.App, spare, r.assertion(r.App, spare, ws, "u1", "ops:read", nil))
		})
	}
	old := r.is(token(), http.StatusOK).text("access_token")
	keep := r.acting(ws, "u1")

	// Two act keys in one request: refused, and both signatures can still be used.
	client, assertion := r.clientJWT(r.App, r.App.Act, nil), r.assertion(r.App, spare, ws, "u1", "ops:read", nil)
	with := func(key *Key, client, assertion string) func() url.Values {
		return func() url.Values {
			f := r.userForm(r.App, key, assertion)
			if client != "" {
				f.Set("client_assertion", client)
			}
			return f
		}
	}
	r.refused(r.token("token with two act keys", with(r.App.Act, client, assertion)), "keys_differ", "")
	r.is(r.token("the same assertion with its own key", with(spare, "", assertion)), http.StatusOK)
	r.is(r.token("the same client authentication with its own key",
		with(r.App.Act, client, r.assertion(r.App, r.App.Act, ws, "u1", "ops:read", nil))), http.StatusOK)

	path := "/v1/managing-app/keys"
	retired := r.is(r.api(r.managing(r.App), del, path+"/"+url.PathEscape(spare.Public.Kid), nil), http.StatusOK)
	r.check(retired.text("set") == "act" && retired.text("retired_at") != "", "retiring answers with %v", retired.body)
	r.refused(token(), "invalid_client", "")
	r.refused(r.token("assertion with a retired key", func() url.Values {
		return r.userForm(r.App, r.App.Act, r.assertion(r.App, spare, ws, "u1", "ops:read", nil))
	}), "assertion_invalid", "kid")
	r.refused(r.api(old, get, "/v1/connections", nil), "unauthenticated", "")
	r.is(r.api(keep, get, "/v1/connections", nil), http.StatusOK)
	r.is(r.api(r.managing(r.App), get, path, nil), http.StatusOK)
	r.refused(r.api(r.managing(r.App), del, path+"/unknown", nil), "not_found", "")
	r.operator(Rollback)
}

func caseRestored(r *run) {
	kept := r.workspace()
	manage, act := r.managing(r.App), r.acting(kept, "u1") // tokens the backup holds too
	r.operator(Backup)
	lost := r.workspace()
	before := r.is(r.manage(get, "/"+kept, nil), http.StatusOK).text("history")
	r.operator(Rollback)
	r.refused(r.exchange(r.App, kept, "u1", "ops:read"), "app_stopped", "")
	r.operator(Start)
	r.refused(r.api(manage, get, "/v1/managed-workspaces/"+kept, nil), "unauthenticated", "")
	r.refused(r.api(act, get, "/v1/connections", nil), "unauthenticated", "")
	after := r.is(r.manage(get, "/"+kept, nil), http.StatusOK).text("history")
	r.check(after != before, "the history is the same after a restore")
	r.check(r.refused(r.exchange(r.App, lost, "u1", "ops:read"), "workspace_unknown", "").text("history") == after, "a refusal carries another history")
}

// Reads and a product's disconnect keep each customer's accounts separate; ending one account must leave the others usable.
func caseAccountReads(r *run) {
	ws := r.workspace()
	own := r.connected(ws, "u1", octocat)
	keep := r.connected(ws, "u1", SignIn{Result: "ok", Account: "480938", Label: "hubot"})
	other := r.connected(ws, "u2", SignIn{Result: "ok", Account: "100001", Label: "another"})
	act, second := r.acting(ws, "u1"), r.acting(ws, "u2")
	user := r.is(r.manage(get, "/"+ws+"/users/u1", nil), http.StatusOK).text("id")
	me := r.is(r.api(act, get, "/v1/me", nil), http.StatusOK)
	r.check(me.text("workspace") == ws && me.text("principal") == user, "the caller has another identity")
	roles, _ := me.body["roles"].([]any)
	r.check(len(roles) == 0 && me.body["with_others"] == nil && me.body["install"] == nil, "a product learns workspace administration metadata")
	list := r.is(r.api(act, get, "/v1/connections", nil), http.StatusOK)
	r.check(len(list.items()) == 2, "the user does not see exactly their own two accounts")
	for _, c := range list.items() {
		r.check(c["owner"] == user && (c["id"] == own || c["id"] == keep), "the list names another person's account")
	}
	kinds := r.is(r.api(act, get, "/v1/connections/"+own+"/watch-kinds", nil), http.StatusOK)
	r.check(len(kinds.items()) > 0, "the user's account has no watch kinds")
	r.refused(r.api(second, get, "/v1/connections/"+own+"/watch-kinds", nil), "not_found", "")
	sub := r.is(r.api(act, post, "/v1/subscriptions", object{"name": "own-watch"}), http.StatusCreated).text("id")
	watchBody := object{"connection": own, "kind": "github.issue.changed", "args": object{"owner": "octocat", "name": "hello"}, "events": []string{"issue.updated"}, "subscription": sub}
	watch := r.is(r.api(act, post, "/v1/watches", watchBody), http.StatusCreated).text("id")
	r.is(r.api(act, get, "/v1/watches/"+watch, nil), http.StatusOK)
	r.check(len(r.is(r.api(act, get, "/v1/watches", nil), http.StatusOK).items()) == 1, "the user cannot list its watch")
	r.check(len(r.is(r.api(second, get, "/v1/watches", nil), http.StatusOK).items()) == 0, "another user sees the watch")
	r.refused(r.api(second, get, "/v1/watches/"+watch, nil), "not_found", "")
	r.refused(r.api(second, post, "/v1/watches", watchBody), "not_found", "")
	account := r.is(r.api(act, get, "/v1/connections/"+own, nil), http.StatusOK)
	r.check(account.text("account_id") == octocat.Account && account.text("owner") == user && account.text("state") != "", "the account has no owner, identity or state")
	for _, k := range []string{"broker", "management_mode", "local_delete_command", "stored_ceiling", "fence", "setup"} {
		r.check(account.body[k] == nil, "the user reads %s, which is the operator's", k)
	}
	r.refused(r.api(act, get, "/v1/connections/"+other, nil), "not_found", "")
	r.refused(r.api(second, get, "/v1/connections/"+own, nil), "not_found", "")
	foreign := r.acting(r.workspace(), "u1")
	r.refused(r.api(foreign, get, "/v1/connections/"+own, nil), "not_found", "")
	narrow := r.is(r.exchange(r.App, ws, "u1", "events:read"), http.StatusOK).text("access_token")
	for _, path := range []string{"/v1/connections", "/v1/connections/" + own} {
		r.refused(r.api(narrow, get, path, nil), "insufficient_scope", "")
	}
	c := ceiling()
	c.Connectors = nil
	r.order(Order{Do: SetCeiling, Ceiling: c})
	r.check(len(r.is(r.api(act, get, "/v1/connections", nil), http.StatusOK).items()) == 0, "the connector ceiling does not narrow account reads")
	r.refused(r.api(act, get, "/v1/connections/"+own, nil), "not_found", "")
	r.order(Order{Do: SetCeiling, Ceiling: ceiling()})
	gone := r.is(r.manage(del, "/"+ws+"/connections/"+own, nil), http.StatusOK)
	r.check(gone.text("state") == "destroyed", "the product did not disconnect the account")
	r.check(gone.object("service_access")["state"] == "not_attempted" && gone.object("service_access")["reason"] == "individual_disconnect_not_supported", "the disconnect does not state its service outcome")
	r.check(gone.object("service_access")["page"] != nil && gone.object("service_access")["instructions"] != nil, "the connector gives no manual service-ending guidance")
	list = r.is(r.api(act, get, "/v1/connections", nil), http.StatusOK)
	r.check(len(list.items()) == 1 && list.items()[0]["id"] == keep, "disconnecting one account changed the user's other accounts")
	removed := r.is(r.api(act, get, "/v1/connections/"+own, nil), http.StatusOK)
	r.check(removed.text("status") == "removed" && removed.text("state") == "removed" && removed.text("account_id") == octocat.Account, "the user's removed account reads %v", removed.body)
	r.refused(r.api(second, get, "/v1/connections/"+own, nil), "not_found", "")
	r.check(len(r.is(r.api(act, get, "/v1/connections?include_removed=true", nil), http.StatusOK).items()) == 2, "include_removed doesn't list the removed account")
	list = r.is(r.api(act, get, "/v1/connections?status=removed", nil), http.StatusOK)
	r.check(len(list.items()) == 1 && list.items()[0]["id"] == own, "the removed accounts aren't exactly the one")
	r.check(len(r.is(r.api(second, get, "/v1/connections?include_removed=true", nil), http.StatusOK).items()) == 1, "another user sees the removed account")
	r.refused(r.api(act, post, "/v1/connections/"+own+"/ops/github.issue.get", object{"owner": "octocat", "name": "hello", "number": 7}), "not_found", "")
	for who, id := range map[string]string{act: keep, second: other} {
		r.is(r.api(who, post, "/v1/connections/"+id+"/ops/github.issue.get", object{"owner": "octocat", "name": "hello", "number": 7}), http.StatusOK)
	}
}
