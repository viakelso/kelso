package fake

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
)

var (
	externalID  = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._~:|-]{0,127}$`)
	workspaceID = regexp.MustCompile(`^wsp_[a-z2-7]{26}$`)
	userID      = regexp.MustCompile(`^usr_[a-z2-7]{26}$`)
	scopeList   = regexp.MustCompile(`^[a-z_]+:[a-z_]+( [a-z_]+:[a-z_]+)*$`)
	jtiForm     = regexp.MustCompile(`^[!-~]{16,256}$`)
)

// call is one authenticated request.
type call struct {
	r      *http.Request
	a      *app
	t      *token
	w      *workspace
	u      *user // with a user's token
	params map[string]string
	body   map[string]any
	raw    []byte
	e      *managed.Entry
	header http.Header // of the answer
}

func (c *call) text(k string) string { s, _ := c.body[k].(string); return s }

type handler func(*call) (int, any, *refusal)

// manageRoute is a management route. States says in which states of the workspace it is allowed (37 Lifecycle), "" when
// it names none.
type manageRoute struct {
	states string
	do     handler
}

const (
	anyState   = "creating active suspended deleting deleted"
	notDeleted = "creating active suspended deleting"
)

func (g *Gateway) manageRoutes() map[string]manageRoute {
	outcome := "active suspended deleting"
	if !g.has("outcome while suspended") {
		outcome = "active"
	}
	return map[string]manageRoute{
		"createManagedWorkspace":  {"", g.create},
		"listManagedWorkspaces":   {"", g.list},
		"listManagedConnectors":   {"", g.connectors},
		"listManagingAppKeys":     {"", g.keys},
		"retireManagingAppKey":    {"", g.retire},
		"getManagedWorkspace":     {anyState, g.show},
		"deleteManagedWorkspace":  {anyState, g.deleteWorkspace},
		"updateManagedWorkspace":  {"creating active suspended", g.update},
		"suspendManagedWorkspace": {"active suspended", func(c *call) (int, any, *refusal) { g.suspend(c.w, "by_app"); return g.show(c) }},
		"resumeManagedWorkspace":  {"active suspended", g.resumeByApp},
		"restoreManagedWorkspace": {notDeleted, g.restore},
		"putManagedUser":          {"creating active suspended", g.putUser},
		"getManagedUser":          {notDeleted, g.getUser},
		"deleteManagedUser":       {notDeleted, g.deleteUser},
		"getManagedOutcome":       {outcome, g.outcome},
		"createConnectSession":    {"creating active", g.createSession},
		"getConnectSession": {notDeleted, func(c *call) (int, any, *refusal) {
			s, bad := g.getSession(c)
			if bad != nil {
				return 0, nil, bad
			}
			return http.StatusOK, g.viewSession(c.w, s, false), nil
		}},
		"cancelConnectSession":    {notDeleted, g.cancel},
		"completeConnectSession":  {notDeleted, g.complete},
		"listManagedConnections":  {notDeleted, g.listConnections},
		"deleteManagedConnection": {notDeleted, g.disconnect},
	}
}

// backupDays is what the operator of the fake states about its backups.
const backupDays = 30

func (g *Gateway) view(w *workspace) map[string]any {
	m := map[string]any{"id": w.ID, "state": w.State, "policy": w.Policy, "created_at": stamp(w.Created)}
	if w.State != "deleted" || !g.has("external id forgotten") {
		m["external_id"] = w.ExternalID
	}
	if w.State == "creating" && g.now().After(w.Created.Add(10*time.Minute)) {
		m["creation_delayed"] = true
	}
	if w.State == "suspended" {
		m["suspended_by"] = w.suspendedBy()
	}
	if w.State == "deleting" || w.State == "deleted" {
		m["deleted_by"] = w.DeletedBy
		if w.State == "deleting" && g.now().Before(w.GraceUntil) {
			m["restorable_until"] = stamp(w.GraceUntil)
		}
		if !w.CredentialsGone.IsZero() {
			m["credentials"] = "destroyed"
			m["credentials_destroyed_at"], m["backup_days"] = stamp(w.CredentialsGone), backupDays
		}
		if w.State == "deleted" {
			m["rows_removed_at"] = stamp(w.RowsGone)
			last := w.RowsGone
			if w.LogUntil.After(last) {
				last = w.LogUntil
			}
			m["backups_until"] = stamp(last.Add(backupDays * 24 * time.Hour))
		}
	}
	return m
}

func (w *workspace) suspendedBy() string {
	if w.ByOperator {
		return "by_operator"
	}
	return "by_app"
}

// answer is a workspace with the history it was read from.
func (g *Gateway) answer(w *workspace) map[string]any {
	m := g.view(w)
	m["history"] = g.s.History
	return m
}

func (g *Gateway) show(c *call) (int, any, *refusal) { return http.StatusOK, g.answer(c.w), nil }

func (g *Gateway) create(c *call) (int, any, *refusal) {
	for _, w := range g.s.Workspaces {
		if w.App == c.a.ClientID && w.ExternalID == c.text("external_id") && w.State != "deleted" {
			c.e.Workspace = w.ID
			return http.StatusOK, g.answer(w), nil
		}
	}
	w := &workspace{ID: "wsp_" + managed.Random(26), App: c.a.ClientID, ExternalID: c.text("external_id"), State: "creating",
		Policy: map[string]string{}, Created: g.now()}
	for k, v := range shortcuts["trusted-writes"] {
		w.Policy[k] = strictest(v, c.a.Ceiling.Permissions[k])
	}
	if bad := g.setPolicy(c, w); bad != nil {
		return 0, nil, bad
	}
	c.e.Workspace = w.ID
	g.s.Workspaces = append(g.s.Workspaces, w)
	return http.StatusAccepted, g.answer(w), nil
}

// shortcuts are the four permissions of design 30 (Shortcuts).
var shortcuts = map[string]map[string]string{
	"read-only":         {"read": "allow", "write": "deny", "outward": "deny", "high_risk": "deny"},
	"approve-writes":    {"read": "allow", "write": "ask", "outward": "ask", "high_risk": "ask"},
	"trusted-writes":    {"read": "allow", "write": "allow", "outward": "ask", "high_risk": "ask"},
	"reviewer-assisted": {"read": "allow", "write": "ask", "outward": "ask", "high_risk": "ask"},
	"full-access":       {"read": "allow", "write": "allow", "outward": "allow", "high_risk": "allow"},
}

var strictness = map[string]int{"allow": 0, "ask": 1, "deny": 2}

func strictest(a, b string) string {
	if strictness[b] > strictness[a] {
		return b
	}
	return a
}

// setPolicy sets the permissions a body names, all of them or none.
func (g *Gateway) setPolicy(c *call, w *workspace) *refusal {
	p, _ := c.body["policy"].(map[string]any)
	next := map[string]string{}
	if s, _ := p["shortcut"].(string); s != "" {
		for k, v := range shortcuts[s] {
			next[k] = v
		}
	}
	for _, k := range []string{"read", "write", "outward", "high_risk"} {
		if v, _ := p[k].(string); v != "" {
			next[k] = v
		}
		if v := next[k]; v != "" && strictest(v, c.a.Ceiling.Permissions[k]) != v && g.has("ceiling policy") {
			return no(problem.CeilingDenied, k)
		}
	}
	for k, v := range next {
		w.Policy[k] = v
	}
	return nil
}

func (g *Gateway) update(c *call) (int, any, *refusal) {
	if bad := g.setPolicy(c, c.w); bad != nil {
		return 0, nil, bad
	}
	return g.show(c)
}

func (g *Gateway) list(c *call) (int, any, *refusal) {
	q := c.r.URL.Query()
	items := []any{}
	for _, w := range g.s.Workspaces {
		forgotten := w.State == "deleted" && g.has("external id not found")
		if (w.App == c.a.ClientID || !g.has("ownership")) && (!q.Has("external_id") || q.Get("external_id") == w.ExternalID && !forgotten) &&
			(!q.Has("state") || q.Get("state") == w.State) {
			items = append(items, g.view(w))
		}
	}
	return http.StatusOK, map[string]any{"items": items, "complete": true, "history": g.s.History}, nil
}

func (g *Gateway) suspend(w *workspace, by string) {
	if w.State != "active" && w.State != "suspended" {
		return
	}
	if by == "by_app" {
		w.ByApp = true
	} else {
		w.ByOperator = true
	}
	w.State = "suspended"
	g.endWork(w, "")
}

func (g *Gateway) resume(w *workspace) {
	if w.State == "suspended" && !w.ByApp && !w.ByOperator {
		w.State = "active"
	}
}

func (g *Gateway) resumeByApp(c *call) (int, any, *refusal) {
	if c.w.ByOperator {
		if g.has("operator suspension") {
			return 0, nil, no(problem.WorkspaceSuspended, "by_operator")
		}
		c.w.ByOperator = false
	}
	c.w.ByApp = false
	g.resume(c.w)
	return g.show(c)
}

func (g *Gateway) restore(c *call) (int, any, *refusal) {
	if c.w.State != "deleting" {
		return g.show(c)
	}
	if (c.w.DeletedBy == "by_operator" && g.has("operator deletion")) || !g.now().Before(c.w.GraceUntil) {
		return 0, nil, g.refuseState(c.w)
	}
	c.w.State, c.w.CredentialsGone = c.w.Before, time.Time{}
	return g.show(c)
}

// remove deletes a workspace: the credentials now, the rest after the grace period.
func (g *Gateway) remove(w *workspace, by string, atOnce bool) {
	if w.State == "deleted" {
		return
	}
	if w.State != "deleting" {
		g.endWork(w, "")
		w.Before, w.State, w.DeletedBy, w.GraceUntil = w.State, "deleting", by, g.now().Add(7*24*time.Hour)
		w.LogUntil = w.GraceUntil
	}
	if atOnce {
		w.GraceUntil = g.now()
	}
	for _, k := range w.Connections {
		g.destroy(k)
	}
	w.CredentialsGone = time.Time{}
}

func (g *Gateway) deleteWorkspace(c *call) (int, any, *refusal) {
	atOnce := c.r.URL.Query().Has("grace")
	if atOnce && !c.a.Ceiling.WithoutGrace && g.has("grace") {
		return 0, nil, no(problem.CeilingDenied, "grace")
	}
	running := c.w.State == "deleting" && (!atOnce || !g.now().Before(c.w.GraceUntil))
	if c.w.State != "deleted" && !running { // a repeat that changes nothing isn't counted
		if bad := g.destroys(c); bad != nil {
			return 0, nil, bad
		}
	}
	status := http.StatusAccepted
	if c.w.State == "deleted" {
		status = http.StatusOK
		for _, w := range g.s.Workspaces {
			if !g.has("deletion by id") && w.App == c.w.App && w.ExternalID == c.w.ExternalID {
				g.remove(w, "by_app", atOnce)
			}
		}
	}
	g.remove(c.w, "by_app", atOnce)
	return status, g.answer(c.w), nil
}

// destroys counts the workspace for the hourly limit of destructions.
func (g *Gateway) destroys(c *call) *refusal {
	if !g.counts(&g.s.Destroyed, c.a, c.w.ID, c.a.Ceiling.Destructions) && g.has("limit destructions") {
		return no(problem.AppLimitReached, "destructions")
	}
	return nil
}

func viewUser(u *user) map[string]any {
	m := map[string]any{"id": u.ID, "external_id": u.ExternalID, "created_at": stamp(u.Created)}
	if u.Disabled {
		m["disabled"] = true
	}
	if !u.Removed.IsZero() {
		m["removed_at"] = stamp(u.Removed)
	}
	return m
}

func (g *Gateway) putUser(c *call) (int, any, *refusal) {
	id := c.params["external_id"]
	if !externalID.MatchString(id) {
		return 0, nil, no(problem.InvalidInput, "external_id")
	}
	if u := c.w.user(id); u != nil {
		return http.StatusOK, viewUser(u), nil
	}
	u := &user{ID: "usr_" + managed.Random(26), ExternalID: id, Created: g.now()}
	c.w.Users = append(c.w.Users, u)
	return http.StatusCreated, viewUser(u), nil
}

func (g *Gateway) getUser(c *call) (int, any, *refusal) {
	u := c.w.user(c.params["external_id"])
	if u == nil {
		return 0, nil, no(problem.UserUnknown, "")
	}
	return http.StatusOK, viewUser(u), nil
}

func (g *Gateway) deleteUser(c *call) (int, any, *refusal) {
	u := c.w.user(c.params["external_id"])
	if u == nil { // the one removed last
		for _, x := range c.w.Users {
			if x.ExternalID == c.params["external_id"] {
				u = x
			}
		}
	}
	if u == nil {
		return 0, nil, no(problem.UserUnknown, "")
	}
	if u.Removed.IsZero() {
		if bad := g.destroys(c); bad != nil {
			return 0, nil, bad
		}
		u.Removed = g.now()
		g.endWork(c.w, u.ExternalID)
	}
	for _, k := range c.w.Connections {
		if k.UserID == u.ID {
			g.destroy(k)
			if k.Unended == "" {
				k.Unended = "user_removed"
			}
		}
	}
	return http.StatusOK, viewUser(u), nil
}

// outcome finds a request the app sent with the user's own token, for a removed user too.
func (g *Gateway) outcome(c *call) (int, any, *refusal) {
	id, key := c.r.URL.Query().Get("user"), c.r.Header.Get("Idempotency-Key")
	if !userID.MatchString(id) || key == "" || len(key) > 128 {
		return 0, nil, no(problem.InvalidInput, "user and Idempotency-Key are required")
	}
	if u := c.w.userByID(id); u != nil {
		c.e.User = u.ExternalID
	}
	r := c.w.request(id, key)
	if r == nil && !g.has("outcome of another") {
		for _, x := range c.w.Requests {
			if x.Key == key {
				r = x
			}
		}
	}
	if r == nil {
		bad := no(problem.NotFound, "Idempotency-Key")
		bad.history = g.s.History
		return 0, nil, bad
	}
	m := r.outcome()
	m["history"] = g.s.History
	return http.StatusOK, m, nil
}

// sayAccount adds the account's server and that its id is the account's own, as it always is at GitHub and, for a person, at Slack.
// A bot's belongs to its app, and a mailbox's is only its login and server.
func (g *Gateway) sayAccount(m map[string]any, connector, account string) {
	if host := map[string]string{"slack": "slack.com", "gitlab": "gitlab.com", "mattermost": "chat.example.test"}[connector]; host != "" {
		m["account_host"] = host
	}
	if g.has("account id steady") {
		m["account_id_steady"] = account != theBot.Account && connector != mailbox
	}
}

func (g *Gateway) viewConnection(k *connection) map[string]any {
	m := map[string]any{"id": k.ID, "user": k.User, "connector": k.Connector, "state": k.State, "account_id": k.Account,
		"account_label": k.Label, "limited": k.limited(), "created_at": stamp(k.Created)}
	g.sayAccount(m, k.Connector, k.Account)
	switch k.State {
	case "active":
		m["health"] = "ok"
	case "destroyed":
		m["destroyed_at"] = stamp(k.Destroyed)
		if g.has("backup days") {
			m["backup_days"] = backupDays
		}
	}
	if k.Unended != "" {
		access := map[string]any{"state": "not_attempted", "reason": k.Unended}
		if raw, err := manifests.Get(k.Connector, 1); err == nil {
			var guide struct {
				EndAccess struct{ Page, Instructions string } `json:"end_access"`
			}
			if json.Unmarshal(raw.JSON, &guide) == nil {
				if guide.EndAccess.Page != "" {
					access["page"] = guide.EndAccess.Page
				}
				if guide.EndAccess.Instructions != "" {
					access["instructions"] = guide.EndAccess.Instructions
				}
			}
		}
		m["service_access"] = access
	}
	return m
}

func (g *Gateway) listConnections(c *call) (int, any, *refusal) {
	q := c.r.URL.Query()
	items := []any{}
	for _, k := range c.w.Connections {
		if !q.Has("user") || q.Get("user") == k.User {
			items = append(items, g.viewConnection(k))
		}
	}
	return http.StatusOK, map[string]any{"items": items, "complete": true}, nil
}

func (g *Gateway) disconnect(c *call) (int, any, *refusal) {
	k := c.w.connection(c.params["connection"])
	if k == nil {
		return 0, nil, no(problem.NotFound, "connection")
	}
	if wait := c.r.URL.Query(); wait.Has("wait") && wait.Get("wait") != "none" {
		return 0, nil, no(problem.InvalidInput, "wait")
	}
	if k.State == "active" { // a repeat isn't counted
		if bad := g.destroys(c); bad != nil {
			return 0, nil, bad
		}
	}
	c.e.User = k.User
	if k.State == "active" { // a repeated order leaves later sessions alone
		g.endSignIns(c.w, k)
	}
	g.destroy(k)
	k.Unended = "individual_disconnect_not_supported"
	g.tickDestruction(c.w, g.now())
	if k.State != "destroyed" || k.Repeated {
		return http.StatusAccepted, g.viewConnection(k), nil
	}
	return http.StatusOK, g.viewConnection(k), nil
}

// catalog is what the fake has: the connectors that work and the reasons for the others.
var catalog = []struct{ id, name, not string }{
	{"github", "GitHub", ""}, {"gitlab", "GitLab", ""}, {"linear", "Linear", "turned_off"},
	{"google", "Google", "no_oauth_app"}, {"mail", "Mail", ""}, {"mattermost", "Mattermost", ""}, {"notion", "Notion", "unsupported"}, {"slack", "Slack", ""},
	{"telegram", "Telegram", ""},
}

func (g *Gateway) notOffered(a *app, id string) string {
	if !slices.Contains(a.Ceiling.Connectors, id) {
		return "outside_ceiling"
	}
	for _, k := range catalog {
		if k.id == id {
			return k.not
		}
	}
	return "unsupported"
}

func (g *Gateway) connectors(c *call) (int, any, *refusal) {
	id := c.r.URL.Query().Get("workspace")
	if id != "" {
		if _, bad := g.owned(c.a, id); bad != nil {
			return 0, nil, bad
		}
	}
	items := []any{}
	for _, k := range catalog {
		m := map[string]any{"connector": k.id, "name": k.name, "offered": true}
		if not := g.notOffered(c.a, k.id); not != "" {
			m["offered"], m["not_offered"] = false, not
		} else if id == "" {
			delete(m, "offered") // which OAuth apps there are is known in a workspace only
		} else if slices.ContainsFunc(ways[k.id], func(w way) bool { return !w.sealed }) {
			m["oauth_app"] = "own"
		}
		if m["offered"] != false && (id != "" || g.has("sign-ins without a workspace")) {
			m["sign_ins"] = g.viewWays(k.id)
		}
		items = append(items, m)
	}
	m := map[string]any{"items": items}
	if id != "" {
		g.sayNewAccounts(m)
	}
	return http.StatusOK, m, nil
}

func (a *app) viewKey(set string, k managed.JWK) map[string]any {
	m := map[string]any{"kid": k.Kid, "set": set, "added_at": stamp(a.Added)}
	if t, ok := a.Retired[k.Kid]; ok {
		m["retired_at"] = stamp(t)
	}
	return m
}

func (g *Gateway) keys(c *call) (int, any, *refusal) {
	items := []any{}
	for _, k := range c.a.Manage {
		items = append(items, c.a.viewKey("manage", k))
	}
	for _, k := range c.a.Act {
		items = append(items, c.a.viewKey("act", k))
	}
	return http.StatusOK, map[string]any{"items": items}, nil
}

func (g *Gateway) retire(c *call) (int, any, *refusal) {
	k, set, _ := c.a.key(c.params["kid"])
	if set == "" {
		return 0, nil, no(problem.NotFound, "kid")
	}
	if _, done := c.a.Retired[k.Kid]; !done {
		c.a.Retired[k.Kid] = g.now()
		for h, t := range g.s.Tokens {
			if t.App == c.a.ClientID && t.Kid == k.Kid && g.has("retired key") {
				delete(g.s.Tokens, h)
			}
		}
	}
	return http.StatusOK, c.a.viewKey(set, k), nil
}

func decode(raw []byte) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}
