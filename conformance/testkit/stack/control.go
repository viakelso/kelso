package stack

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
)

// The HTTP control of the dev stack. It listens on loopback only, answers JSON, and refuses what a web page could
// send it (a request with an Origin header, a POST that is not application/json, a Host that is not loopback), so
// a page the developer has open can't drive the owner's passkey.
//
//	GET  /status                          Info: the gateway, the CA file, connections, apps, the script clock
//	POST /consent                         the owner answers an app's /oauth2/authorize URL on the consent page
//	                                      {"authorize_url", "verdict": "allow"|"deny", "untick": [connection id, label or connector]}
//	                                      → {"redirect_uri"}: the app's redirect URI with code (or error), state and iss
//	GET  /approvals                       the owner's pending approvals (GET /v1/approvals?status=pending)
//	POST /approvals/{id}                  the owner decides one with the passkey: {"verdict": "approve"|"deny", "op"?}
//	GET  /clock                           {"now"}: the fakes' script clock
//	POST /clock/advance                   {"seconds"}: move the clock and apply every change that came due
//	POST /scripts/{service}/changes       {"changes": [{"after_s"|"at", "kind", "target", "id", "data"}]}
//	GET  /scripts/{service}/applied       the changes applied so far
//	POST /scripts/{service}/faults        {"faults": [{"status", "retry_after_s", "count", "drop", "body"}]}
//	POST /scripts/{service}/expire-sync   expire every sync token (the next poll gets a gap)
//	POST /scripts/{service}/drop-sockets  drop the service's open streams
//	POST /apps/{client_id}/revoke         the owner revokes their consent to an app (DELETE /v1/me/apps/{app})
//	POST /front/drop                      {"method", "host", "path_prefix"}: lose the next matching answer
//	POST /broker/restart                  stop and start `kelso-broker run`
//	POST /gateway/restart                 stop and start `kelso-gateway serve`
//
// Services: ControlServices.

// ControlServices are the services whose change scripts the control drives.
var ControlServices = []string{"github", "slack", "gmail", "calendar", "jira", "gitlab", "linear", "mattermost", "telegram"}

func (s *Stack) script(service string) *fakes.Script {
	f := s.Fakes
	switch service {
	case "github":
		return f.GitHub.Script
	case "slack":
		return f.Slack.Script
	case "gmail":
		return f.Gmail.Script
	case "calendar":
		return f.Calendar.Script
	case "jira":
		return f.Jira.Script
	case "gitlab":
		return f.GitLab.Script
	case "linear":
		return f.Linear.Script
	case "mattermost":
		return f.Mattermost.Script
	case "telegram":
		return f.Telegram.Script
	}
	return nil
}

func (s *Stack) startControl() error {
	ln, err := testkit.Listen(s.cfg.ControlAddr) // fetched by browsers and Node, which refuse bad ports alike
	if err != nil {
		return fmt.Errorf("control on %s: %w", s.cfg.ControlAddr, err)
	}
	s.Control = "http://" + ln.Addr().String()
	s.ctrl = &http.Server{Handler: s.ControlHandler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.ctrl.Serve(ln) }()
	return nil
}

// controlError is an answer with a status.
type controlError struct {
	status int
	msg    string
}

func (e *controlError) Error() string { return e.msg }

func badRequest(f string, a ...any) error {
	return &controlError{http.StatusBadRequest, fmt.Sprintf(f, a...)}
}

// ControlHandler is the control's handler.
func (s *Stack) ControlHandler() http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, h func(*http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			out, err := h(r)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			if err != nil {
				status := http.StatusInternalServerError
				var ce *controlError
				if errors.As(err, &ce) {
					status = ce.status
				}
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			if out == nil {
				out = map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(out)
		})
	}
	handle("GET /status", func(*http.Request) (any, error) { return s.Info(), nil })
	handle("POST /consent", s.ctlConsent)
	handle("GET /approvals", s.ctlApprovals)
	handle("POST /approvals/{id}", s.ctlDecide)
	handle("GET /clock", func(*http.Request) (any, error) { return map[string]any{"now": s.Fakes.Clock.Now()}, nil })
	handle("POST /clock/advance", s.ctlAdvance)
	handle("POST /scripts/{service}/changes", s.ctlChanges)
	handle("GET /scripts/{service}/applied", func(r *http.Request) (any, error) {
		sc, err := s.scriptOf(r)
		if err != nil {
			return nil, err
		}
		ch := sc.Applied()
		if ch == nil {
			ch = []fakes.Change{}
		}
		return map[string]any{"changes": ch}, nil
	})
	handle("POST /scripts/{service}/faults", s.ctlFaults)
	handle("POST /scripts/{service}/expire-sync", func(r *http.Request) (any, error) {
		sc, err := s.scriptOf(r)
		if err != nil {
			return nil, err
		}
		sc.ExpireSync()
		return nil, nil
	})
	handle("POST /scripts/{service}/drop-sockets", func(r *http.Request) (any, error) {
		sc, err := s.scriptOf(r)
		if err != nil {
			return nil, err
		}
		sc.DropSockets()
		return nil, nil
	})
	handle("POST /front/drop", func(r *http.Request) (any, error) {
		var in struct {
			Method     string `json:"method"`
			Host       string `json:"host"`
			PathPrefix string `json:"path_prefix"`
		}
		if err := decodeBody(r, &in); err != nil {
			return nil, err
		}
		if in.Method == "" || in.Host == "" {
			return nil, badRequest("method and host are required")
		}
		s.Front.DropNext(strings.ToUpper(in.Method), strings.ToLower(in.Host), in.PathPrefix)
		return nil, nil
	})
	handle("POST /apps/{app}/revoke", func(r *http.Request) (any, error) {
		app := r.PathValue("app")
		if !strings.HasPrefix(app, "app_") {
			return nil, badRequest("not an app id")
		}
		_, err := s.Owner.Must(http.StatusNoContent, Request{Method: "DELETE", Route: "/v1/me/apps/{app}",
			Params: map[string]string{"app": app}})
		if err != nil {
			return nil, &controlError{http.StatusBadRequest, err.Error()}
		}
		return nil, nil
	})
	handle("POST /policy/rules", func(r *http.Request) (any, error) {
		var in struct {
			Rules json.RawMessage `json:"rules"`
		}
		if err := decodeBody(r, &in); err != nil {
			return nil, err
		}
		v, err := s.AddPolicyRules(in.Rules)
		if err != nil {
			return nil, &controlError{http.StatusBadRequest, err.Error()}
		}
		return map[string]any{"version": v}, nil
	})
	handle("POST /broker/restart", func(*http.Request) (any, error) { return nil, s.RestartBroker() })
	handle("POST /gateway/restart", func(*http.Request) (any, error) { return nil, s.RestartGateway() })
	return guard(mux)
}

// guard refuses what a browser page could send, requests for another host (DNS rebinding), and, as defence in
// depth for a handler mounted on another listener, peers that are not loopback.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r.Host)
		ip := net.ParseIP(host)
		peer := net.ParseIP(hostOnly(r.RemoteAddr))
		switch {
		case peer == nil || !peer.IsLoopback():
			http.Error(w, "the control answers loopback peers only", http.StatusForbidden)
			return
		case host != "localhost" && (ip == nil || !ip.IsLoopback()):
			http.Error(w, "the control answers loopback hosts only", http.StatusMisdirectedRequest)
			return
		case r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "":
			http.Error(w, "the control refuses browser requests", http.StatusForbidden)
			return
		case r.Method == http.MethodPost:
			mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if mt != "application/json" && r.ContentLength != 0 {
				http.Error(w, "POST needs Content-Type: application/json", http.StatusUnsupportedMediaType)
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next.ServeHTTP(w, r)
	})
}

func decodeBody(r *http.Request, v any) error {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return badRequest("body: %v", err)
	}
	if len(b) == 0 {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badRequest("body: %v", err)
	}
	return nil
}

func (s *Stack) scriptOf(r *http.Request) (*fakes.Script, error) {
	svc := r.PathValue("service")
	sc := s.script(svc)
	if sc == nil {
		return nil, &controlError{http.StatusNotFound, fmt.Sprintf("no service %q; services: %s", svc, strings.Join(ControlServices, ", "))}
	}
	return sc, nil
}

// ctlConsent plays the owner on the consent page: it opens the authorize URL in the signed-in browser, reads the
// request the page shows, and allows (with the passkey) or denies, leaving the unticked connections out.
func (s *Stack) ctlConsent(r *http.Request) (any, error) {
	var in struct {
		AuthorizeURL string   `json:"authorize_url"`
		Verdict      string   `json:"verdict"`
		Untick       []string `json:"untick"`
	}
	if err := decodeBody(r, &in); err != nil {
		return nil, err
	}
	if in.Verdict == "" {
		in.Verdict = "allow"
	}
	if in.Verdict != "allow" && in.Verdict != "deny" {
		return nil, badRequest("verdict is allow or deny")
	}
	untick, err := refsToIDs(s, in.Untick)
	if err != nil {
		return nil, badRequest("untick: %v", err)
	}
	redirect, err := s.Consent(in.AuthorizeURL, in.Verdict, untick)
	if err != nil {
		return nil, err
	}
	return map[string]string{"redirect_uri": redirect}, nil
}

// Consent answers an authorization request as the signed-in owner and returns where the browser is sent back to.
func (s *Stack) Consent(authorizeURL, verdict string, untick []string) (string, error) {
	u, err := url.Parse(authorizeURL)
	if err != nil || u.Scheme+"://"+u.Host != s.Origin || u.Path != "/oauth2/authorize" {
		return "", badRequest("authorize_url must be %s/oauth2/authorize?…", s.Origin)
	}
	res, err := s.Owner.Get(authorizeURL)
	if err != nil {
		return "", err
	}
	loc := res.Header.Get("Location")
	if res.Status != http.StatusFound && res.Status != http.StatusSeeOther {
		return "", &controlError{http.StatusBadGateway, fmt.Sprintf("authorize: %d %s", res.Status, Tail(string(res.Body), 500))}
	}
	if !strings.HasPrefix(loc, "/authorize?") {
		return loc, nil // no consent page: the request went straight back to the client (an error)
	}
	q := u.Query()
	params := map[string]any{}
	for _, k := range []string{"response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method",
		"state", "scope", "resource", "kelso_level", "dpop_jkt", "kelso_ticket"} {
		if q.Has(k) {
			params[k] = q.Get(k)
		}
	}
	var consent struct {
		Error       string `json:"error"`
		Connections []struct {
			ID string `json:"id"`
		} `json:"connections"`
	}
	dr, err := s.Owner.Call(Request{Method: "POST", Route: "/v1/auth/authorize/describe", Body: params})
	if err != nil {
		return "", err
	}
	if dr.Status != http.StatusOK {
		return "", &controlError{http.StatusBadRequest, fmt.Sprintf("describe: %d %s", dr.Status, Tail(string(dr.Body), 1000))}
	}
	if err := dr.Decode(&consent); err != nil {
		return "", err
	}
	body := map[string]any{"verdict": verdict}
	for k, v := range params {
		body[k] = v
	}
	if consent.Error == "" && verdict == "allow" {
		ticked := []string{}
		for _, c := range consent.Connections {
			if !slices.Contains(untick, c.ID) {
				ticked = append(ticked, c.ID)
			}
		}
		body["connections"] = ticked
	}
	var out struct {
		RedirectURI string `json:"redirect_uri"`
	}
	d, err := s.Owner.Call(Request{Method: "POST", Route: "/v1/auth/authorize/decision", Body: body, StepUp: true,
		Summary: "Sign in a client"})
	if err != nil {
		return "", err
	}
	if d.Status != http.StatusOK {
		return "", &controlError{http.StatusBadRequest, fmt.Sprintf("decision: %d %s", d.Status, Tail(string(d.Body), 1000))}
	}
	if err := d.Decode(&out); err != nil {
		return "", err
	}
	return out.RedirectURI, nil
}

func (s *Stack) ctlApprovals(*http.Request) (any, error) {
	res, err := s.Owner.Must(http.StatusOK, Request{Method: "GET", Route: "/v1/approvals",
		Query: url.Values{"status": {"pending"}}})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(res.Body), nil
}

func (s *Stack) ctlDecide(r *http.Request) (any, error) {
	var in struct {
		Verdict string `json:"verdict"`
		Op      string `json:"op"`
	}
	if err := decodeBody(r, &in); err != nil {
		return nil, err
	}
	if in.Verdict == "" {
		in.Verdict = "approve"
	}
	if in.Verdict != "approve" && in.Verdict != "deny" {
		return nil, badRequest("verdict is approve or deny")
	}
	if err := s.Owner.Approve(r.PathValue("id"), in.Op, in.Verdict); err != nil {
		return nil, &controlError{http.StatusBadRequest, err.Error()}
	}
	return nil, nil
}

func (s *Stack) ctlAdvance(r *http.Request) (any, error) {
	var in struct {
		Seconds float64 `json:"seconds"`
	}
	if err := decodeBody(r, &in); err != nil {
		return nil, err
	}
	if in.Seconds < 0 || in.Seconds > 30*24*3600 {
		return nil, badRequest("seconds: 0 to 30 days")
	}
	s.AdvanceClock(time.Duration(in.Seconds * float64(time.Second)))
	return map[string]any{"now": s.Fakes.Clock.Now()}, nil
}

// AdvanceClock moves the fakes' clock and applies every change that came due, in every script.
func (s *Stack) AdvanceClock(d time.Duration) {
	s.clockMu.Lock()
	defer s.clockMu.Unlock()
	s.advanceLocked(d)
}

// advanceLocked is AdvanceClock with clockMu held.
func (s *Stack) advanceLocked(d time.Duration) {
	s.Fakes.Clock.Advance(d)
	for _, svc := range ControlServices {
		s.script(svc).Tick()
	}
}

// followClock (Config.DevClock) moves the fakes' clock up to wall time every 100 ms, applying the changes that came
// due; a clock the control moved ahead stays there until wall time catches up.
func (s *Stack) followClock() {
	s.stopClock, s.clockDone = make(chan struct{}), make(chan struct{})
	sync := func() {
		s.clockMu.Lock()
		defer s.clockMu.Unlock()
		if d := time.Since(s.Fakes.Clock.Now()); d > 0 {
			s.advanceLocked(d)
		}
	}
	sync()
	go func() {
		defer close(s.clockDone)
		tk := time.NewTicker(100 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-s.stopClock:
				return
			case <-tk.C:
				sync()
			}
		}
	}()
}

// ControlChange is a scripted change as the control takes it.
type ControlChange struct {
	AfterS *float64         `json:"after_s,omitempty"` // seconds after the clock's now
	At     *time.Time       `json:"at,omitempty"`      // or an absolute time on the script clock
	Kind   fakes.ChangeKind `json:"kind"`
	Target string           `json:"target"`
	ID     string           `json:"id"`
	Data   map[string]any   `json:"data,omitempty"`
}

var changeKinds = []fakes.ChangeKind{fakes.ChangeCreate, fakes.ChangeUpdate, fakes.ChangeComment, fakes.ChangeDelete, fakes.ChangeMessage}

func (s *Stack) ctlChanges(r *http.Request) (any, error) {
	sc, err := s.scriptOf(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Changes []ControlChange `json:"changes"`
	}
	if err := decodeBody(r, &in); err != nil {
		return nil, err
	}
	if len(in.Changes) == 0 || len(in.Changes) > 1000 {
		return nil, badRequest("changes: 1 to 1000")
	}
	now := s.Fakes.Clock.Now()
	var out []fakes.Change
	for i, c := range in.Changes {
		if !slices.Contains(changeKinds, c.Kind) {
			return nil, badRequest("changes[%d].kind: one of %v", i, changeKinds)
		}
		if c.Target == "" || c.ID == "" {
			return nil, badRequest("changes[%d]: target and id are required", i)
		}
		at := now
		switch {
		case c.At != nil && c.AfterS != nil:
			return nil, badRequest("changes[%d]: at or after_s, not both", i)
		case c.At != nil:
			at = *c.At
		case c.AfterS != nil:
			if *c.AfterS < 0 {
				return nil, badRequest("changes[%d].after_s is negative", i)
			}
			at = now.Add(time.Duration(*c.AfterS * float64(time.Second)))
		}
		out = append(out, fakes.Change{At: at, Kind: c.Kind, Target: c.Target, ID: c.ID, Data: c.Data})
	}
	sc.At(out...)
	return map[string]any{"scheduled": len(out), "now": now}, nil
}

func (s *Stack) ctlFaults(r *http.Request) (any, error) {
	sc, err := s.scriptOf(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Faults []struct {
			Status      int     `json:"status"`
			RetryAfterS float64 `json:"retry_after_s"`
			Count       int     `json:"count"`
			Drop        bool    `json:"drop"`
			Body        string  `json:"body"`
		} `json:"faults"`
	}
	if err := decodeBody(r, &in); err != nil {
		return nil, err
	}
	if len(in.Faults) == 0 || len(in.Faults) > 100 {
		return nil, badRequest("faults: 1 to 100")
	}
	var fs []fakes.ScriptFault
	for i, f := range in.Faults {
		if !f.Drop && (f.Status < 400 || f.Status > 599) {
			return nil, badRequest("faults[%d]: a status 400-599 or drop", i)
		}
		if f.Count < 0 || f.Count > 1000 || f.RetryAfterS < 0 || f.RetryAfterS > 3600 {
			return nil, badRequest("faults[%d]: count 0-1000, retry_after_s 0-3600", i)
		}
		fs = append(fs, fakes.ScriptFault{Status: f.Status, RetryAfter: time.Duration(f.RetryAfterS * float64(time.Second)),
			Count: f.Count, Drop: f.Drop, Body: f.Body})
	}
	sc.Fail(fs...)
	return nil, nil
}

// RestartBroker stops `kelso-broker run` and starts it again, until the gateway sees its tunnel.
func (s *Stack) RestartBroker() error {
	s.restart.Lock()
	defer s.restart.Unlock()
	s.Broker.Run.Stop(15 * time.Second)
	if err := s.Broker.StartRun(); err != nil {
		return err
	}
	return WaitFor("the broker to reconnect", 60*time.Second, func() (bool, error) {
		return s.Admin.BrokerConnected(s.Broker.ID), nil
	})
}

// RestartGateway stops `kelso-gateway serve` and starts it again, until it is ready and the broker's tunnel is back
// (the stack answers ops again); the owner's web session survives (it is in the database).
func (s *Stack) RestartGateway() error { return s.restartGateway(true) }

// RestartGatewayOnly waits for the gateway's readiness. Pool tests reconnect their own pool instead of
// waiting for the stack's unrelated standalone broker and its reconnect backoff.
func (s *Stack) RestartGatewayOnly() error { return s.restartGateway(false) }

func (s *Stack) restartGateway(waitForBroker bool) error {
	s.restart.Lock()
	defer s.restart.Unlock()
	s.Gateway.Stop(15 * time.Second)
	p, err := s.start("kelso-gateway serve", s.gwEnv, s.cfg.Bins.Gateway, "serve")
	if err != nil {
		return err
	}
	s.Gateway = p
	hc := NewHTTPClient(s.CA.Pool, nil, nil)
	if err := WaitFor("the gateway", 60*time.Second, func() (bool, error) {
		select {
		case <-p.Done:
			return false, fmt.Errorf("gateway exited: %w", p.Err)
		default:
		}
		res, err := hc.Get(s.Origin + "/readyz") //nolint:noctx // bounded by the client's timeout
		if err != nil {
			return false, nil //nolint:nilerr // not up yet
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusOK, nil
	}); err != nil {
		return err
	}
	if !waitForBroker {
		return nil
	}
	return WaitFor("the broker to reconnect", 2*time.Minute, func() (bool, error) {
		return s.Admin.BrokerConnected(s.Broker.ID), nil
	})
}
