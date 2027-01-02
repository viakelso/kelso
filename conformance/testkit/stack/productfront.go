package stack

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/managed/fake"
)

// The repository every account that signs in through a ProductFront may write to.
const (
	productOwner = fakes.GitHubOrg
	productRepo  = fakes.GitHubRepo
	productIssue = fakes.GitHubIssuePlain
)

// ProductFront stands between a product and the real gateway for the Product suite: it writes the suite's log from what
// passes, gives the answers a real gateway can't be told to give, and is the person at the service's sign-in page. The
// gateway gets everything else unchanged.
type ProductFront struct {
	s        *Stack
	target   managed.Target
	product  http.Handler
	host     string // the product's, which no socket serves
	contract *managed.Contract
	backup   func() error
	rollback func() error

	mu      sync.Mutex // one request at the gateway at a time, so that a write at the service belongs to one
	log     []managed.Entry
	answers fake.Script
	signIns []managed.SignIn
	pasts   []string                 // histories before a restore
	users   map[string]managed.Entry // by access token: whose it is
	expired map[string]bool          // access tokens whose time the suite says has passed
}

// ProductTarget puts a correct product on the gateway at t and returns what the Product suite needs to test it there.
func (s *Stack) ProductTarget(ctx context.Context, t managed.Target, pool *PoolHost, backup, rollback func() error) (managed.ProductTarget, error) {
	contract, err := managed.LoadContract()
	if err != nil {
		return managed.ProductTarget{}, err
	}
	// The suite's product changes issues, and accounts are read only in a pool whose host didn't open them for the product.
	if _, err := pool.Cmd(ctx, "", "pool", "managing-app", "allow", t.App.ClientID, "--allow-changes"); err != nil {
		return managed.ProductTarget{}, err
	}
	back, err := url.Parse(t.ReturnURL)
	if err != nil {
		return managed.ProductTarget{}, err
	}
	f := &ProductFront{s: s, target: t, host: back.Host, contract: contract, backup: backup, rollback: rollback,
		users: map[string]managed.Entry{}, expired: map[string]bool{}}
	client := &http.Client{Transport: f, Timeout: time.Minute}
	own := t
	own.HTTP = client
	// Changing an issue reaches other people, which a new workspace asks about unless its product says otherwise.
	policy := map[string]string{"outward": "allow"}
	if f.product, err = managed.SmallProduct(own, policy, f.write); err != nil {
		return managed.ProductTarget{}, err
	}
	return managed.ProductTarget{Driver: "https://" + back.Host, GatewayURL: t.URL, HTTP: client, Operator: f.operate}, nil
}

// write is the input of a new write. The title is new each time: GitHub isn't asked for what an issue already has.
func (f *ProductFront) write() map[string]any {
	is, _ := f.s.Fakes.GitHub.Issue(productOwner, productRepo, productIssue)
	return map[string]any{"owner": productOwner, "name": productRepo, "number": productIssue, "if_updated_at": is.UpdatedAt,
		"fields": map[string]any{"title": "Title " + managed.Random(8)}}
}

func (f *ProductFront) operate(o managed.Order) (managed.Reply, error) {
	switch o.Do {
	case managed.Backup:
		return managed.Reply{}, f.backup()
	case managed.Rollback:
		past, err := f.history()
		if err != nil {
			return managed.Reply{}, err
		}
		if err := f.rollback(); err != nil {
			return managed.Reply{}, err
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.pasts = append(f.pasts, past)
		return managed.Reply{}, nil
	case managed.See, managed.Release, managed.BrokerOn:
		return managed.Reply{}, nil // nothing was blinded, held or taken away
	case managed.Start, managed.SetCeiling:
		return f.target.Operator(o)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch o.Do {
	case managed.NextAnswer:
		if o.Answer == nil {
			f.answers = nil
			break
		}
		a := *o.Answer
		a.Times = max(a.Times, 1)
		f.answers = append(f.answers, a)
	case managed.NextSignIn:
		f.signIns = append(f.signIns, *o.SignIn)
	case managed.Advance:
		for token := range f.users {
			f.expired[token] = true
		}
	case managed.ReadLog:
		r := managed.Reply{Log: f.log, Counts: managed.CountLog(f.log)}
		f.log = nil
		return r, nil
	default:
		return managed.Reply{}, fmt.Errorf("product front: unsupported order %s", o.Do)
	}
	return managed.Reply{}, nil
}

// RoundTrip sends a request to the product or the gateway.
func (f *ProductFront) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == f.host {
		w := httptest.NewRecorder()
		in := r.Clone(r.Context())
		if in.Body == nil {
			in.Body = http.NoBody
		}
		// In a goroutine of its own, like a server's: one that gives up must not take the suite's case with it.
		var served sync.WaitGroup
		served.Go(func() { f.product.ServeHTTP(w, in) })
		served.Wait()
		if w.Code == http.StatusInternalServerError {
			return nil, fmt.Errorf("the small product failed: %s", w.Body)
		}
		return result(w, r), nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasPrefix(r.URL.Path, "/connect/") || r.URL.Path == "/oauth/callback" {
		return f.browse(r)
	}
	return f.serve(r)
}

func result(w *httptest.ResponseRecorder, r *http.Request) *http.Response {
	res := w.Result()
	res.Request = r
	return res
}

// browse sends a page request. Where the gateway leads to the service, the person signs in there as ordered, and the
// browser goes straight on to the address the service returns to.
func (f *ProductFront) browse(r *http.Request) (*http.Response, error) {
	res, err := f.base().RoundTrip(r)
	if err != nil {
		return nil, err
	}
	to, err := res.Location()
	if err != nil || to.Host == f.host || to.Host == r.URL.Host {
		return res, nil //nolint:nilerr // a page and not a redirect
	}
	if len(f.signIns) == 0 {
		return res, nil // the service asks
	}
	in := f.signIns[0]
	f.signIns = f.signIns[1:]
	switch in.Result {
	case "ok":
		f.s.Fakes.GitHub.AddUser(in.Label, productOwner, productRepo)
		q := to.Query()
		q.Set("login_hint", in.Label)
		to.RawQuery = q.Encode()
	case "declined":
		f.s.Fakes.OAuth.DenyNext("access_denied")
	default:
		return nil, fmt.Errorf("product front: no sign-in that ends with %s", in.Result)
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, to.String(), nil)
	if err != nil {
		return nil, err
	}
	back, err := f.base().RoundTrip(req)
	if err != nil {
		return nil, err
	}
	_ = back.Body.Close()
	if back.Header.Get("Location") == "" {
		return nil, fmt.Errorf("product front: the service answers the sign-in with %d", back.StatusCode)
	}
	res.Header.Set("Location", back.Header.Get("Location"))
	return res, nil
}

func (f *ProductFront) base() http.RoundTripper { return f.target.HTTP.Transport }

// serve sends a request of the product's server, or answers it as the suite ordered.
func (f *ProductFront) serve(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			return nil, err
		}
		_ = r.Body.Close()
	}
	e, names := f.entry(r, body)
	token := e.Operation == managed.UserToken || e.Operation == "oauthToken"
	if a := f.answers.Take(true, &e, names...); a != nil {
		w := httptest.NewRecorder()
		w.WriteHeader(a.Raw.Status)
		_, _ = w.WriteString(a.Raw.Body)
		return f.answered(e, w, r), nil
	}
	if f.expired[accessToken(r)] {
		e.Workspace, e.User = "", ""
		w := httptest.NewRecorder()
		fake.Refuse(w, &managed.Answer{Code: "unauthenticated"}, false, "", nil)
		return f.answered(e, w, r), nil
	}
	script := f.answers.Take(false, &e, names...)
	if script != nil && !script.Lost {
		history, err := f.historyNow()
		if err != nil {
			return nil, err
		}
		w := httptest.NewRecorder()
		fake.Refuse(w, script, token, history, f.pasts)
		return f.answered(e, w, r), nil
	}
	before := f.writes()
	r = r.Clone(r.Context())
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	res, err := f.base().RoundTrip(r)
	if err != nil {
		return nil, err
	}
	answer, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(answer))
	if res.Header.Get("DPoP-Nonce") != "" && (strings.Contains(res.Header.Get("WWW-Authenticate"), "use_dpop_nonce") || bytes.Contains(answer, []byte(`"use_dpop_nonce"`))) {
		if script != nil {
			script.Times = 1
			f.answers = append(fake.Script{*script}, f.answers...)
		}
		return res, nil // the product's next request is the one that counts
	}
	var m struct {
		ID          string `json:"id"`
		Code        string `json:"code"`
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(answer, &m)
	switch e.Operation {
	case "createManagedWorkspace":
		e.Workspace = m.ID
	case "createConnectSession":
		e.Session = m.ID
	case managed.UserToken:
		if m.AccessToken != "" {
			f.users[m.AccessToken] = e
		}
	}
	if f.writes() > before {
		_, params := f.contract.Match(r.Method, r.URL)
		e.Ran = params["op"]
	}
	e.At, e.Status, e.Code = time.Now(), res.StatusCode, m.Code
	if script != nil {
		e.Status, e.Code = 0, ""
		f.log = append(f.log, e)
		return nil, errors.New("product front: the answer is lost")
	}
	f.log = append(f.log, e)
	return res, nil
}

// answered logs an answer that the gateway didn't give.
func (f *ProductFront) answered(e managed.Entry, w *httptest.ResponseRecorder, r *http.Request) *http.Response {
	var m struct{ Code string }
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	e.At, e.Status, e.Code = time.Now(), w.Code, m.Code
	f.log = append(f.log, e)
	return result(w, r)
}

func accessToken(r *http.Request) string {
	t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "DPoP ")
	return t
}

// entry says what a request is and whose, and under which names an answer may be prepared for it.
func (f *ProductFront) entry(r *http.Request, body []byte) (e managed.Entry, names []string) {
	if r.URL.Path == "/oauth2/token" {
		form, _ := url.ParseQuery(string(body))
		e.Operation = "oauthToken"
		if part := strings.Split(form.Get("assertion"), "."); len(part) == 3 {
			var claims struct{ Wsp, Sub string }
			raw, _ := base64.RawURLEncoding.DecodeString(part[1])
			_ = json.Unmarshal(raw, &claims)
			e.Operation, e.Workspace, e.User = managed.UserToken, claims.Wsp, claims.Sub
		}
		return e, []string{e.Operation}
	}
	id, params := f.contract.Match(r.Method, r.URL)
	e.Operation = id
	if of, ok := f.users[accessToken(r)]; ok {
		e.Workspace, e.User = of.Workspace, of.User
		return e, []string{id, managed.UserRequest}
	}
	var in struct{ User string }
	_ = json.Unmarshal(body, &in)
	e.Workspace, e.User, e.Session = params["ws"], params["external_id"]+in.User, params["session"]
	return e, []string{id}
}

// writes counts the issue updates that reached the service.
func (f *ProductFront) writes() (n int) {
	for _, r := range f.s.Fakes.Requests(fakes.HostGitHubAPI) {
		if r.Method == http.MethodPatch {
			n++
		}
	}
	return n
}

func (f *ProductFront) history() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.historyNow()
}

func (f *ProductFront) historyNow() (string, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, f.target.URL+"/.well-known/kelso", nil)
	if err != nil {
		return "", err
	}
	res, err := f.base().RoundTrip(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	var d struct{ History string }
	if err := json.NewDecoder(res.Body).Decode(&d); err != nil || d.History == "" {
		return "", fmt.Errorf("product front: discovery names no history: %w", err)
	}
	return d.History, nil
}

// OfferGitHub lets app connect GitHub accounts: its own branding and return address at the gateway, and an OAuth app at the
// pool, which is the app's own or the host's.
func (s *Stack) OfferGitHub(ctx context.Context, pool *PoolHost, t managed.Target, client fakes.Client, own bool) error {
	return s.offer(ctx, pool, t, client, own, "github")
}

// OfferSlack lets app connect Slack accounts too, with an OAuth app of the host's.
func (s *Stack) OfferSlack(ctx context.Context, pool *PoolHost, t managed.Target, client fakes.Client) error {
	return s.offer(ctx, pool, t, client, false, "slack", "github")
}

// OfferMattermost lets app connect accounts of the fake Mattermost server with a token that the person pastes.
func (s *Stack) OfferMattermost(ctx context.Context, pool *PoolHost, t managed.Target) error {
	if err := s.connectSettings(ctx, t, "mattermost", "slack", "github"); err != nil {
		return err
	}
	return admit(ctx, pool, "mattermost", "https://"+fakes.HostMattermost+":443")
}

// OfferMail starts a mail server at fakes.HostMail and lets app connect mailboxes there with the password that the person types. It
// starts the pool again, because only then can its broker reach the server. The caller closes the server.
func (s *Stack) OfferMail(ctx context.Context, pool *PoolHost, t managed.Target) (*fakes.MailServer, error) {
	cert, err := s.CA.Issue(fakes.HostMail)
	if err != nil {
		return nil, err
	}
	srv, err := fakes.NewMailServer(fakes.MailOptions{Cert: &cert, Password: fakes.MailPassword})
	if err != nil {
		return nil, err
	}
	pool.Services += "," + fakes.HostMail + ":993=" + srv.IMAPAddr + "," + fakes.HostMail + ":465=" + srv.SMTPAddr
	pool.Run.Stop(10 * time.Second)
	if err = pool.StartRun(); err == nil {
		if err = pool.up(ctx); err == nil {
			if err = s.connectSettings(ctx, t, "mail", "mattermost", "slack", "github"); err == nil {
				err = admit(ctx, pool, "mail", "imap://"+fakes.HostMail+":993", "submission://"+fakes.HostMail+":465")
			}
		}
	}
	if err != nil {
		srv.Close()
		return nil, err
	}
	return srv, nil
}

// admit lets people bring accounts of a service at these servers, and no other service's.
func admit(ctx context.Context, pool *PoolHost, service string, servers ...string) error {
	admitted, err := json.Marshal(map[string]any{"sign_in_servers": []any{map[string]any{"service": service, "mode": "list", "servers": servers}}})
	if err != nil {
		return err
	}
	_, err = pool.Cmd(ctx, string(admitted), "pool", "sign-in-servers", "apply")
	return err
}

// connectSettings lets app's customers connect the connectors.
func (s *Stack) connectSettings(ctx context.Context, t managed.Target, connectors ...string) error {
	settings, err := json.Marshal(map[string]any{"name": "Product", "return_urls": []string{t.ReturnURL}, "connectors": connectors, "accent": "#0055aa"})
	if err != nil {
		return err
	}
	file, err := s.file("connect-"+t.App.ClientID+".json", settings)
	if err != nil {
		return err
	}
	_, err = s.GatewayCommand(ctx, "admin", "managing-apps", "connect-settings", "--app", t.App.ClientID, "--file", file)
	return err
}

// offer lets app connect the connectors, and sets the OAuth app of the first.
func (s *Stack) offer(ctx context.Context, pool *PoolHost, t managed.Target, client fakes.Client, own bool, connectors ...string) error {
	s.Fakes.OAuth.Register(client)
	if err := s.connectSettings(ctx, t, connectors...); err != nil {
		return err
	}
	// The pool's host says which product the managing app is: consents are given to it.
	list, err := json.Marshal(map[string]any{"products": []any{map[string]any{"id": "product", "managing_app": t.App.ClientID}}})
	if err != nil {
		return err
	}
	if _, err := pool.Cmd(ctx, string(list), "pool", "host-list", "apply"); err != nil {
		return err
	}
	set := []string{"pool", "oauth-app", "set", connectors[0], "--client-id", client.ID}
	if own {
		_, err := pool.Cmd(ctx, client.Secret, append(set, "--owner", t.App.ClientID)...)
		return err
	}
	if _, err := pool.Cmd(ctx, client.Secret, set...); err != nil {
		return err
	}
	_, err = pool.Cmd(ctx, "", "pool", "oauth-app", "allow", connectors[0], "--client-id", client.ID, "--managing-app", t.App.ClientID)
	return err
}
