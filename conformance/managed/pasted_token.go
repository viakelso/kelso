package managed

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/sas"
)

// Pasted is a Mattermost account whose token a person pastes at a real gateway. The fake takes no token and needs none of it.
type Pasted struct {
	Server, Token string
	wrong         string            // a secret that the service refuses
	typed         map[string]string // what the page asks for before the secret, if it isn't the server alone
}

// PastedToken connects Mattermost with a token that the person pastes on kelso's page: first a wrong one, then the right one, and
// one session with nothing but wrong ones.
func PastedToken(ctx context.Context, target Target, account Pasted) ([]Failure, error) {
	contract, err := LoadContract()
	if err != nil {
		return nil, err
	}
	key, err := NewKey("", "ES256")
	if err != nil {
		return nil, err
	}
	cases := []Case{{"pasting a token of Mattermost", func(r *run) {
		c := ceiling()
		c.Connectors = append(c.Connectors, "mattermost")
		r.order(Order{Do: SetCeiling, App: r.App.ClientID, Ceiling: c})
		ws := r.workspace()
		offer := r.offer(ws, "mattermost", "")
		ways, _ := offer["sign_ins"].([]any)
		r.check(len(ways) == 1 && offer["oauth_app"] == nil, "Mattermost is offered as %v", offer)
		way, _ := ways[0].(map[string]any)
		r.check(way["id"] == "token" && way["method"] == "sealed" && way["default"] == true && way["asks_to_write"] == true, "a way to paste a token says %v", way)

		create := func(user string, extra object) answer {
			body := object{"user": user, "connector": "mattermost", "return_url": r.ReturnURL, "state": sessionState}
			for k, v := range extra {
				body[k] = v
			}
			return r.is(r.manage(post, "/"+ws+"/connect-sessions", body), http.StatusCreated)
		}
		teams := func(con any) {
			id, _ := con.(string)
			r.is(r.api(r.acting(ws, "u1"), post, "/v1/connections/"+id+"/ops/mattermost.team.list", object{}), http.StatusOK)
		}
		s := create("u1", object{"sign_in": "token"})
		b := r.browser()
		b.open(s.text("url"))
		b.start()
		b.paste(account, false)
		b.shows("Mattermost doesn't accept this token.")
		r.ended(r.read(ws, s.text("id")), "started", "")
		b.paste(account, true)
		b.shows("Is this the right account?", "Everything that this account can do in Mattermost")
		r.check(b.left == nil, "the browser leaves before the person has seen whose token it was")
		b.press("return")
		done := r.is(r.complete(ws, s.text("id"), b.returned().Get("code"), "u1"), http.StatusOK)
		r.ended(done, "completed", "")
		con := done.object("connection")["id"]
		teams(con)

		// The connection keeps its way, and the person who sees that it is the wrong account takes nothing away from it.
		again := create("u1", object{"connection": con})
		r.check(again.text("sign_in") == "token", "pasting a token for the connection again says %v", again.body)
		b = r.browser()
		b.open(again.text("url"))
		b.start()
		b.paste(account, true)
		b.press("back")
		r.check(b.returned().Get("code") == "", "the product gets a code for an account that the person didn't want")
		r.ended(r.read(ws, again.text("id")), "cancelled", "by_person")
		teams(con)

		s = create("u2", nil)
		b = r.browser()
		b.open(s.text("url"))
		b.start()
		for range 5 {
			r.ended(r.read(ws, s.text("id")), "started", "")
			b.paste(account, false)
		}
		r.ended(r.read(ws, s.text("id")), "failed", "tries_exhausted")
	}}}
	return runCases(ctx, cases, func(r *run) { r.Target, r.contract, r.dpop, r.nonces = target, contract, key, map[string]string{} }), nil
}

var hiddenTry, sealServers = regexp.MustCompile(`name="try" value="([^"]+)"`), regexp.MustCompile(`data-servers="([^"]+)"`)

// before is the form that comes before the secret.
func (a Pasted) before() url.Values {
	form := url.Values{"do": {"server"}}
	if a.typed == nil {
		form.Set("host", a.Server)
	}
	for k, v := range a.typed {
		form.Set(k, v)
	}
	return form
}

// paste gives the page a token or password, the account's or one that the service refuses. At a real gateway it does what the page's script does:
// it seals the token for the broker that kelso names, if that goes only to the servers that the page showed.
func (b *browser) paste(a Pasted, right bool) {
	settle := func() {
		for until := time.Now().Add(2 * time.Minute); b.wait && time.Now().Before(until); b.open(b.at.String()) {
			b.r.pause()
		}
	}
	if strings.HasPrefix(b.at.Path, "/fake-service/") {
		form := url.Values{"do": {"token_rejected"}}
		if right {
			form.Set("do", "ok")
			for _, v := range fields.FindAllStringSubmatch(forms.FindString(b.page), -1) {
				form.Set(v[1], html.UnescapeString(v[2]))
			}
		}
		b.do(post, b.at.String(), form, b.r.URL)
		return
	}
	settle()
	if strings.Contains(b.page, `name="do" value="server"`) {
		b.do(post, b.at.String(), a.before(), b.r.URL)
		settle()
	}
	try, shown := hiddenTry.FindStringSubmatch(b.page), sealServers.FindStringSubmatch(b.page)
	b.r.check(try != nil && shown != nil && strings.Contains(html.UnescapeString(shown[1]), a.Server), "the page doesn't ask for a secret for %s: %s", a.Server, b.page)
	page := b.at.String()
	b.do(post, page, url.Values{"do": {"prepare"}, "try": {try[1]}}, b.r.URL)
	var to struct {
		Suite, Broker, Workspace, Connection, Slot, Number string
		Destination                                        []string
		Identity                                           string `json:"identity_pub"`
		Sealing                                            string `json:"sealing_pub"`
		Signature                                          string `json:"sealing_pub_sig"`
	}
	b.r.must(json.Unmarshal([]byte(b.page), &to), "what the token is sealed for")
	raw := func(s string) []byte {
		out, err := base64.RawURLEncoding.DecodeString(s)
		b.r.must(err, "what the token is sealed for")
		return out
	}
	b.r.check(to.Suite == hpke.SuiteName && sas.VerifySealingKey(raw(to.Identity), raw(to.Sealing), raw(to.Signature)), "the broker's key isn't signed by the broker")
	token := a.wrong
	if token == "" {
		token = canary.New("no-such-token")
	}
	if right {
		token = a.Token
	}
	sealed, err := hpke.SealEntry(raw(to.Sealing), raw(to.Number), to.Workspace, to.Broker, to.Connection, to.Slot, to.Destination, []byte(token))
	b.r.must(err, "sealing")
	b.do(post, page, url.Values{"do": {"submit"}, "try": {try[1]}, "sealed": {base64.RawURLEncoding.EncodeToString(sealed)}}, b.r.URL)
	settle()
}
