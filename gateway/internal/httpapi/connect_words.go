package httpapi

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/managed"
)

// connectPage is what connect_page.html shows.
type connectPage struct {
	Brand           managed.ConnectSettings
	Logo            template.URL
	Style           template.CSS
	Title, Note     string
	Text            []string
	List            []string // after Text
	Facts           []connectFact
	Fields          []connectField // the form before a secret
	Secret          *connectSecret // the form of one
	Script          template.JS
	NeedsScript     string // what to say where scripts are off
	Link, LinkLabel string
	Other           string // another form of this page, after Fields
	OtherLabel      string
	Buttons         []connectButton
	Wait            bool
	retryAfter      time.Duration
}

type connectFact struct{ Name, Value string }

// connectField is an input, or with Options a choice.
type connectField struct {
	Name, Label, Hint, Value string
	Type, Mode               string // of the input and its keyboard
	Required                 bool
	Options                  []connectOption
}

type connectOption struct {
	Value, Label string
	Chosen       bool
}

// connectSecret is the field of a secret. It has no name in the page and no value, so no form sends it and no answer holds it.
type connectSecret struct {
	Label, Hint, Link, LinkLabel string
	More, MoreLabel              string // a second link
	Try                          string
	Servers                      string // JSON, for the script to compare with the target's
	What                         string // token or password, in the script's sentences
	Other, OtherLabel            string // the form of what comes before it, if that can be changed
}

type connectButton struct {
	Do, Label string
	Primary   bool
}

var (
	// connectGone answers every link that can't start anything, without saying which kind it is.
	connectGone = connectShown{status: http.StatusGone, missed: true, page: connectPage{Title: "This link doesn't work any more",
		Text: []string{"A link works once and for ten minutes, in the browser that opened it.",
			"Go back to the product you came from and start again there."}}}
	connectStranger = connectShown{status: http.StatusForbidden, missed: true, page: connectPage{Title: "This sign-in can't go on in this browser",
		Text: []string{"It was started in another browser, or this browser didn't keep its cookie. Nothing was connected here.",
			"Go back to the product you came from and start again there, in one browser, with cookies allowed."}}}
	connectUnreadable = connectShown{status: http.StatusBadRequest, page: connectPage{Title: "This sign-in can't go on",
		Text: []string{"The service sent you back with an answer that kelso can't read.",
			"Go back to the product you came from and start again there."}}}
)

const connectCallbacksBusy = "Too many sign-ins are coming back at once."

func connectBusy(wait time.Duration, why string) connectShown {
	return connectShown{status: http.StatusTooManyRequests, page: connectPage{Title: "One moment, please", retryAfter: wait,
		Text: []string{why + " Nothing is lost: wait a minute and reload this page."}}}
}

// connectProduct names the product in a sentence. Its settings can be gone while a session still ends.
func connectProduct(p managed.ConnectPage) string {
	if p.Brand.Name == "" {
		return "the product you came from"
	}
	return p.Brand.Name
}

// connectKelso says who it is that asks, to a person who knows only the product.
func connectKelso(name string) string {
	return "kelso connects accounts for " + name + ": it keeps the access to yours, and uses it only as " + name + " asks."
}

// connectFirst is the page before Start.
func connectFirst(p managed.ConnectPage, note string) connectPage {
	name := connectProduct(p)
	out := connectPage{Brand: p.Brand, Note: note, Title: "Connect your " + connectYours(p)}
	if p.Waiting {
		out.Wait = true
		out.Text = []string{"Your space in " + name + " is still being set up. This page goes on by itself."}
		return out
	}
	if p.Chosen != nil && p.Chosen.Sealed() {
		return connectFirstSealed(p, out, name)
	}
	out.Text = []string{
		connectKelso(name),
		"You'll sign in at " + p.Service + " and allow access there. Then you come back to " + name + ".",
		"Only continue if you came here from " + name + " yourself.",
	}
	out.Text = append(out.Text, p.Before...)
	switch way := p.Chosen; {
	case way != nil && !way.Writes:
		out.Text = append(out.Text, "kelso lets "+name+" only read this account, not change anything in it.")
	case p.ReadsOnly:
		out.Text = append(out.Text, "kelso lets "+name+" only read a newly connected account, even if "+p.Service+" asks for more.")
	}
	if way := p.Chosen; way != nil {
		if way.Bot {
			out.Title = "Connect " + p.Service
			out.Text = append(out.Text, "This connects the app's bot, not your own account.")
		}
		out.Text = append(out.Text, "The way to sign in: "+way.Description+". "+p.Service+" will ask you to allow this:")
		out.List = way.AsksFor
	}
	out.Buttons = []connectButton{{"start", "Continue to " + p.Service, true}, {"back", "Back to " + name, false}}
	return out
}

func connectNoScript(what string) string {
	return "This way needs JavaScript, because your browser encrypts the " + what + " on this page, and JavaScript is off. Turn it on for this page and reload it, or go back."
}

// connectFirstSealed is connectFirst for a way in which the person pastes a token.
func connectFirstSealed(p managed.ConnectPage, out connectPage, name string) connectPage {
	way := p.Chosen
	if way.Bot {
		out.Title = "Connect your " + p.Service + " bot"
	}
	out.List, out.NeedsScript = way.AsksFor, connectNoScript("token")
	out.Buttons = []connectButton{{"start", "Continue", true}, {"back", "Back to " + name, false}}
	if p.Connector == mailConnector {
		out.NeedsScript = connectNoScript("password")
		return connectFirstMail(p, out, name)
	}
	out.Text = []string{
		connectKelso(name),
		"You'll paste a token from " + p.Service + " on the next page. Your browser encrypts it before it is sent, and " + name + " never gets it.",
		"Only continue if you came here from " + name + " yourself.",
	}
	if p.ReadsOnly {
		out.Text = append(out.Text, "kelso lets "+name+" only read a newly connected account, even if the token allows more.")
	}
	out.Text = append(out.Text, "What a token lets kelso do for "+name+":")
	return out
}

// connectTyping is the page on which the person types: the server first, where there is one to choose, and then the token, once
// the pool's broker has said where it would go.
func connectTyping(p managed.ConnectPage, name, view string, again bool) connectPage {
	f, form := p.Form, p.Form.Way.Form
	out := connectPage{Brand: p.Brand, Title: "Connect your " + connectYours(p), Buttons: []connectButton{{"back", "Back to " + name, false}}}
	if f.Way.Bot {
		out.Title = "Connect your " + p.Service + " bot"
	}
	if f.Code != "" {
		out.Note = connectTypedWhy(p, name)
	}
	mail := p.Connector == mailConnector
	if !f.Ready || view != "" && !f.Fixed {
		if mail {
			return connectMailFields(p, out, view)
		}
		for _, x := range form.Fields {
			v := f.Config[x.Key]
			if v == "" {
				v = x.Default
			}
			out.Fields = append(out.Fields, connectField{Name: x.Key, Label: x.Label, Hint: x.Hint, Value: v, Type: "text", Mode: "url", Required: true})
		}
		out.Text = []string{"Your token will go only to this server. kelso checks the address first. Don't type the token here: its field comes next."}
		return out
	}
	if again && f.Code == "" {
		out.Note = "This page was an old one, so what you entered there wasn't used. Please enter it again."
	}
	if mail {
		return connectMailPassword(p, out)
	}
	hosts := connectHosts(f.Servers)
	out.Text = []string{"Your browser encrypts the token before it leaves this page. kelso sends it only to " + hosts + "."}
	servers, _ := json.Marshal(f.Servers)
	out.NeedsScript = connectNoScript("token")
	out.Secret = &connectSecret{Label: form.Secret.Label, Hint: form.Secret.Hint, What: "token", Try: f.Try, Servers: string(servers)}
	if !f.Fixed {
		out.Secret.Other, out.Secret.OtherLabel = "?server", "Use another server"
	}
	if form.Link != "" {
		out.Secret.Link = strings.ReplaceAll(form.Link, "{host}", f.Config["host"])
		out.Secret.LinkLabel = strings.TrimPrefix(out.Secret.Link, "https://")
	}
	return out
}

// connectHosts names the servers of the URL prefixes that a secret goes to.
func connectHosts(prefixes []string) string {
	var hosts []string
	for _, p := range prefixes {
		if u, err := url.Parse(p); err == nil && !slices.Contains(hosts, u.Host) {
			hosts = append(hosts, u.Host)
		}
	}
	return strings.Join(hosts, " and ")
}

// connectTypedWhy says why what the person typed wasn't taken, and what to do. It is made from the broker's fixed codes alone: what
// the service itself answered never gets here.
func connectTypedWhy(p managed.ConnectPage, name string) string {
	f := p.Form
	host := f.Config["host"]
	if host == "" {
		host = p.Service
	}
	// What to do about the server, or where the person can't choose it, about the token.
	gone, odd := "kelso can't reach "+host+". Check the address. The server has to answer over the internet.", "Check that it is a "+p.Service+" server, and try again."
	badCert := "The server's administrator has to correct that."
	if f.Fixed {
		gone, odd, badCert = "kelso can't reach "+host+" right now. Please paste the token again in a few minutes.", "Check that you copied the whole token, and try again.", "Please try again later."
	}
	why := map[string]string{
		"token_rejected":           p.Service + " doesn't accept this token. Check that you copied all of it, and that it wasn't revoked and hasn't expired.",
		"credentials_rejected":     p.Service + " doesn't accept this token. Check that you copied the whole token, and that it wasn't replaced by a newer one.",
		"access_denied":            p.Service + " knows this token but doesn't let it in. Its account may be blocked, or an administrator has to allow such tokens first.",
		"scopes_insufficient":      "This token has too few rights. Make a new one and tick api there, or read_api if it should only read.",
		"server_unreachable":       gone,
		"endpoint_unreachable":     "kelso can't find " + host + " on the internet. Check how you spelled it. Only a server that can be reached from the internet can be connected here.",
		"certificate_invalid":      "The security certificate of " + host + " isn't valid, so kelso can't tell whether it is the right server, and didn't send the token to it. " + badCert,
		"probe_failed":             host + " gave no answer that kelso understands. " + odd,
		"submission_lost":          "The connection broke off while kelso asked " + host + ", so nobody knows whether the token works. Please paste it again.",
		"destination_not_admitted": name + " can't connect accounts on " + host + ". Check the address, or ask " + name + "'s support to allow this server.",
		"server_changed":           "The account was connected on another server than " + host + ". Go back to " + name + " and connect this one as a new account.",
		"server_invalid":           "That isn't a server's address. Type only its name, such as chat.example.com. It has to work with https, and without a port.",
		"entry_ended":              "That took too long, so the token wasn't sent to " + host + ". Please paste it again.",
		"seal_mismatch":            "kelso couldn't open the encrypted token, so it wasn't sent to " + host + ". Please paste it again.",
		"input_invalid":            "That isn't a token of " + p.Service + ". Copy it again, with nothing before or after it.",
	}[f.Code]
	if p.Connector == mailConnector {
		why = connectMailWhy(p, name)
	}
	if why == "" {
		why = "That didn't work. Please try again."
	}
	switch {
	case f.TriesLeft == 1:
		why += " You have one try left."
	case f.TriesLeft > 1 && f.TriesLeft < connectTries:
		why += " You have " + strconv.Itoa(int(f.TriesLeft)) + " tries left."
	}
	return why
}

// connectTries is how many tries the broker gives one session. Until one is used, nobody has to count them.
const connectTries = 5

// connectAccount is the page that says whose token it was, before the product hears of it.
func connectAccount(p managed.ConnectPage, name string) connectPage {
	f, a := p.Form, p.Form.Account
	out := connectPage{Brand: p.Brand, Title: "Is this the right account?", Text: []string{p.Service + " accepted the token. Go back to " + name + " to finish connecting this account."}}
	out.Facts = []connectFact{{"Account", a.Label}}
	if a.Label == "" {
		out.Facts[0].Value = a.ID
	}
	if host := f.Config["host"]; host != "" {
		out.Facts = append(out.Facts, connectFact{"Server", host})
	}
	rights := f.Way.Form.Rights
	switch {
	case rights != "":
	case slices.Contains(a.Scopes, "api"):
		rights = "Read and change everything that this account can"
	case slices.Contains(a.Scopes, "read_api"):
		rights = "Read everything that this account can, and change nothing"
	default:
		rights = "Not known: " + p.Service + " doesn't say it of this token"
	}
	out.Facts = append(out.Facts, connectFact{"The token's rights", rights})
	if p.Connector == mailConnector {
		out = connectMailAccount(p, out, name)
	}
	if f.ReadsOnly {
		out.Text = append(out.Text, "kelso lets "+name+" only read it, whatever else that allows.")
	}
	if f.Unverified {
		out.Note = connectSentence(connectService(p)) + " can't say whether this is the account that was connected before. Look at its name before you go on."
	}
	out.Buttons = []connectButton{{"return", "Yes, back to " + name, true}, {"back", "No, don't connect it", false}}
	return out
}

// connectStatus is the page of a started session, for its own browser. It never says which account was chosen at the service.
// view asks for the form of what comes before the secret again, and again is what a page says whose form came too late.
func connectStatus(p managed.ConnectPage, view string, again bool) connectShown {
	name := connectProduct(p)
	out := connectPage{Brand: p.Brand}
	retry := "To try again, go back to " + name + " and start there."
	if !p.CanReturn && (p.State == "started" || p.State == "awaiting_completion") {
		// Without the way back the product never gets the code, so the person needn't go on either.
		out.Title = "This sign-in can't be finished"
		out.Text = []string{"This page can't send you back to " + name + " any more, so your " + connectYours(p) + " can't be connected. Please tell " + name + "'s support."}
		return connectShown{status: http.StatusOK, page: out}
	}
	switch p.State {
	case "started":
		if p.Form != nil && !p.Waiting {
			return connectShown{status: http.StatusOK, page: connectTyping(p, name, view, again)}
		}
		if p.Waiting {
			out.Title, out.Wait = "One moment, please", true
			out.Text = []string{"kelso is talking to " + connectService(p) + ". This page goes on by itself."}
		} else {
			out.Title = "Continue at " + p.Service
			out.Text = []string{"Sign in at " + p.Service + " and allow access there. Then you come back to " + name + "."}
			out.Link, out.LinkLabel = p.AuthorizeURL, "Continue to "+p.Service
		}
		out.Buttons = []connectButton{{"back", "Back to " + name, false}}
		return connectShown{status: http.StatusOK, page: out}
	case "awaiting_completion":
		if p.Form != nil && p.Form.Account != nil && p.CanReturn {
			return connectShown{status: http.StatusOK, page: connectAccount(p, name)}
		}
		out.Title, out.Text = "Almost done", []string{"Go back to " + name + " to finish connecting your " + connectYours(p) + "."}
	case "completing":
		out.Title, out.Text = "Almost done", []string{name + " is finishing the connection."}
	case "completed":
		out.Title, out.Text = "Your "+connectYours(p)+" is connected", []string{"You can go back to " + name + "."}
	case "expired":
		out.Title, out.Text = "The time for this sign-in is over", []string{"Nothing was connected.", retry}
	case "cancelled":
		out.Title, out.Text = "This sign-in was ended", []string{"Nothing was connected.", retry}
	default:
		out.Title, out.Text = "Your "+connectYours(p)+" wasn't connected", connectWhy(p, name, retry)
	}
	switch p.Notice {
	case managed.NoticeWiderRights:
		out.Note = p.Service + " gave more than you chose; kelso uses only reading."
	case managed.NoticeBotTaken:
		out.Text = []string{"This " + p.Service + " bot is already connected by somebody else in this workspace.",
			"If " + name + " lets you choose, sign in as yourself instead.", retry}
	}
	if p.CanReturn {
		out.Buttons = []connectButton{{"return", "Back to " + name, true}}
	}
	return connectShown{status: http.StatusOK, page: out}
}

// connectWhy says why a session failed and what the person can do next.
func connectWhy(p managed.ConnectPage, name, again string) []string {
	switch p.Reason {
	case "declined":
		why := []string{"Access wasn't allowed at " + p.Service + ".", again}
		if way, ok := managed.ConnectWay(p.Connector, ""); ok && way.AdminApproves {
			why = slices.Insert(why, 1, "If "+p.Service+" asked for an administrator's approval, ask your administrator first.")
		}
		return why
	case "tries_exhausted":
		return []string{"There were too many tries.", again}
	case "other_account":
		if p.Sealed {
			return []string{"This token belongs to another " + p.Service + " account than the one connected before.", again}
		}
		return []string{"You signed in to another " + p.Service + " account than the one connected before.", "Go back to " + name + ", start again there and choose the same account at " + p.Service + "."}
	case "already_connected":
		return []string{"This " + connectYours(p) + " is already connected by somebody else in this workspace. You can connect another one instead.", again}
	case "account_busy":
		return []string{"Earlier access to this account is still being removed. Wait a few minutes first.", again}
	case "account_limited":
		return []string{"This account can't be connected here, and trying again won't change that. Please ask " + name + "'s support."}
	case "other_person":
		return []string{"This sign-in was started for somebody else who was signed in to " + name + ".", "Sign in to " + name + " as yourself and start again there."}
	case "service_refused":
		return []string{p.Service + " doesn't allow this connection yet. An administrator of your organisation may have to approve it there first.", again}
	case "service_unavailable":
		return []string{connectSentence(connectService(p)) + " couldn't finish the sign-in. Wait a few minutes first.", again}
	case "refresh_required":
		return []string{p.Service + " gave only short access. Please connect again and agree to lasting access.", again}
	case "setup_error":
		return []string{name + "'s sign-in at " + connectService(p) + " isn't set up correctly, and trying again won't change that. Please tell " + name + "'s support."}
	}
	return []string{"Something went wrong on kelso's side.", again}
}

// connectSentence begins a sentence with a name.
func connectSentence(s string) string { return strings.ToUpper(s[:1]) + s[1:] }
