package httpapi

import (
	"html/template"
	"net/http"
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
	Link, LinkLabel string
	Buttons         []connectButton
	Wait            bool
	retryAfter      time.Duration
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

// connectFirst is the page before Start.
func connectFirst(p managed.ConnectPage, note string) connectPage {
	name := connectProduct(p)
	out := connectPage{Brand: p.Brand, Note: note, Title: "Connect your " + p.Service + " account"}
	if p.Waiting {
		out.Wait = true
		out.Text = []string{"Your space in " + name + " is still being set up. This page goes on by itself."}
		return out
	}
	out.Text = []string{
		"You'll sign in at " + p.Service + " and allow access there. Then you come back to " + name + ".",
		"Only continue if you came here from " + name + " yourself.",
	}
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

// connectStatus is the page of a started session, for its own browser. It never says which account was chosen.
func connectStatus(p managed.ConnectPage) connectShown {
	name := connectProduct(p)
	out := connectPage{Brand: p.Brand}
	again := "To try again, go back to " + name + " and start there."
	if !p.CanReturn && (p.State == "started" || p.State == "awaiting_completion") {
		// Without the way back the product never gets the code, so the person needn't go on either.
		out.Title = "This sign-in can't be finished"
		out.Text = []string{"This page can't send you back to " + name + " any more, so your " + p.Service + " account can't be connected. Please tell " + name + "'s support."}
		return connectShown{status: http.StatusOK, page: out}
	}
	switch p.State {
	case "started":
		if p.Waiting {
			out.Title, out.Wait = "One moment, please", true
			out.Text = []string{"kelso is talking to " + p.Service + ". This page goes on by itself."}
		} else {
			out.Title = "Continue at " + p.Service
			out.Text = []string{"Sign in at " + p.Service + " and allow access there. Then you come back to " + name + "."}
			out.Link, out.LinkLabel = p.AuthorizeURL, "Continue to "+p.Service
		}
		out.Buttons = []connectButton{{"back", "Back to " + name, false}}
		return connectShown{status: http.StatusOK, page: out}
	case "awaiting_completion":
		out.Title, out.Text = "Almost done", []string{"Go back to " + name + " to finish connecting your " + p.Service + " account."}
	case "completing":
		out.Title, out.Text = "Almost done", []string{name + " is finishing the connection."}
	case "completed":
		out.Title, out.Text = "Your "+p.Service+" account is connected", []string{"You can go back to " + name + "."}
	case "expired":
		out.Title, out.Text = "The time for this sign-in is over", []string{"Nothing was connected.", again}
	case "cancelled":
		out.Title, out.Text = "This sign-in was ended", []string{"Nothing was connected.", again}
	default:
		out.Title, out.Text = "Your "+p.Service+" account wasn't connected", connectWhy(p, name, again)
	}
	switch p.Notice {
	case managed.NoticeWiderRights:
		out.Note = p.Service + " gave more than you chose; kelso uses only reading."
	case managed.NoticeBotTaken:
		out.Text = []string{"This " + p.Service + " bot is already connected by somebody else in this workspace.",
			"If " + name + " lets you choose, sign in as yourself instead.", again}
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
		return []string{"Access wasn't allowed at " + p.Service + ".", again}
	case "other_account":
		return []string{"You signed in to another " + p.Service + " account than the one connected before.", "Go back to " + name + ", start again there and choose the same account at " + p.Service + "."}
	case "already_connected":
		return []string{"This " + p.Service + " account is already connected by somebody else in this workspace. You can connect another account instead.", again}
	case "account_busy":
		return []string{"Earlier access to this account is still being removed. Wait a few minutes first.", again}
	case "account_limited":
		return []string{"This account can't be connected here, and trying again won't change that. Please ask " + name + "'s support."}
	case "other_person":
		return []string{"This sign-in was started for somebody else who was signed in to " + name + ".", "Sign in to " + name + " as yourself and start again there."}
	case "service_refused":
		return []string{p.Service + " doesn't allow this connection yet. An administrator of your organisation may have to approve it there first.", again}
	case "service_unavailable":
		return []string{p.Service + " couldn't finish the sign-in. Wait a few minutes first.", again}
	case "refresh_required":
		return []string{p.Service + " gave only short access. Please connect again and agree to lasting access.", again}
	case "setup_error":
		return []string{name + "'s sign-in at " + p.Service + " isn't set up correctly, and trying again won't change that. Please tell " + name + "'s support."}
	}
	return []string{"Something went wrong on kelso's side.", again}
}
