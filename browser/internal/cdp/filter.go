// Package cdp relays Chrome DevTools Protocol connections (38 The CDP relay): one agent connection to one browser
// connection, each command checked and recorded on its way.
//
// The filter prevents accidents and easy ways out. It is no boundary: a script in a page can do most of what it refuses.
// The container and the egress proxy are the boundary.
package cdp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// blocked are the methods an agent gets an error for. "Domain.*" is a whole domain.
var blocked = []string{
	// Ends the browser for the person watching it too.
	"Browser.close",
	"Browser.crash",
	"Browser.crashGpuProcess",
	// Would send downloads past the transfer folder. For Browser.setDownloadBehavior see downloads.
	"Page.setDownloadBehavior",
	// Dumps of every cookie. Only a reduction: an agent in a signed-in page can act as the account without them.
	"Network.getAllCookies",
	"Network.getCookies",
	"Page.getCookies",
	"Storage.getCookies",
	// Reach another browser, a port of the machine, a device on the network or files by path.
	"Cast.*",
	"Extensions.*",
	"PWA.*",
	"Target.setRemoteLocations",
	"Tethering.*",
	// Give a page, or a window, a debugging connection this relay doesn't see.
	"Target.exposeDevToolsProtocol",
	"Target.openDevTools",
}

// blockedParams are parameters a method may not have. A browser context with a proxy of its own would go around the
// egress proxy as far as the network lets it: to the debugging port on loopback.
var blockedParams = map[string][]string{
	"Target.createBrowserContext": {"proxyBypassList", "proxyServer"},
}

// navigations are the methods that make the browser load their url parameter.
var navigations = []string{"Network.loadNetworkResource", "Page.navigate", "Target.createTarget"}

// schemes are the addresses an agent may send the browser to, next to about:blank. The rest (file, chrome, devtools,
// view-source, ...) shows the machine's files or the browser's own pages; other about: addresses can lead there too.
var schemes = []string{"blob", "data", "http", "https"}

// nested carries a whole CDP message as a string to another target (the protocol before flat sessions). What it
// carries is checked like any other message.
const nested = "Target.sendMessageToTarget"

// downloads says where the browser saves files. Playwright sends it when it attaches and gives up on an error, so it
// isn't refused: the filter puts the transfer folder in.
const downloads = "Browser.setDownloadBehavior"

// maxNesting bounds messages inside messages. Clients need one level.
const maxNesting = 4

// ErrMessage is a message of the agent that isn't a CDP command.
var ErrMessage = errors.New("cdp: not a CDP command")

// Record is what may be written down about a command. The command itself stays out of it, because a log or journal
// writes every field, unexported ones too. The agent still chooses the strings: each must have a certain form and has an
// upper length, but within those a record holds what the agent wrote.
type Record struct {
	// Method is the method as the browser reads it; for a nested message, the inner one.
	Method string
	// Session is the CDP session id (the target the command is for), empty for the browser itself.
	Session string
	// Origin is where a navigation goes: scheme, host and port of an http address, the scheme alone of another. Never
	// the path, which can carry names and codes.
	Origin string
	// Blocked commands are answered with an error and never sent.
	Blocked bool
}

// command is one checked command.
type command struct {
	Record
	reply   []byte // the answer to a blocked command
	forward []byte // the message to send
}

const maxMethod = 64

var (
	methodForm  = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*\.[a-z][A-Za-z0-9]*$`)
	sessionForm = regexp.MustCompile(`^[0-9A-F]{32}$`) // as Chromium makes them
	hostForm    = regexp.MustCompile(`^([a-z0-9._-]{1,253}|\[[0-9a-f:.]{2,45}\])(:[0-9]{1,5})?$`)
)

// Filter checks commands.
type Filter struct {
	// File reports whether the agent may hand the browser the file at path. The path is as the agent wrote it: it can
	// be relative, contain "..", or lead through a link. Nil allows none.
	File func(path string) bool
	// Downloads is the folder the browser saves files in, whatever folder the agent names. Empty denies downloads.
	Downloads string
}

// message is a JSON object's members. A map, not a struct: struct fields also match keys in another case, which the
// browser ignores.
type message map[string]json.RawMessage

// check reads one message of the agent. What goes on is written anew from what was checked, so that the browser can't
// read a message (a repeated key, say) differently from this filter.
func (f *Filter) check(msg []byte) (command, error) { return f.checkAt(msg, 0) }

func (f *Filter) checkAt(msg []byte, depth int) (command, error) {
	if depth > maxNesting || !utf8.Valid(msg) {
		return command{}, ErrMessage
	}
	var m message
	if err := json.Unmarshal(msg, &m); err != nil || m == nil {
		return command{}, ErrMessage
	}
	var c command
	if !m.text("method", &c.Method) || len(c.Method) > maxMethod || !methodForm.MatchString(c.Method) {
		return command{}, ErrMessage
	}
	if _, ok := m["sessionId"]; ok && (!m.text("sessionId", &c.Session) || !sessionForm.MatchString(c.Session)) {
		return command{}, ErrMessage
	}

	var why string
	var err error
	if c.Method == nested {
		var inner command
		if inner, err = f.nested(m, depth); err != nil {
			return command{}, err
		}
		c.Method, c.Origin, c.Blocked = inner.Method, inner.Origin, inner.Blocked
	} else if c.Origin, why, err = f.params(c.Method, m); err != nil {
		return command{}, err
	}
	if isBlocked(c.Method) || why != "" {
		c.Blocked = true
	}
	if c.Blocked {
		answer := message{}
		for _, k := range []string{"id", "sessionId"} {
			if raw, ok := m[k]; ok {
				answer[k] = raw
			}
		}
		if answer["error"], err = encode(map[string]any{"code": -32000, "message": c.Method + why + " is blocked by kelso"}); err != nil {
			return command{}, err
		}
		c.reply, err = encode(answer)
		return c, err
	}
	c.forward, err = encode(m)
	return c, err
}

// nested checks the message that m carries and puts what was checked in its place.
func (f *Filter) nested(m message, depth int) (command, error) {
	params, ok := m.object("params")
	var text string
	if !ok || !params.text("message", &text) {
		return command{}, ErrMessage
	}
	inner, err := f.checkAt([]byte(text), depth+1)
	if err != nil || inner.Blocked {
		return inner, err
	}
	if params["message"], err = encode(string(inner.forward)); err != nil {
		return command{}, err
	}
	m["params"], err = encode(params)
	return inner, err
}

// params checks a command's parameters and returns where it navigates to and, when it is refused, what for.
func (f *Filter) params(method string, m message) (origin, why string, err error) {
	names, navigates := blockedParams[method], slices.Contains(navigations, method)
	files := method == "DOM.setFileInputFiles" || method == "Input.dispatchDragEvent"
	if len(names) == 0 && !navigates && !files && method != downloads {
		return "", "", nil
	}
	params, ok := m.object("params")
	if !ok {
		if _, has := m["params"]; has {
			return "", "", ErrMessage
		}
		return "", "", nil // the browser refuses a command that lacks what it needs
	}
	for _, n := range names {
		if _, ok := params[n]; ok {
			return "", " with " + n, nil
		}
	}
	if _, ok := params["url"]; ok && navigates {
		var address string
		if !params.text("url", &address) {
			return "", "", ErrMessage
		}
		if origin, ok = originOf(address); !ok {
			return "", " to this kind of address", nil
		}
	}
	if method == downloads {
		var behavior string
		if !params.text("behavior", &behavior) {
			return "", "", ErrMessage
		}
		switch {
		case f.Downloads == "":
			behavior = "deny"
		case behavior != "deny" && behavior != "allowAndName":
			behavior = "allow" // "default" would be the browser's own folder
		}
		if params["behavior"], err = encode(behavior); err != nil {
			return "", "", err
		}
		delete(params, "downloadPath")
		if behavior != "deny" {
			if params["downloadPath"], err = encode(f.Downloads); err != nil {
				return "", "", err
			}
		}
	}
	if files {
		holder := params // DOM.setFileInputFiles has files itself, a drag has them in data
		if method == "Input.dispatchDragEvent" {
			if holder, ok = params.object("data"); !ok {
				if _, has := params["data"]; has {
					return "", "", ErrMessage
				}
			}
		}
		if raw, ok := holder["files"]; ok {
			var paths []string
			if json.Unmarshal(raw, &paths) != nil {
				return "", "", ErrMessage
			}
			for _, p := range paths {
				if f.File == nil || !f.File(p) {
					return "", " with a file outside the transfer folder", nil
				}
			}
			if holder["files"], err = encode(paths); err != nil {
				return "", "", err
			}
		}
		if method == "Input.dispatchDragEvent" && holder != nil {
			if params["data"], err = encode(holder); err != nil {
				return "", "", err
			}
		}
	}
	m["params"], err = encode(params)
	return origin, "", err
}

func isBlocked(method string) bool {
	domain, _, _ := strings.Cut(method, ".")
	return slices.Contains(blocked, method) || slices.Contains(blocked, domain+".*")
}

// originOf returns the origin of an address and whether an agent may go there. It reads the scheme as the browser
// does, which drops leading spaces and control characters, and tabs and line ends anywhere.
func originOf(address string) (string, bool) {
	address = strings.TrimLeftFunc(address, func(r rune) bool { return r <= ' ' })
	address = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(address)
	if address == "" {
		return "", true // an empty tab
	}
	scheme, rest, ok := strings.Cut(address, ":")
	scheme = strings.ToLower(scheme)
	if page, _, _ := strings.Cut(rest, "#"); scheme == "about" && page == "blank" {
		return "about:", true
	}
	if !ok || !slices.Contains(schemes, scheme) {
		return "", false
	}
	if scheme != "http" && scheme != "https" {
		return scheme + ":", true
	}
	// The browser takes any number of slashes, either way round, before the host.
	u, err := url.Parse(scheme + "://" + strings.TrimLeft(strings.ReplaceAll(rest, `\`, "/"), "/"))
	if err != nil {
		return scheme + ":", true // where it goes is the egress proxy's to decide
	}
	host := strings.ToLower(u.Host)
	if !hostForm.MatchString(host) {
		return scheme + ":", true // so that nothing but a host is recorded; the browser still decides what it means
	}
	return scheme + "://" + host, true
}

// text reads the string member k.
func (m message) text(k string, into *string) bool {
	raw, ok := m[k]
	return ok && len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, into) == nil
}

// object reads the object member k.
func (m message) object(k string) (message, bool) {
	var o message
	return o, json.Unmarshal(m[k], &o) == nil && o != nil
}

// encode is json.Marshal without HTML escapes.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, ErrMessage
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
