package fakes_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/manifest"
)

const mmAPI = "https://" + fakes.HostMattermost + "/api/v4"

// The Mattermost test manifest is the first-party manifest (it has no OAuth variant to repoint), decodes strictly,
// lints, and its account probe names the fake's account.
func TestMattermostManifest(t *testing.T) {
	b, err := fakes.ManifestJSON(fakes.ServiceMattermost)
	if err != nil {
		t.Fatal(err)
	}
	mf, err := manifests.Get(fakes.ServiceMattermost, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(b), bytes.TrimSpace(mf.JSON)) {
		t.Error("manifests/mattermost.json differs from api/manifests/mattermost/v1.json; copy it again")
	}
	m, err := fakes.Manifest(fakes.ServiceMattermost)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.Lint(m); err != nil {
		t.Fatal(err)
	}
	c := newCaller(t)
	status, _, body := c.do(m.Account.Probe.Method, mmAPI+m.Account.Probe.Path, fakes.MattermostToken, nil)
	var u map[string]any
	_ = json.Unmarshal(body, &u)
	if status != http.StatusOK || pointer(u, m.Account.ID[0]) != fakes.MattermostUserID || pointer(u, m.Account.Label) != fakes.MattermostUsername {
		t.Errorf("probe %d %s", status, body)
	}
	if status, _, _ := c.do("GET", mmAPI+"/users/me", fakes.MattermostToken+"x", nil); status != http.StatusUnauthorized {
		t.Errorf("a wrong token: %d", status)
	}
	for _, id := range []string{fakes.MattermostUserID, fakes.MattermostTeamID, fakes.MattermostTownSquare, fakes.MattermostPostRoot, fakes.MattermostPostOffTopic} {
		if len(id) != 26 {
			t.Errorf("fixture id %s has %d characters", id, len(id))
		}
	}
}

type mmList struct {
	Order []string                   `json:"order"`
	Posts map[string]json.RawMessage `json:"posts"`
}

// The since listing returns every post changed after since, deleted ones included; pages hold live posts only,
// newest first; a channel the user isn't in answers 403.
func TestMattermostPosts(t *testing.T) {
	c := newCaller(t)
	get := func(path string) (int, mmList) {
		t.Helper()
		status, _, body := c.do("GET", mmAPI+path, fakes.MattermostToken, nil)
		var l mmList
		_ = json.Unmarshal(body, &l)
		return status, l
	}
	status, page := get("/channels/" + fakes.MattermostTownSquare + "/posts?per_page=2")
	if status != 200 || len(page.Order) != 2 || page.Order[0] != fakes.MattermostPostOwn || page.Order[1] != fakes.MattermostPostInjection {
		t.Errorf("first page %d %v", status, page.Order)
	}
	start := c.env.Clock.Now()
	since := strconv.FormatInt(start.Add(-100*time.Minute).UnixMilli(), 10)
	status, l := get("/channels/" + fakes.MattermostTownSquare + "/posts?since=" + since)
	if status != 200 || len(l.Order) != 2 || l.Order[0] != fakes.MattermostPostOwn || l.Order[1] != fakes.MattermostPostDeleted {
		t.Errorf("since %d %v", status, l.Order)
	}
	if status, _ := get("/channels/" + fakes.MattermostOffTopic + "/posts"); status != 200 {
		t.Errorf("a public channel of the user's team, not joined: %d", status)
	}
	if status, _ := get("/channels/" + fakes.MattermostSecret + "/posts"); status != http.StatusForbidden {
		t.Errorf("a private channel the user isn't in: %d", status)
	}
	if status, _ := get("/posts/" + fakes.MattermostPostDeleted); status != http.StatusNotFound {
		t.Errorf("a deleted post: %d", status)
	}
	status, th := get("/posts/" + fakes.MattermostPostReply + "/thread")
	if status != 200 || len(th.Order) != 2 || th.Order[0] != fakes.MattermostPostReply || th.Order[1] != fakes.MattermostPostRoot {
		t.Errorf("thread %d %v", status, th.Order)
	}
}

// The WebSocket greets with hello and pushes posted events (the post as a JSON string) for every channel the user
// is a member of, scripted or posted through the API, each with an increasing seq; channels the user isn't in send
// nothing; DropSockets closes it.
func TestMattermostSocket(t *testing.T) {
	c := newCaller(t)
	mm := c.env.Mattermost
	s, err := fakes.DialMattermost(c.env, fakes.MattermostToken, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	type event struct {
		Event string `json:"event"`
		Data  struct {
			Post string `json:"post"`
		} `json:"data"`
		Broadcast struct {
			ChannelID string `json:"channel_id"`
		} `json:"broadcast"`
		Seq int64 `json:"seq"`
	}
	next := func() event {
		t.Helper()
		b, err := s.Next()
		if err != nil {
			t.Fatal(err)
		}
		var e event
		if err := json.Unmarshal(b, &e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	if e := next(); e.Event != "hello" {
		t.Fatalf("first event %+v", e)
	}
	if mm.Sockets() != 1 {
		t.Fatalf("sockets %d", mm.Sockets())
	}
	at := c.env.Clock.Now().Add(time.Second)
	mm.Script.At(
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: fakes.MattermostOffTopic, Data: map[string]any{"message": "not seen"}},
		fakes.Change{At: at, Kind: fakes.ChangeComment, Target: fakes.MattermostPrivate, Data: map[string]any{"event": "typing"}},
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare, Data: map[string]any{"message": "hi"}},
	)
	mm.Script.Advance(time.Second)
	if e := next(); e.Event != "typing" || e.Broadcast.ChannelID != fakes.MattermostPrivate || e.Seq != 1 {
		t.Errorf("typing %+v", e)
	}
	e := next()
	var p fakes.MMPost
	if e.Event != "posted" || e.Broadcast.ChannelID != fakes.MattermostTownSquare || e.Seq != 2 ||
		json.Unmarshal([]byte(e.Data.Post), &p) != nil || p.Message != "hi" || p.ChannelID != fakes.MattermostTownSquare {
		t.Errorf("posted %+v", e)
	}
	status, _, body := c.do("POST", mmAPI+"/posts", fakes.MattermostToken, map[string]string{"channel_id": fakes.MattermostPrivate, "message": "via API"})
	if status != http.StatusCreated {
		t.Fatalf("create %d %s", status, body)
	}
	if e := next(); e.Event != "posted" || e.Broadcast.ChannelID != fakes.MattermostPrivate || e.Seq != 3 {
		t.Errorf("posted via API %+v", e)
	}
	mm.DropSockets()
	if _, err := s.Next(); err == nil {
		t.Error("a dropped socket still reads")
	}
	if _, err := fakes.DialMattermost(c.env, "wrong", time.Time{}); err == nil {
		t.Error("a wrong token upgraded")
	}
}

// A socket_only post is pushed on the WebSocket and the API answers as if it didn't exist: no listing, thread or
// read has it, and a reply or reaction to it is refused.
func TestMattermostSocketOnly(t *testing.T) {
	c := newCaller(t)
	mm := c.env.Mattermost
	s, err := fakes.DialMattermost(c.env, fakes.MattermostToken, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.Next(); err != nil { // hello
		t.Fatal(err)
	}
	since := strconv.FormatInt(c.env.Clock.Now().UnixMilli(), 10)
	at := c.env.Clock.Now().Add(time.Second)
	mm.Script.At(fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare, ID: "socketonly1",
		Data: map[string]any{"message": "only on the socket", "socket_only": true}})
	mm.Script.Advance(time.Second)
	b, err := s.Next()
	if err != nil {
		t.Fatal(err)
	}
	var e struct {
		Event string `json:"event"`
		Data  struct {
			Post string `json:"post"`
		} `json:"data"`
	}
	var p fakes.MMPost
	if json.Unmarshal(b, &e) != nil || e.Event != "posted" || json.Unmarshal([]byte(e.Data.Post), &p) != nil || p.ID != "socketonly1" {
		t.Fatalf("posted %s", b)
	}
	list := func(path string) []string {
		t.Helper()
		status, _, body := c.do("GET", mmAPI+path, fakes.MattermostToken, nil)
		var l mmList
		if status != 200 || json.Unmarshal(body, &l) != nil {
			t.Fatalf("%s: %d %s", path, status, body)
		}
		return l.Order
	}
	for _, path := range []string{"/channels/" + fakes.MattermostTownSquare + "/posts?since=" + since,
		"/channels/" + fakes.MattermostTownSquare + "/posts"} {
		if ids := list(path); slices.Contains(ids, "socketonly1") {
			t.Errorf("%s lists the socket_only post: %v", path, ids)
		}
	}
	for _, path := range []string{"/posts/socketonly1", "/posts/socketonly1/thread"} {
		if status, _, _ := c.do("GET", mmAPI+path, fakes.MattermostToken, nil); status != http.StatusNotFound {
			t.Errorf("%s: %d", path, status)
		}
	}
	if status, _, _ := c.do("POST", mmAPI+"/posts", fakes.MattermostToken, map[string]string{
		"channel_id": fakes.MattermostTownSquare, "message": "a reply", "root_id": "socketonly1"}); status != http.StatusBadRequest {
		t.Errorf("a reply to the socket_only post: %d", status)
	}
	if status, _, _ := c.do("POST", mmAPI+"/reactions", fakes.MattermostToken, map[string]string{
		"user_id": fakes.MattermostUserID, "post_id": "socketonly1", "emoji_name": "eyes"}); status != http.StatusNotFound {
		t.Errorf("a reaction to the socket_only post: %d", status)
	}
}

// Writes: a reply to a reply is refused, a reaction for another user is refused, the same reaction twice is one,
// and a system admin may edit another's post (which the connector must not do).
func TestMattermostWrites(t *testing.T) {
	c := newCaller(t)
	status, _, _ := c.do("POST", mmAPI+"/posts", fakes.MattermostToken, map[string]string{
		"channel_id": fakes.MattermostTownSquare, "root_id": fakes.MattermostPostReply, "message": "x"})
	if status != http.StatusBadRequest {
		t.Errorf("a reply to a reply: %d", status)
	}
	react := func(user string) int {
		s, _, _ := c.do("POST", mmAPI+"/reactions", fakes.MattermostToken, map[string]string{
			"user_id": user, "post_id": fakes.MattermostPostRoot, "emoji_name": "thumbsup"})
		return s
	}
	if s := react(fakes.MattermostOtherUserID); s != http.StatusForbidden {
		t.Errorf("a reaction for another user: %d", s)
	}
	if a, b := react(fakes.MattermostUserID), react(fakes.MattermostUserID); a != http.StatusCreated || b != http.StatusOK || len(c.env.Mattermost.Reactions()) != 1 {
		t.Errorf("reactions %d %d %v", a, b, c.env.Mattermost.Reactions())
	}
	status, _, _ = c.do("PUT", mmAPI+"/posts/"+fakes.MattermostPostRoot+"/patch", fakes.MattermostToken, map[string]string{"message": "edited"})
	if p, _ := c.env.Mattermost.Post(fakes.MattermostPostRoot); status != http.StatusOK || p.Message != "edited" {
		t.Errorf("an admin's edit of another's post: %d %q", status, p.Message)
	}
	status, _, _ = c.do("PUT", mmAPI+"/posts/"+fakes.MattermostPostOwn+"/patch", fakes.MattermostOtherToken, map[string]string{"message": "x"})
	if status != http.StatusForbidden {
		t.Errorf("a non-admin's edit of another's post: %d", status)
	}
}
