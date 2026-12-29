package mattermost_test

import (
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/mattermost"
)

func reasons(out map[string]any) string {
	r, _ := out["incomplete"].([]any)
	parts := make([]string, len(r))
	for i, x := range r {
		parts[i] = `"` + x.(string) + `"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func omitted(out map[string]any) float64 {
	n, _ := out["omitted"].(float64)
	return n
}

func mmID(c byte) string { return strings.Repeat(string(c), 26) }

// A channel whose posts since the time Mattermost cut at its 1,000 (partial) makes the page say service_cap; a post
// of another channel, or an id without a post, is withheld; a channel without a usable id is withheld uncounted.
func TestPostPagesSayWhy(t *testing.T) {
	m := loadManifest(t)
	cfg := conformance.CannedConn{Config: map[string]string{"host": fakes.HostMattermost}}
	ch := mmID('c')
	post := func(id, channel string) string {
		return `"` + id + `":{"id":"` + id + `","channel_id":"` + channel + `","user_id":"` + mmID('u') + `","message":"m","create_at":1,"update_at":1}`
	}
	var order []string
	var posts []string
	for i := range 1000 {
		id := mmID('a')[:22] + fmt.Sprintf("%04d", i)
		order = append(order, `"`+id+`"`)
		posts = append(posts, post(id, ch))
	}
	full := `{"order":[` + strings.Join(order, ",") + `],"posts":{` + strings.Join(posts, ",") + `}}`
	out, err := conformance.InvokeCanned(t, mattermost.Connector(), m, cfg, "mattermost.account.post.list", `{"since":"0"}`, conformance.Canned{
		"/users/me/channels":         `[{"id":"` + ch + `","type":"D","last_post_at":5},{"id":"BAD","type":"D","last_post_at":4}]`,
		"/channels/" + ch + "/posts": full})
	if err != nil || out["complete"] != false || out["next"] != nil || reasons(out) != `["withheld","service_cap"]` || omitted(out) != 0 {
		t.Fatalf("partial: %v %v", err, reasons(out))
	}
	if p, _ := out["partial"].([]any); len(p) != 1 {
		t.Errorf("partial: %v", out["partial"])
	}
	other := mmID('d')
	out, err = conformance.InvokeCanned(t, mattermost.Connector(), m, cfg, "mattermost.post.list", `{"channel_id":"`+ch+`"}`, conformance.Canned{
		"/channels/" + ch + "/posts": `{"order":["` + mmID('a') + `","` + mmID('b') + `","` + mmID('e') + `"],"posts":{` + post(mmID('a'), ch) + `,` + post(mmID('b'), other) + `}}`,
		"/channels/" + ch:            `{"id":"` + ch + `","type":"O","team_id":"` + mmID('t') + `"}`})
	if err != nil || out["complete"] != false || reasons(out) != `["withheld"]` || omitted(out) != 2 || len(out["items"].([]any)) != 1 {
		t.Errorf("post list: %v %v", err, out)
	}
}

// Objects name what they left out: a thread whose order names an id without a post cuts items, a post with a file
// id that can't be named cuts files; a team or channel list withholds one without a usable id or of another team.
func TestObjectsNameTheirCuts(t *testing.T) {
	m := loadManifest(t)
	cfg := conformance.CannedConn{Config: map[string]string{"host": fakes.HostMattermost}}
	ch, root := mmID('c'), mmID('r')
	post := `"` + root + `":{"id":"` + root + `","channel_id":"` + ch + `","user_id":"` + mmID('u') +
		`","message":"m","create_at":1,"update_at":1,"file_ids":["` + mmID('f') + `","BAD"]}`
	out, err := conformance.InvokeCanned(t, mattermost.Connector(), m, cfg, "mattermost.thread.get",
		`{"channel_id":"`+ch+`","post_id":"`+root+`"}`, conformance.Canned{
			"/posts/" + root + "/thread": `{"order":["` + root + `","` + mmID('g') + `"],"posts":{` + post + `}}`})
	if err != nil {
		t.Fatal(err)
	}
	if cut, _ := out["truncated"].(map[string]any); cut["items"] != float64(2) {
		t.Errorf("thread: %v", out)
	}
	items, _ := out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("thread items: %v", out)
	}
	if cut, _ := items[0].(map[string]any)["truncated"].(map[string]any); cut["files"] != float64(2) {
		t.Errorf("post files: %v", items[0])
	}
	out, err = conformance.InvokeCanned(t, mattermost.Connector(), m, cfg, "mattermost.team.list", `{}`, conformance.Canned{
		"/users/me/teams": `[{"id":"` + mmID('t') + `","name":"t","display_name":"T"},{"id":"BAD","name":"x"}]`})
	if err != nil || out["complete"] != false || reasons(out) != `["withheld"]` || omitted(out) != 1 {
		t.Errorf("teams: %v %v", err, out)
	}
	team := mmID('t')
	out, err = conformance.InvokeCanned(t, mattermost.Connector(), m, cfg, "mattermost.channel.list", `{"team_id":"`+team+`"}`, conformance.Canned{
		"/users/me/teams/" + team + "/channels": `[{"id":"` + ch + `","type":"O","team_id":"` + team + `"},{"id":"` + mmID('o') + `","type":"O","team_id":"` + mmID('x') + `"}]`})
	if err != nil || out["complete"] != false || reasons(out) != `["withheld"]` || omitted(out) != 1 {
		t.Errorf("channels: %v %v", err, out)
	}
}
