package httpapi

import (
	"bytes"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/managed"
)

// The page's script finds its parts by these, and web/apps/admin/e2e/connect-page.spec.ts runs it in a browser on a page with the
// same ones. The field of the token has neither a name nor a value, so that no form sends it and no answer holds it.
func TestConnectPageHasWhatItsScriptNeeds(t *testing.T) {
	way, _ := managed.ConnectWay("mattermost", "token")
	p := managed.ConnectPage{Service: "Mattermost", State: "started", CanReturn: true, Form: &managed.ConnectForm{Way: way, Ready: true, Try: "try-1",
		Config: map[string]string{"host": "chat.example.com"}, Servers: []string{"https://chat.example.com/"}}}
	page := connectStatus(p, "", false).page
	page.Script = "SCRIPT"
	var b bytes.Buffer
	if err := connectTemplate.Execute(&b, page); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`<form method="post" autocomplete="off" id="seal" data-servers="[&#34;https://chat.example.com/&#34;]" data-what="token">`,
		`<input type="hidden" name="do" value="submit">`, `<input type="hidden" name="try" value="try-1">`, `<input type="hidden" name="sealed">`,
		`<input id="secret" type="password" required disabled autocomplete="off"`, `id="fault" role="alert"></p>`, `<button class="primary" disabled>Connect</button>`, `<script>SCRIPT</script>`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	_, field, _ := strings.Cut(b.String(), `<input id="secret"`)
	field, _, _ = strings.Cut(field, ">")
	if strings.Contains(field, " name=") || strings.Contains(field, " value=") {
		t.Errorf("the token's field is %s", field)
	}
	// The browser ends an inline script at the first of these, whatever the script means by it.
	if low := strings.ToLower(connectJS); connectJS == "" || strings.Contains(low, "</script") || strings.Contains(low, "<!--") {
		t.Error("the script can't be put into a page")
	}
}
