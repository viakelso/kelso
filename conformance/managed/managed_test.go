package managed_test

import (
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/managed/fake"
)

const returnURL = "https://app.test/connected"

func TestMain(m *testing.M) {
	managed.NewFakeForTest(func(t *testing.T, returnURL string) managed.Target {
		_, tg := targetFor(t, returnURL)
		return tg
	})
	os.Exit(m.Run())
}

func newKey(t *testing.T, kid, alg string) *managed.Key {
	t.Helper()
	k, err := managed.NewKey(kid, alg)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// target starts a fake without the named checks.
func target(t *testing.T, without ...string) (*fake.Gateway, managed.Target) {
	t.Helper()
	return targetFor(t, returnURL, without...)
}

func targetFor(t *testing.T, returnURL string, without ...string) (*fake.Gateway, managed.Target) {
	t.Helper()
	return targetForActID(t, returnURL, "other-act", without...)
}

func targetForActID(t *testing.T, returnURL, otherKid string, without ...string) (*fake.Gateway, managed.Target) {
	t.Helper()
	app := managed.Credentials{ClientID: "app_" + strings.Repeat("a", 26), Manage: newKey(t, "manage-1", "ES256"),
		Act: newKey(t, "act-1", "EdDSA"), Spare: newKey(t, "act-2", "ES256")}
	other := managed.Credentials{ClientID: "app_" + strings.Repeat("b", 26), Manage: newKey(t, "other-manage", "EdDSA"), Act: newKey(t, otherKid, "EdDSA")}
	g, s, err := fake.Start("", fake.Options{Without: without, Apps: []fake.App{
		{ClientID: app.ClientID, Manage: []managed.JWK{app.Manage.Public}, Act: []managed.JWK{app.Act.Public, app.Spare.Public}, ReturnURLs: []string{returnURL}},
		{ClientID: other.ClientID, Manage: []managed.JWK{other.Manage.Public}, Act: []managed.JWK{other.Act.Public}, ReturnURLs: []string{returnURL}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return g, managed.Target{URL: "https://" + s.Listener.Addr().String(), HTTP: s.Client(), App: app, Other: other, ReturnURL: returnURL, Operator: g.Do}
}

func failures(t *testing.T, tg managed.Target) []managed.Failure {
	t.Helper()
	f, err := managed.Gateway(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	posted := 0
	choice, err := managed.SignInChoice(context.Background(), tg, func() error {
		_, err := tg.Operator(managed.Order{Do: managed.NewAccounts, NewAccounts: "read_only"})
		return err
	}, func() int {
		r, err := tg.Operator(managed.Order{Do: managed.ReadLog})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range r.Log {
			if e.Ran == "slack.message.post" {
				posted++
			}
		}
		return posted
	})
	if err != nil {
		t.Fatal(err)
	}
	pasted, err := managed.PastedToken(context.Background(), tg, managed.Pasted{})
	if err != nil {
		t.Fatal(err)
	}
	mailbox, err := managed.MailPassword(context.Background(), tg, managed.Mailbox{})
	if err != nil {
		t.Fatal(err)
	}
	return slices.Concat(f, choice, pasted, mailbox)
}

// The fake follows design 37 and the contract, as far as the suite sees.
func TestFakePassesTheSuite(t *testing.T) {
	_, tg := target(t)
	for _, f := range failures(t, tg) {
		t.Error(f)
	}
}

// Each rule the fake can leave out is one the suite notices: a case that lost its effect fails here.
func TestSuiteNoticesEachMissingCheck(t *testing.T) {
	for _, check := range fake.Checks {
		t.Run(check, func(t *testing.T) {
			t.Parallel()
			_, tg := target(t, check)
			f := failures(t, tg)
			if len(f) == 0 {
				t.Fatal("the suite passes without this check")
			}
			t.Log(f[0])
		})
	}
}

// The fake says of each way to sign in what the gateway says. The gateway's words are in a package that only it can import.
func TestFakeSaysTheGatewaysWords(t *testing.T) {
	raw, err := os.ReadFile("../../gateway/internal/managed/connect_ways.go")
	if err != nil {
		t.Fatal(err)
	}
	said := 0
	for connector, ways := range fake.SignInWords() {
		for _, words := range ways {
			for _, w := range words {
				said++
				if !strings.Contains(string(raw), `"`+w+`"`) {
					t.Errorf("%s: the gateway doesn't say %q", connector, w)
				}
			}
		}
	}
	if said == 0 {
		t.Error("no words")
	}
}

// The configuration in the README is the file TestSampleProduct runs.
func TestReadmeHasTheSamplesConfiguration(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	sample, err := os.ReadFile("../../web/packages/sdk-ts/examples/managed-product-config.ts")
	if err != nil {
		t.Fatal(err)
	}
	_, code, found := strings.Cut(string(sample), "\n\n") // without the comment on top
	if !found || !strings.Contains(string(readme), "```ts\n"+code+"```\n") {
		t.Error("the README's configuration isn't managed-product-config.ts")
	}
}

// The refusals the suite expects and the fake gives are the table of design 37, and registered codes.
func TestRefusalsAreTheDesigns(t *testing.T) {
	raw, err := os.ReadFile("../../docs/design/37-managed-workspaces.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(raw), "\n## Refusals\n")
	_, rest, _ = strings.Cut(rest, "| `code` |")
	n := 1 // connect_code_invalid has no row
	for _, l := range strings.Split(rest, "\n")[2:] {
		if !strings.HasPrefix(l, "|") {
			break
		}
		n++
		cell := strings.Split(strings.Trim(l, "|"), "|")
		for i := range cell {
			cell[i] = strings.TrimSpace(cell[i])
		}
		code := strings.Trim(cell[0], "`")
		r, ok := managed.Refusals[code]
		can := "not given"
		if r.CanPass != nil {
			can = map[bool]string{true: "yes", false: "no"}[*r.CanPass]
		}
		if code == "workspace_deleting" {
			can = "while it can be restored"
		}
		token, status := "–", "–"
		if r.Error != "" {
			token = strconv.Itoa(r.TokenStatus) + " `" + r.Error + "`"
		}
		if r.Status != 0 {
			status = strconv.Itoa(r.Status)
		}
		if !ok || !slices.Equal(cell[2:], []string{can, token, status}) {
			t.Errorf("%s: %v %s %s, design 37 has %v", code, can, token, status, cell[2:])
		}
		if _, registered := problem.Lookup(problem.Code(code)); !registered {
			t.Errorf("%s isn't in api/problem", code)
		}
	}
	if n != len(managed.Refusals) {
		t.Errorf("%d refusals, design 37 has %d", len(managed.Refusals), n)
	}
}

func TestFakePassesManagement(t *testing.T) {
	_, tg := target(t)
	findings, err := managed.Management(t.Context(), tg)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}
}

func TestFakePassesAssertions(t *testing.T) {
	_, tg := target(t)
	findings, err := managed.Assertions(t.Context(), tg)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}
}

// Key ids are app-local: a foreign signature with our kid must be refused as a bad signature, not an unknown kid.
func TestFakePassesAssertionsWithAppLocalKeyIDs(t *testing.T) {
	_, tg := targetForActID(t, returnURL, "act-1")
	findings, err := managed.Assertions(t.Context(), tg)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}
}
