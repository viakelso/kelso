package policy

import (
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// contentPolicy is the draft the content fixtures run against: a value rule by sender, a scope rule on one mailbox
// and an admin pattern withheld.
const contentPolicy = `
version: 1
connections:
  work-mail: { shortcut: read-only }
masking:
  rules:
    - name: bank-mail
      match: { connection: work-mail, path: "items[*].from.address", value: { glob: "*@bank.example" } }
      action: drop
      unit: item
    - name: legal-box
      match: { connection: work-mail, scope: { mailbox: "legal@corp.example" }, path: "items[*].snippet" }
      action: drop
    - name: tickets
      match: { detector: { name: ticket, regex: "TCK-[0-9]{6}" } }
      action: withhold
`

const mailOutput = `
      items:
        - { id: m1, from: { name: Ann, address: ann@corp.example }, subject: Lunch, snippet: "see TCK-123456 today", date: "2026-12-01", labels: [INBOX] }
        - { id: m2, from: { name: Bank, address: alerts@bank.example }, subject: Your statement, snippet: balance 100, date: "2026-12-02", labels: [INBOX] }
`

const contentFixtures = `
- name: a value rule drops the bank's mail as an item
  content:
    connection: { label: work-mail, connector: google }
    op: google.message.list
    partition: { mailbox: me@corp.example }
    output:` + mailOutput + `
    expect_fields:
      - { path: "items[0].snippet", actions: [ { kind: custom, action: withhold, count: 1, rule: tickets } ] }
      - { path: "items[1]", item: rule, action: drop, kept: [id, from.address, date, labels] }
    absent: [ "Your statement", "balance 100", "TCK-123456" ]
- name: a scope rule acts on the legal mailbox
  content:
    connection: { label: work-mail, connector: google }
    op: google.message.list
    partition: { mailbox: legal@corp.example }
    output:` + mailOutput + `
    expect_output:
      items:
        - { id: m1, from: { name: Ann, address: ann@corp.example }, subject: Lunch, snippet: "[kelso:removed rule:legal-box]", date: "2026-12-01", labels: [INBOX] }
        - { id: m2, from: { name: "[kelso:removed rule:bank-mail]", address: alerts@bank.example }, subject: "[kelso:removed rule:bank-mail]", snippet: "[kelso:removed rule:bank-mail]", date: "2026-12-02", labels: [INBOX] }
- name: withheld values get a w_ marker
  content:
    connection: { label: work-mail, connector: google }
    op: google.message.list
    output:` + mailOutput + `
    expect_output:
      items:
        - { id: m1, from: { name: Ann, address: ann@corp.example }, subject: Lunch, snippet: "see [kelso:withheld ticket w_*] today", date: "2026-12-01", labels: [INBOX] }
        - { id: m2, from: { name: "[kelso:removed rule:bank-mail]", address: alerts@bank.example }, subject: "[kelso:removed rule:bank-mail]", snippet: "[kelso:removed rule:bank-mail]", date: "2026-12-02", labels: [INBOX] }
- name: another connection keeps the bank's mail
  content:
    connection: { label: home-mail, connector: google }
    op: google.message.list
    output:` + mailOutput + `
    expect_fields:
      - { path: "items[0].snippet", actions: [ { kind: custom, action: withhold, count: 1, rule: tickets } ] }
- name: a wrong expectation fails without echoing the output
  content:
    connection: { label: work-mail, connector: google }
    op: google.message.list
    output:` + mailOutput + `
    expect_fields: []
    absent: [ Lunch ]
`

func TestContentFixtures(t *testing.T) {
	_, p, err := parseNamed([]byte(contentPolicy), WithFieldMaps(firstPartyIndex(t)))
	if err != nil {
		t.Fatal(err)
	}
	res, err := RunFixtures(p, []byte(contentFixtures), testConnections)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 5 {
		t.Fatalf("%d results", len(res))
	}
	for _, r := range res[:4] {
		if !r.Passed {
			t.Errorf("%s: %s", r.Name, r.Message)
		}
	}
	last := res[4]
	if last.Passed || !strings.Contains(last.Message, "screening fields differ") || !strings.Contains(last.Message, "absent[0]") {
		t.Fatalf("the wrong expectation: %+v", last)
	}
	if strings.Contains(last.Message, "Lunch") || strings.Contains(last.Message, "TCK-") {
		t.Fatalf("the message echoes the output: %s", last.Message)
	}
}

func TestContentFixtureErrors(t *testing.T) {
	_, p, err := parseNamed([]byte(contentPolicy), WithFieldMaps(firstPartyIndex(t)))
	if err != nil {
		t.Fatal(err)
	}
	for src, path := range map[string]string{
		`[ { name: x, content: { connection: { label: m, connector: google }, op: google.message.list, output: {} } } ]`:                                     "fixtures[0].content",
		`[ { name: x, expect: allow, content: { connection: { label: m, connector: google }, op: google.message.list, output: {}, absent: [a] } } ]`:         "fixtures[0]",
		`[ { name: x, content: { connection: { connector: google }, op: google.message.list, output: {}, absent: [a] } } ]`:                                  "fixtures[0].content.connection",
		`[ { name: x, content: { connection: { label: m, connector: google }, op: "google.*", output: {}, absent: [a] } } ]`:                                 "fixtures[0].content.op",
		`[ { name: x, content: { connection: { label: m, connector: google }, op: google.message.list, absent: [a] } } ]`:                                    "fixtures[0].content.output",
		`[ { name: x, content: { connection: { label: m, connector: google }, op: google.message.list, output: {}, absent: [a], partition: { box: a } } } ]`: "fixtures[0].content.partition.box",
	} {
		_, err := RunFixtures(p, []byte(src), testConnections)
		var pe *ParseError
		if !errors.As(err, &pe) || pe.Path != path {
			t.Errorf("%s: got %v, want an error at %s", src, err, path)
		}
	}
	// An op no connector declares a field map for fails the fixture.
	res, err := RunFixtures(p, []byte(`[ { name: x, content: { connection: { label: m, connector: google }, op: google.nothing.get, output: {}, absent: [a] } } ]`), testConnections)
	if err != nil || res[0].Passed {
		t.Fatalf("%v %+v", err, res)
	}
}

// Canary (17 Testing): with data rules configured, a canary secret in an op output is in no output, log rendering,
// screening block or marker, and a canary in the document is in no error.
func TestContentCanary(t *testing.T) {
	_, p, err := parseNamed([]byte(contentPolicy), WithFieldMaps(firstPartyIndex(t)))
	if err != nil {
		t.Fatal(err)
	}
	secret := canary.GitHubPAT("masking")
	out := `{"items":[{"id":"m1","from":{"name":"Ann","address":"ann@corp.example"},"subject":"key ` + secret + `","snippet":"TCK-123456 ` + secret + `","labels":["INBOX"]}]}`
	r := p.ScreenContent(t.Context(), contentConn, contentOp, p.fieldMaps.FieldMap("google.message.list"), nil, []byte(out))
	for name, b := range map[string]string{"response": string(r.Response.JSON), "log": string(r.Log), "screening": jsonString(r.Screening), "markers": jsonString(r.Response.Markers)} {
		if strings.Contains(b, canary.Marker) {
			t.Errorf("canary in the %s: %s", name, b)
		}
	}
	_, err = documentNamed([]byte("version: 1\nmasking: { rules: [ { name: x, match: { value: { equals: \"" + secret + "\", glob: \"" + secret + "\" } }, action: drop } ] }\n"))
	if err == nil || strings.Contains(err.Error(), canary.Marker) {
		t.Fatalf("error %v", err)
	}
}
