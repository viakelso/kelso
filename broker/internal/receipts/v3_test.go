package receipts_test

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/netguard"
)

func TestAppendFileV3(t *testing.T) {
	l, pub, _ := setup(t, receipts.Options{})
	ctx := context.Background()
	r := receipt(1)
	if _, _, err := l.AppendFile(ctx, r); !errors.Is(err, receipts.ErrNoHosts) {
		t.Fatalf("no hosts: %v", err)
	}
	r.Op, r.Con, r.Hosts = "jira.attachment.download@1", "con_1", []string{"api.example.test", "media.example.test"}
	signed, _, err := l.AppendFile(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := grant.VerifyReceipt(signed, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got.V != grant.ReceiptV3 || len(got.Hosts) != 2 || got.Hosts[1] != "media.example.test" {
		t.Fatalf("receipt %+v", got)
	}
	if _, _, err := l.Verify(pub); err != nil {
		t.Fatalf("log with a v3 receipt does not verify: %v", err)
	}
	// A host with a path is refused by the receipt rules, so nothing is appended.
	r.Hosts = []string{"api.example.test/secret?sig=x"}
	if _, _, err := l.AppendFile(ctx, r); err == nil {
		t.Fatal("a host with a path was signed")
	}
}

func TestHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://API.Example.test/a?b=c":   "api.example.test",
		"https://files.example.test:8443/": "files.example.test:8443",
		"https://[2001:db8::1]:9000/x":     "[2001:db8::1]:9000",
		"https://[2001:db8::1]/x":          "2001:db8::1",
	} {
		tg, err := netguard.ParseURL(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := receipts.Host(tg); got != want || !grant.ReceiptHostOK(got) {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
