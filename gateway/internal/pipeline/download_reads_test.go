package pipeline_test

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	cfakes "viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// mailCatalog resolves google.message.get on the mail connection.
type mailCatalog struct{ core.Catalog }

var mailRef = core.ConnectionRef{ID: "con_mail", Label: "mail", Connector: "google"}

func (mailCatalog) Resolve(_ context.Context, _ core.Principal, _, op string, v int) (core.OpDef, kit.AnyOp, error) {
	return core.OpDef{Connection: mailRef, Op: core.OpRef{ID: op, Version: max(v, 1), Kind: manifest.KindRead}}, nil, nil
}

type mailMap struct{ t *testing.T }

func (m mailMap) FieldMap(_ context.Context, _ core.WorkspaceID, def core.OpDef) (*manifest.ContentMap, error) {
	fm, err := cfakes.FieldMap(def.Connection.Connector, def.Op.ID)
	if err != nil {
		m.t.Fatal(err)
	}
	return &fm, nil
}

type mailFilters struct{}

func (mailFilters) FilterConnection(context.Context, core.Principal, core.OpDef) (screen.Connection, error) {
	return screen.Connection{ID: string(mailRef.ID), Label: mailRef.Label, Connector: "google", Mode: "enforce",
		Locks: []screen.Lock{{Connection: mailRef.Label, Scope: map[string]string{"mailbox": "*"}, NeverPass: []string{screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail}}}, Partition: map[string]string{"mailbox": "alice.tester@example.com"}}, nil
}

// The metadata read of a mail attachment download (google.message.get) is refused with withheld_by_filter when the
// message is an auth_mail item, before any file step; other messages pass.
func TestRefuseFilteredItem(t *testing.T) {
	p, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: mailCatalog{}, Runtime: stubRuntime{}, Policy: &fakes.PolicyEngine{},
		Approvals: &fakes.ApprovalService{}, Filter: filter.New(), FieldMaps: mailMap{t}, Filters: mailFilters{},
		Audit: &fakes.AuditLog{},
		Tx:    func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }})
	if err != nil {
		t.Fatal(err)
	}
	pr := core.Principal{Workspace: "wsp_1", ID: "usr_a", Kind: "user"}
	auth, plain := 0, 0
	for _, m := range cfakes.GmailFixtures {
		err := p.RefuseFilteredItem(context.Background(), pr, mailRef.ID, "google.message.get", 1,
			cfakes.GmailProjectedGet(m.ID))
		switch {
		case m.Expect.AuthMail:
			auth++
			if kelso.CodeOf(err) != problem.WithheldByFilter {
				t.Errorf("%s: auth mail: %v", m.ID, err)
			}
		default:
			plain++
			if err != nil {
				t.Errorf("%s: %v", m.ID, err)
			}
		}
	}
	if auth == 0 || plain == 0 {
		t.Fatalf("fixtures: %d auth mail, %d other", auth, plain)
	}
}

// markedFilters are mailFilters where sensitive text is let through.
type markedFilters struct{}

func (markedFilters) FilterConnection(context.Context, core.Principal, core.OpDef) (screen.Connection, error) {
	return screen.Connection{ID: string(mailRef.ID), Label: mailRef.Label, Connector: "google", Mode: "enforce", Sensitive: screen.SensitiveMark}, nil
}

// Where sensitive text is let through, the attachment of a sign-in mail is no longer refused for being one.
func TestSignInMailAttachmentLetThrough(t *testing.T) {
	p, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: mailCatalog{}, Runtime: stubRuntime{}, Policy: &fakes.PolicyEngine{},
		Approvals: &fakes.ApprovalService{}, Filter: filter.New(), FieldMaps: mailMap{t}, Filters: markedFilters{}, Audit: &fakes.AuditLog{},
		Tx: func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range cfakes.GmailFixtures {
		if err := p.RefuseFilteredItem(context.Background(), core.Principal{Workspace: "wsp_1", ID: "usr_a", Kind: "user"}, mailRef.ID,
			"google.message.get", 1, cfakes.GmailProjectedGet(m.ID)); err != nil {
			t.Errorf("%s: %v", m.ID, err)
		}
	}
}

type stubRuntime struct{ core.OpRuntime }

type brokenMap struct{}

func (brokenMap) FieldMap(context.Context, core.WorkspaceID, core.OpDef) (*manifest.ContentMap, error) {
	return nil, errors.New("field map store down")
}

// A field map that doesn't load refuses the metadata read: without the item map nothing would be classed auth_mail.
func TestRefuseFilteredItemFailsClosed(t *testing.T) {
	p, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: mailCatalog{}, Runtime: stubRuntime{}, Policy: &fakes.PolicyEngine{},
		Approvals: &fakes.ApprovalService{}, Filter: filter.New(), FieldMaps: brokenMap{}, Filters: mailFilters{},
		Audit: &fakes.AuditLog{},
		Tx:    func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }})
	if err != nil {
		t.Fatal(err)
	}
	pr := core.Principal{Workspace: "wsp_1", ID: "usr_a", Kind: "user"}
	err = p.RefuseFilteredItem(context.Background(), pr, mailRef.ID, "google.message.get", 1,
		cfakes.GmailProjectedGet(cfakes.GmailFixtures[0].ID))
	if kelso.CodeOf(err) != problem.WithheldByFilter {
		t.Fatalf("broken field map: %v", err)
	}
}
