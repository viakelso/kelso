package envelope_test

import (
	"testing"

	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/envelope"
	"viakelso.com/kelso/pkg/keywrap/envelope/envtest"
)

func TestMemoryConformance(t *testing.T) {
	envtest.Run(t, func(*testing.T) envtest.Fixture {
		m := envelope.NewMemory()
		return envtest.Fixture{Store: m, A: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", B: "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb",
			Put: func(_ *testing.T, x envelope.Material) { m.Put(x) }}
	})
}

// TestSplit: the deployment's keys stay in the keyring, workspace keys go to the envelope.
func TestSplit(t *testing.T) {
	ctx := t.Context()
	root := envtest.NewRoot(t)
	kr := envtest.NewKeyring(t)
	s := envelope.Split{Deployment: kr, Workspaces: envelope.New(root, envelope.NewMemory())}
	id, err := s.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity)
	if err != nil || id.Backend != "localfile" {
		t.Fatalf("identity key = %+v, %v; want it in the keyring", id, err)
	}
	if _, err := s.Sign(ctx, id, []byte("x")); err != nil {
		t.Fatal(err)
	}
	w, err := s.Rotate(ctx, "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", keywrap.PurposeData)
	if err != nil || w.Backend != envelope.Backend {
		t.Fatalf("workspace key = %+v, %v; want it in the envelope", w, err)
	}
	if err := s.Disable(ctx, keywrap.WorkspaceDeployment); err == nil {
		t.Fatal("Disable reached the deployment's keys")
	}
	if _, err := s.Current(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity); err != nil {
		t.Fatalf("identity after a refused Disable: %v", err)
	}
}
