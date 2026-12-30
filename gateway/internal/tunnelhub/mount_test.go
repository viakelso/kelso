package tunnelhub

import (
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/routes"
)

// A procedure added to the Tunnel service without a workspace class stops the start, instead of being served under the
// class of its neighbours.
func TestNewProcedureNeedsAClass(t *testing.T) {
	file := protodesc.ToFileDescriptorProto(brokerv1.File_kelso_broker_v1_tunnel_proto)
	mounted := func() error {
		t.Helper()
		fd, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
		if err != nil {
			t.Fatal(err)
		}
		set := routes.New()
		mount(set, fd.Services().ByName("Tunnel"), http.NotFoundHandler())
		_, err = set.Handler()
		return err
	}
	if err := mounted(); err != nil {
		t.Fatalf("the service as it is: %v", err)
	}
	for _, svc := range file.Service {
		if svc.GetName() == "Tunnel" {
			m := proto.Clone(svc.Method[0]).(*descriptorpb.MethodDescriptorProto)
			m.Name = proto.String("New")
			svc.Method = append(svc.Method, m)
		}
	}
	if err := mounted(); err == nil || !strings.Contains(err.Error(), `"/kelso.broker.v1.Tunnel/New"`) {
		t.Fatalf("a new procedure: %v", err)
	}
}
