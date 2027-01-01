package tunnelhub

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

func TestServiceQuestionsAreOffUntilTheCompleteHumanPathAndBrokerAgree(t *testing.T) {
	for _, tc := range []struct {
		name             string
		cfg              Config
		offer            uint32
		version, seconds uint32
	}{
		{"no human path", Config{}, 1, 0, 0},
		{"older broker", Config{ServiceQuestions: 1}, 0, 0, 0},
		{"unknown broker protocol", Config{ServiceQuestions: 1}, 2, 0, 0},
		{"default retention", Config{ServiceQuestions: 1}, 1, 1, 86400},
		{"operator retention", Config{ServiceQuestions: 1, ServiceQuestionRetention: 2 * time.Hour}, 1, 1, 7200},
		{"invalid retention", Config{ServiceQuestions: 1, ServiceQuestionRetention: -time.Second}, 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			version, seconds := serviceQuestionWelcome(tc.cfg, tc.offer)
			if version != tc.version || seconds != tc.seconds {
				t.Fatal("wrong negotiated question capability or retention", version, seconds)
			}
		})
	}
}

func TestAStagingHelloDoesNotAdvertiseServiceQuestions(t *testing.T) {
	// Field 17 belongs to staging in the deployed protocol. A staging-only broker has no person-answer capability.
	var hello brokerv1.Hello
	if err := proto.Unmarshal([]byte{0x88, 0x01, 0x01}, &hello); err != nil {
		t.Fatal(err)
	}
	if hello.GetStagingProtocol() != 1 || hello.GetServiceQuestions() != 0 {
		t.Fatal("staging changed the service-question capability")
	}
	if err := proto.Unmarshal([]byte{0x90, 0x01, 0x01}, &hello); err != nil {
		t.Fatal(err)
	}
	if hello.GetSealedStagingProtocol() != 1 || hello.GetServiceQuestions() != 0 || hello.GetStagingProtocol() != 0 {
		t.Fatal("sealed staging changed the service-question capability")
	}
	hello.StagingProtocol = 1
	hello.ServiceQuestions = 1
	wire, err := proto.Marshal(&hello)
	if err != nil {
		t.Fatal(err)
	}
	var got brokerv1.Hello
	if err := proto.Unmarshal(wire, &got); err != nil {
		t.Fatal(err)
	}
	if got.GetStagingProtocol() != 1 || got.GetServiceQuestions() != 1 || got.GetSealedStagingProtocol() != 1 {
		t.Fatal("one capability replaced the other")
	}
}

func TestAServiceQuestionsHelloDoesNotAdvertiseSealedStaging(t *testing.T) {
	var hello brokerv1.Hello
	if err := proto.Unmarshal([]byte{0x98, 0x01, 0x01}, &hello); err != nil {
		t.Fatal(err)
	}
	if hello.GetServiceQuestions() != 1 || hello.GetSealedStagingProtocol() != 0 || hello.GetStagingProtocol() != 0 {
		t.Fatal("service questions enabled a staging capability")
	}
}
