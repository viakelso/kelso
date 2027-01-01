package tunnelhub

import (
	"testing"
	"time"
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
