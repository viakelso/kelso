package httpapi

import "testing"

// New refuses to start on an operation without a class, and on one that takes a caller but says its workspace comes from
// a credential: admitWorkspace couldn't tell that it has to check that caller.
func TestClassesOfRefusesAnUnclassifiedOperation(t *testing.T) {
	op := func(id, ext string) []byte {
		return []byte("paths:\n  /v1/x:\n    get:\n      operationId: " + id + "\n" + ext)
	}
	for name, spec := range map[string][]byte{
		"missing":                            op("getMe", ""),
		"missing on a public operation":      op("getHealth", ""),
		"unknown":                            op("getMe", "      x-kelso-workspace: every\n"),
		"credential where a caller is taken": op("getMe", "      x-kelso-workspace: credential\n"),
		"credential where one is optional":   op("oauthAuthorize", "      x-kelso-workspace: credential\n"),
	} {
		if _, err := classesOf(spec); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	got, err := classesOf(op("oauthToken", "      x-kelso-workspace: credential\n"))
	if err != nil || got["OauthToken"] != "credential" {
		t.Fatalf("a credential on a public operation: %v %v", got, err)
	}
}
