package containers

import (
	_ "embed"
	"encoding/json"
	"errors"
)

// The seccomp profile of the browser's container: Docker's default one, a copy checked by scripts/docker-seccomp.sh, and
// what Chromium's own sandbox needs on top.
var (
	//go:embed seccomp/docker-default.json
	dockerDefault []byte
	//go:embed seccomp/chromium.json
	forChromium []byte
)

func seccompProfile() ([]byte, error) {
	var profile map[string]json.RawMessage
	var rules, more []json.RawMessage
	if err := errors.Join(json.Unmarshal(dockerDefault, &profile), json.Unmarshal(forChromium, &more)); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(profile["syscalls"], &rules); err != nil {
		return nil, err
	}
	all, err := json.Marshal(append(rules, more...))
	if err != nil {
		return nil, err
	}
	profile["syscalls"] = all
	return json.Marshal(profile)
}
