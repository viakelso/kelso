package sigstore

import (
	"encoding/json"
	"maps"
	"slices"
)

// GitHubProvenance is an in-toto statement with the SLSA v1 provenance predicate GitHub's build provenance
// attestation writes for a workflow run on a tag (buildType https://actions.github.io/buildtypes/workflow/v1),
// over subjects (name -> sha256). callerWorkflow is the workflow the run started from (.github/workflows/…).
func GitHubProvenance(subjects map[string]string, repository, callerWorkflow, tag, commit string) ([]byte, error) {
	var subj []any
	for _, n := range slices.Sorted(maps.Keys(subjects)) {
		subj = append(subj, map[string]any{"name": n, "digest": map[string]string{"sha256": subjects[n]}})
	}
	ref := "refs/tags/" + tag
	st := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       subj,
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType": "https://actions.github.io/buildtypes/workflow/v1",
				"externalParameters": map[string]any{"workflow": map[string]string{
					"ref": ref, "repository": repository, "path": callerWorkflow}},
				"internalParameters": map[string]any{"github": map[string]string{
					"event_name": "push", "runner_environment": "github-hosted"}},
				"resolvedDependencies": []any{map[string]any{"uri": "git+" + repository + "@" + ref,
					"digest": map[string]string{"gitCommit": commit}}},
			},
			"runDetails": map[string]any{
				"builder":  map[string]string{"id": "https://github.com/actions/runner/github-hosted"},
				"metadata": map[string]string{"invocationId": repository + "/actions/runs/1/attempts/1"},
			},
		},
	}
	return json.Marshal(st)
}
