package store_test

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// noWorkspaceFilter lists the queries that neither filter nor write by workspace_id, with the reason.
var noWorkspaceFilter = map[string]string{
	"CurrentWorkspace":        "reads the setting WithWorkspace made",
	"LockWorkspaceKeyPurpose": "takes an advisory lock keyed by workspace and purpose; touches no table",
	"LockKeyMaterial":         "takes an advisory lock keyed by workspace; touches no table",
	"UpstreamNotifyEnded":     "sends a notification naming the workspace; touches no table",
	"BrowserHostCutNotify":    "sends a notification naming the workspace; touches no table",
}

var (
	lineComment = regexp.MustCompile(`--[^\n]*`)
	// workspace_id = @workspace_id (any table alias) in a WHERE or JOIN condition.
	workspaceFilter = regexp.MustCompile(`(?i)\bworkspace_id\s*=\s*(@workspace_id\b|sqlc\.arg\(\s*workspace_id\s*\))`)
	// INSERT INTO t (workspace_id, …) VALUES (@workspace_id, …): the workspace is the first column and the first value.
	workspaceInsert = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+\w+\s*\(\s*workspace_id\s*,.*?\)\s*VALUES\s*\(\s*(@workspace_id\b|sqlc\.arg\(\s*workspace_id\s*\))`)
)

// stripComments removes SQL line comments, so a parameter named only in a comment doesn't count.
func stripComments(sql string) string { return lineComment.ReplaceAllString(sql, "") }

var queryName = regexp.MustCompile(`(?m)^-- name: (\w+) :\w+`)

// Two lines of defence (11 Workspace isolation): besides RLS, every query in queries/*.sql filters by
// "workspace_id = @workspace_id" or inserts @workspace_id as the first column's value. Comments don't count. This
// covers the files added later.
func TestEveryQueryTakesWorkspaceID(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("queries", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no query files: %v", err)
	}
	n := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		locs := queryName.FindAllStringSubmatchIndex(text, -1)
		for i, loc := range locs {
			end := len(text)
			if i+1 < len(locs) {
				end = locs[i+1][0]
			}
			name, body := text[loc[2]:loc[3]], text[loc[1]:end]
			n++
			if _, ok := noWorkspaceFilter[name]; ok {
				continue
			}
			body = stripComments(body)
			if !workspaceFilter.MatchString(body) && !workspaceInsert.MatchString(body) {
				t.Errorf("%s: query %s neither filters by workspace_id = @workspace_id nor inserts @workspace_id first", f, name)
			}
		}
	}
	if n < 10 {
		t.Fatalf("found only %d queries", n)
	}
}

func TestWorkspaceFilterPatterns(t *testing.T) {
	for sql, want := range map[string]bool{
		"SELECT * FROM users WHERE workspace_id = @workspace_id AND id = @id":                     true,
		"SELECT 1 FROM b JOIN r ON r.id = b.role_id WHERE b.workspace_id=@workspace_id":           true,
		"UPDATE t SET x = 1 WHERE workspace_id = sqlc.arg(workspace_id)":                          true,
		"INSERT INTO users (workspace_id, id) VALUES (@workspace_id, @id) RETURNING *":            true,
		"-- workspace_id = @workspace_id\nSELECT * FROM users":                                    false,
		"SELECT * FROM users WHERE id = @id -- workspace_id = @workspace_id":                      false,
		"INSERT INTO users (id, workspace_id) VALUES (@id, @workspace_id)":                        false,
		"INSERT INTO users (workspace_id, id) SELECT @workspace_id, id FROM users WHERE id = @id": false,
		"SELECT * FROM users WHERE id = @id RETURNING @workspace_id":                              false,
		"SELECT * FROM users WHERE other_workspace_id = @workspace_id":                            false,
		"SELECT * FROM users WHERE workspace_id = @workspace_id_other":                            false,
	} {
		body := stripComments(sql)
		if got := workspaceFilter.MatchString(body) || workspaceInsert.MatchString(body); got != want {
			t.Errorf("%q: %v, want %v", sql, got, want)
		}
	}
}
