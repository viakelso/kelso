package output

// SavedColumns are the columns of a file written to a local path, on a terminal.
var SavedColumns = []Column{{Header: "PATH", Path: "path"}, {Header: "SIZE", Path: "size"}, {Header: "TYPE", Path: "type"},
	{Header: "SHA256", Path: "sha256"}, {Header: "SCREENED", Path: "transformed"}}

// SavedFile is what `kelso files fetch` prints, and an op command with --out on a terminal: where the file went, its
// size, the safe type the gateway delivered it as, its hash, and whether the gateway screened and transformed it.
func SavedFile(path, safeType string, size int64, sha256 string, transformed bool, untrusted string) map[string]any {
	m := map[string]any{"path": path, "size": size, "type": safeType, "sha256": sha256, "transformed": transformed}
	if untrusted != "" {
		m["untrusted"] = untrusted
	}
	return m
}

// SavedContent is a FileResult content after the CLI wrote the handle's bytes to path (25 Input: path is the CLI's
// delivery, not the gateway's): deliver path, the path and the hash; the handle's URL and expiry are dropped, since
// the handle is used up. The rest (class, screened) is kept. content is not changed.
func SavedContent(content map[string]any, path, sha256, untrusted string) map[string]any {
	out := make(map[string]any, len(content)+3)
	for k, v := range content {
		switch k {
		case "url", "expires_at", "fallback", "text":
		default:
			out[k] = v
		}
	}
	out["deliver"] = "path"
	out["path"] = path
	out["sha256"] = sha256
	if untrusted != "" {
		out["untrusted"] = untrusted // the gateway's Kelso-Untrusted: the bytes on disk carry no delimiters
	}
	return out
}
