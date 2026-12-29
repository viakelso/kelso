// Command sqlguard runs the sqlguard analyzer as a vet tool: go vet -vettool=/path/to/sqlguard ./...
package main

import (
	"golang.org/x/tools/go/analysis/unitchecker"

	"viakelso.com/kelso/gateway/internal/store/sqlguard"
)

func main() { unitchecker.Main(sqlguard.Analyzer) }
