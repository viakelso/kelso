package sqltest

import (
	"database/sql" // want `import of database/sql outside gateway/internal/store`
	"testing"
)

func TestX(t *testing.T) { var _ *sql.DB } // want `use of database/sql.DB outside`
