package sqlimport

import (
	"database/sql"          // want `import of database/sql outside gateway/internal/store`
	_ "database/sql/driver" // want `import of database/sql/driver outside`
)

var _ *sql.DB // want `use of database/sql.DB outside`
