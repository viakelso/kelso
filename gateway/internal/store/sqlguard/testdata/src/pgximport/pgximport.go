package pgximport

import "github.com/jackc/pgx/v5" // want `import of github.com/jackc/pgx/v5 outside`

var _ pgx.Conn // want `use of github.com/jackc/pgx/v5.Conn outside`
