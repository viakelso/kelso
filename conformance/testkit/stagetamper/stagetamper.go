// Package stagetamper plays someone who changes a staged file's bytes in the gateway's database after the call was
// held, so end-to-end tests can stage the attack without SQL of their own. It lives under testkit, the
// one surface outside the store allowed to touch SQL.
package stagetamper

import (
	"context"
	"fmt"

	"viakelso.com/kelso/conformance/testkit"
)

// FlipByte flips one bit of every sealed chunk of stage id.
func FlipByte(ctx context.Context, db *testkit.DB, id string) error {
	tag, err := db.Admin.Exec(ctx, `UPDATE file_stage_chunks SET ct = set_byte(ct, 20, get_byte(ct, 20) # 1)
		WHERE stage_id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("stagetamper: stage %s has no chunks", id)
	}
	return nil
}
