-- +goose Up
-- Earlier former-store records kept no distinction between a pool's confirmation and an operator's settlement. Until a pool
-- confirms again, neither is evidence that credentials were destroyed. A sealed deletion keeps what it recorded at the time.
-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema() || '_identity';
BEGIN
  EXECUTE format($sql$
    UPDATE %1$I.former_pool_stores f SET state = 'active'
    WHERE f.state = 'removed'
      AND NOT EXISTS (SELECT 1 FROM %1$I.workspace_removals r WHERE r.workspace_id = f.workspace_id AND r.state = 'sealed')
  $sql$, sch);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
