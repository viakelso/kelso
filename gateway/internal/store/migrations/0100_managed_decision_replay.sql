-- +goose Up
-- Product decisions are spent across all the app's workspaces before the workspace decision commits (35).
-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema() || '_identity';
BEGIN
  EXECUTE format('ALTER TABLE %I.managing_app_jtis DROP CONSTRAINT managing_app_jtis_kind_check', sch);
  EXECUTE format('ALTER TABLE %I.managing_app_jtis ADD CONSTRAINT managing_app_jtis_kind_check CHECK (kind IN (''client'', ''assertion'', ''decision''))', sch);
END
$$;
-- +goose StatementEnd

-- +goose Down
SELECT 1;
