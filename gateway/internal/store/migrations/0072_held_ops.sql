-- +goose Up
-- The ops that an approval may hold without a connection: every op that the gateway holds under the two-person rule. One that is
-- missing here can't be asked for at all.
ALTER TABLE approvals DROP CONSTRAINT approvals_workspace_ops;
ALTER TABLE approvals ADD CONSTRAINT approvals_workspace_ops CHECK (connection_id IS NOT NULL OR op IN (
  'kelso.policy.activate@1', 'kelso.settings.team@1', 'kelso.team.member@1', 'kelso.settings.confirmations@1',
  'kelso.passkey.enrol@1', 'kelso.settings.idp@1', 'kelso.settings.limits@1', 'kelso.settings.access@1'));

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
