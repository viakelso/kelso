-- +goose Up
-- connections.account_id_steady: whether the account id steady_account_id is the account's own, in the broker's word; NULL when
-- it doesn't say. The word counts only while steady_account_id is the connection's account_id: a new account comes without it.
ALTER TABLE connections ADD COLUMN account_id_steady boolean;
ALTER TABLE connections ADD COLUMN steady_account_id text;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
