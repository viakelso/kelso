-- Joining a workspace by invite (29 Invitations, step 3), identity side.

-- name: CreateInviteCeremony :one
-- The registration of a new account by invite: the invite it was begun with, and the id and display name of the
-- account it creates.
INSERT INTO webauthn_ceremonies (id, kind, challenge, invite_id, new_account_id, new_account_name, expires_at, created_at)
VALUES (@id, 'register', @challenge, @invite_id, @new_account_id, @new_account_name::text, @expires_at, @now)
RETURNING *;
