-- What a key is: a browser host's, or a broker's or pool's (38 Enrolment). A claim is made once and never changes.

-- name: KeyRoleClaim :exec
INSERT INTO key_roles (key_id, role, record_id, created_at)
VALUES (@key_id, @role, @record_id, @now)
ON CONFLICT (key_id) DO NOTHING;

-- name: KeyRoleOf :many
SELECT role, record_id FROM key_roles WHERE key_id = @key_id;
