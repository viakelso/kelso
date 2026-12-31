-- Approval notifications (ADR-0054; gateway/internal/notify).

-- name: NotifyGet :one
SELECT * FROM notify_settings WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: NotifyPut :exec
-- A new destination: the dispatch state starts over (nothing is covered, no open notification, no failures).
INSERT INTO notify_settings (workspace_id, user_id, kind, enabled, detail, reminder_secs, follow_up, hint,
  dest_enc, dest_wdek, dest_kref, created_at, updated_at)
VALUES (@workspace_id, @user_id, @kind, @enabled, @detail, @reminder_secs, @follow_up, @hint,
  @dest_enc, @dest_wdek, @dest_kref, @now, @now)
ON CONFLICT (workspace_id, user_id) DO UPDATE SET kind = EXCLUDED.kind, enabled = EXCLUDED.enabled,
  detail = EXCLUDED.detail, reminder_secs = EXCLUDED.reminder_secs, follow_up = EXCLUDED.follow_up,
  hint = EXCLUDED.hint, dest_enc = EXCLUDED.dest_enc, dest_wdek = EXCLUDED.dest_wdek, dest_kref = EXCLUDED.dest_kref,
  notified_ids = '{}', receipt = '', reminder_due = NULL, last_error = '', failures = 0, retry_at = NULL,
  failing = false, ends_failures = 0, ends_retry_at = NULL, updated_at = EXCLUDED.updated_at;

-- name: NotifyPrefs :execrows
-- Settings without a new destination: the destination and the dispatch state stay.
UPDATE notify_settings SET enabled = @enabled, detail = @detail, reminder_secs = @reminder_secs,
  follow_up = @follow_up, failures = CASE WHEN @enabled::boolean THEN failures ELSE 0 END,
  retry_at = CASE WHEN @enabled::boolean THEN retry_at ELSE NULL END,
  ends_failures = CASE WHEN @enabled::boolean THEN ends_failures ELSE 0 END,
  ends_retry_at = CASE WHEN @enabled::boolean THEN ends_retry_at ELSE NULL END, updated_at = @now
WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: NotifyDelete :execrows
DELETE FROM notify_settings WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: NotifyDue :many
-- The users whose dispatch may run now: notifications on, a destination that isn't failing, no live lease, no
-- backoff.
SELECT user_id FROM notify_settings
WHERE workspace_id = @workspace_id AND enabled AND NOT failing
  AND (lease_until IS NULL OR lease_until < @now::timestamptz) AND (retry_at IS NULL OR retry_at <= @now::timestamptz)
ORDER BY user_id;

-- name: NotifyLease :one
-- Takes the user's dispatch until @until; no row when another instance holds it.
UPDATE notify_settings SET lease_until = @until::timestamptz
WHERE workspace_id = @workspace_id AND user_id = @user_id AND enabled AND NOT failing
  AND (lease_until IS NULL OR lease_until < @now::timestamptz)
RETURNING *;

-- name: NotifyRecord :execrows
-- The outcome of one dispatch; ends the lease. Only while the lease is still this dispatch's (@lease, the
-- lease_until it took) and the destination is still the one it sent to (@dest_enc): a dispatch that outlived its
-- lease must not overwrite the next one's record, and a new destination (NotifyPut) starts over rather than inherit
-- the old one's covered requests, open notification and backoff. No row: NotifyRelease.
UPDATE notify_settings SET notified_ids = @notified_ids, receipt = @receipt, last_sent_at = @last_sent_at,
  reminder_due = @reminder_due, last_ok_at = @last_ok_at, last_error = @last_error, failures = @failures,
  retry_at = @retry_at, failing = @failing, ends_sent_at = @ends_sent_at, ends_failures = @ends_failures,
  ends_retry_at = @ends_retry_at, lease_until = NULL
WHERE workspace_id = @workspace_id AND user_id = @user_id AND lease_until = @lease::timestamptz
  AND dest_enc = @dest_enc;

-- name: NotifyRelease :exec
-- Ends this dispatch's lease (@lease) without recording; a lease another dispatch took since stays.
UPDATE notify_settings SET lease_until = NULL
WHERE workspace_id = @workspace_id AND user_id = @user_id AND lease_until = @lease::timestamptz;

-- name: NotifyTestMark :execrows
-- A test notification is sent now (the owner checking a destination is never held back).
UPDATE notify_settings SET last_test_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: NotifyTestResult :exec
-- A test that gets through clears the failure state: the destination works again, and the dispatcher sends to it.
UPDATE notify_settings SET last_ok_at = CASE WHEN @ok::boolean THEN @now::timestamptz ELSE last_ok_at END,
  last_error = @last_error,
  failing = failing AND NOT @ok::boolean,
  failures = CASE WHEN @ok::boolean THEN 0 ELSE failures END,
  retry_at = CASE WHEN @ok::boolean THEN NULL ELSE retry_at END,
  ends_failures = CASE WHEN @ok::boolean THEN 0 ELSE ends_failures END,
  ends_retry_at = CASE WHEN @ok::boolean THEN NULL ELSE ends_retry_at END
WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: RewrapNotifyDests :many
SELECT user_id, dest_wdek, dest_kref FROM notify_settings
WHERE workspace_id = @workspace_id AND dest_kref <> @keep AND user_id > @after
ORDER BY user_id LIMIT @lim;

-- name: RewrapNotifyDestSwap :execrows
UPDATE notify_settings SET dest_wdek = @wdek, dest_kref = @kref
WHERE workspace_id = @workspace_id AND user_id = @user_id AND dest_kref = @old_kref AND dest_wdek = @old_wdek;

-- name: RewrapNotifyDestsLeft :one
SELECT count(*) FROM notify_settings WHERE workspace_id = @workspace_id AND dest_kref <> @keep;

-- name: NotifyNames :many
-- The registered names of the requesters (agents, devices, people) and apps a names-level notification shows
-- (ADR-0054 §3).
SELECT ag.id, ag.name FROM agents ag WHERE ag.workspace_id = @workspace_id AND ag.id = ANY(sqlc.arg(ids)::text[])
UNION ALL SELECT ap.id, ap.name FROM apps ap WHERE ap.workspace_id = @workspace_id AND ap.id = ANY(sqlc.arg(ids)::text[])
UNION ALL SELECT dv.id, dv.name FROM devices dv WHERE dv.workspace_id = @workspace_id AND dv.id = ANY(sqlc.arg(ids)::text[])
UNION ALL SELECT us.id, COALESCE(NULLIF(us.display_name, ''), us.handle) FROM users us
  WHERE us.workspace_id = @workspace_id AND us.id = ANY(sqlc.arg(ids)::text[]);

-- name: NotifyStage :exec
-- Stages a sealed destination for the user, replacing one staged before, and drops expired ones.
INSERT INTO notify_staged (workspace_id, user_id, id, kind, hint, dest_enc, dest_wdek, dest_kref, created_at, expires_at)
VALUES (@workspace_id, @user_id, @id, @kind, @hint, @dest_enc, @dest_wdek, @dest_kref, @now, @expires_at)
ON CONFLICT (workspace_id, user_id) DO UPDATE SET id = EXCLUDED.id, kind = EXCLUDED.kind, hint = EXCLUDED.hint,
  dest_enc = EXCLUDED.dest_enc, dest_wdek = EXCLUDED.dest_wdek, dest_kref = EXCLUDED.dest_kref,
  created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at;

-- name: NotifyStagedGet :one
SELECT * FROM notify_staged
WHERE workspace_id = @workspace_id AND user_id = @user_id AND id = @id AND expires_at > @now::timestamptz;

-- name: NotifyStagedTake :one
-- Takes the user's staged destination by id once; none when it is another, used or expired.
DELETE FROM notify_staged
WHERE workspace_id = @workspace_id AND user_id = @user_id AND id = @id AND expires_at > @now::timestamptz
RETURNING *;

-- name: NotifyStagedSweep :execrows
DELETE FROM notify_staged WHERE workspace_id = @workspace_id AND expires_at <= @now::timestamptz;

-- name: RewrapNotifyStaged :many
SELECT user_id, id, dest_wdek, dest_kref FROM notify_staged
WHERE workspace_id = @workspace_id AND dest_kref <> @keep AND user_id > @after
ORDER BY user_id LIMIT @lim;

-- name: RewrapNotifyStagedSwap :execrows
UPDATE notify_staged SET dest_wdek = @wdek, dest_kref = @kref
WHERE workspace_id = @workspace_id AND user_id = @user_id AND dest_kref = @old_kref AND dest_wdek = @old_wdek;

-- name: RewrapNotifyStagedLeft :one
SELECT count(*) FROM notify_staged WHERE workspace_id = @workspace_id AND dest_kref <> @keep;
