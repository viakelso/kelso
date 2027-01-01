-- +goose Up
-- A removed profile keeps its numbered tombstone until its worker confirms deletion.
ALTER TABLE browser_profiles
  ADD COLUMN deletion_requested_at timestamptz,
  ADD COLUMN deleted_at timestamptz,
  ADD COLUMN deletion_failed boolean NOT NULL DEFAULT false,
  ADD COLUMN dismissed_at timestamptz,
  ADD CONSTRAINT browser_profile_deleted_requested CHECK (deleted_at IS NULL OR deletion_requested_at IS NOT NULL);
