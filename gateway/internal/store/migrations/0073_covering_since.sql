-- +goose Up
-- Since when a watch misses nothing without a gap that says so (23 Covering). Both are NULL until that is known, so for every
-- row of an earlier release.
--
--   sources.covering_since  since when the source finds each change of its kind; a gap moves it forward, and it is NULL
--                           again when the source lapses, moves to another broker or loses the stream that alone feeds it;
--   watches.active_since    since when the watch gets what its source finds: set after the commit that made it active or
--                           changed what it gets, because a batch taken in before that commit passes it by.
ALTER TABLE sources ADD COLUMN covering_since timestamptz;
ALTER TABLE watches ADD COLUMN active_since timestamptz;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
