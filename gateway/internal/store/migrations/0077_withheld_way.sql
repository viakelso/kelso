-- +goose Up
-- withheld_items.way: the way kelso read the value, 'api' or 'tool' (09 A provider's rule). A service's rule can keep a caller off
-- what came by one of them, also when the value is released later. NULL, as for values from before and those of events, counts
-- as 'api'.
ALTER TABLE withheld_items ADD COLUMN way text CHECK (way IN ('api', 'tool'));

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
