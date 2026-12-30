-- +goose Up
-- read_taints.ref also takes a file handle: an app names the handle it downloaded a file with in kelso_taint_from. The
-- handle's own row goes after its 10 minutes; this one stays for the 7 days of every reference.
ALTER TABLE read_taints DROP CONSTRAINT read_taints_ref_check;
ALTER TABLE read_taints ADD CONSTRAINT read_taints_ref_check
  CHECK (ref LIKE 'evt\_%' OR ref LIKE 'itm\_%' OR ref LIKE 'fh\_%');
