-- +goose Up
-- What a personal connection keeps when somebody else loosens the workspace (14 Kept settings): ask and deny rules in
-- its owner's entry, their ids beginning with kept-. notice: since when, and what else loosened for it, for the owner to
-- read; NULL when there is nothing to say.
ALTER TABLE connection_policies ADD COLUMN notice jsonb;

-- The owner writes the entry as before. Anybody else may only add such rules at its end: the owner's shortcut and every
-- rule already there stay as they are, so nobody widens what a member's connection lets through. An entry stays with its
-- connection, whoever writes it: moved away, it would leave the connection without its owner's limits. updated_by names the
-- owner either way, whose entry it is; the audit log names who loosened the workspace.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_connection_policy_owner() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  c_scope text;
  c_owner text;
  actor   text := nullif(current_setting('kelso.actor', true), '');
  was     jsonb := '{"rules": []}';
  n       integer;
BEGIN
  SELECT scope, owner_user_id INTO c_scope, c_owner FROM connections
    WHERE workspace_id = NEW.workspace_id AND id = NEW.connection_id FOR SHARE;
  IF c_scope IS DISTINCT FROM 'personal' OR NEW.updated_by IS DISTINCT FROM c_owner OR actor IS NULL THEN
    RAISE EXCEPTION 'only a personal connection''s owner writes its policy entry' USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF (NEW.workspace_id, NEW.connection_id) IS DISTINCT FROM (OLD.workspace_id, OLD.connection_id) THEN
      RAISE EXCEPTION 'a policy entry stays with its connection' USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  IF actor = c_owner THEN
    RETURN NEW;
  END IF;
  -- Read rather than taken from OLD: an upsert fires this for the row it would insert first.
  SELECT coalesce((SELECT document FROM connection_policies
    WHERE workspace_id = NEW.workspace_id AND connection_id = NEW.connection_id), was) INTO was;
  n := coalesce(jsonb_array_length(was->'rules'), 0);
  -- The checks of the rules below say nothing about a value that isn't an array: comparisons with NULL let it through.
  IF jsonb_typeof(NEW.document->'rules') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'the rules of a policy entry are a list' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.document - 'rules' IS DISTINCT FROM was - 'rules'
     OR jsonb_array_length(NEW.document->'rules') < n
     OR EXISTS (
       SELECT 1 FROM jsonb_array_elements(NEW.document->'rules') WITH ORDINALITY AS r(rule, i)
       WHERE CASE WHEN i <= n THEN rule IS DISTINCT FROM was->'rules'->(i::integer - 1)
             ELSE coalesce(rule->>'id', '') NOT LIKE 'kept-%' OR coalesce(rule->>'outcome', '') NOT IN ('ask', 'deny') END) THEN
    RAISE EXCEPTION 'only a personal connection''s owner changes its policy entry; others add rules that keep it as it was'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
