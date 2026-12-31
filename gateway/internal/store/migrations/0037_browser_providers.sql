-- +goose Up
-- Browsers at a provider (docs/design/38-browser-sessions.md). Nothing uses this yet.

-- A browser profile lives on a browser host or at a provider. The provider is a connection that a broker holds, and no
-- broker holds the profile itself.
ALTER TABLE connections
  ADD COLUMN browser_provider_id text,
  ADD CONSTRAINT connections_browser_provider FOREIGN KEY (workspace_id, browser_provider_id) REFERENCES connections (workspace_id, id),
  DROP CONSTRAINT connections_one_holder,
  ADD CONSTRAINT connections_one_holder CHECK (num_nonnulls(broker_group_id, browser_host_id, browser_provider_id) = 1),
  DROP CONSTRAINT connections_profile,
  ADD CONSTRAINT connections_profile CHECK ((broker_group_id IS NULL) = (connector = 'browser')
                                            AND (broker_group_id IS NOT NULL OR broker_id IS NULL));
CREATE INDEX connections_browser_provider ON connections (workspace_id, browser_provider_id) WHERE browser_provider_id IS NOT NULL;

-- A personal provider has only personal profiles of the same owner: anybody else would use a key that isn't theirs.
-- +goose StatementBegin
CREATE FUNCTION kelso_browser_provider() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM 1 FROM connections p
    WHERE p.workspace_id = NEW.workspace_id AND p.id = NEW.browser_provider_id AND p.broker_group_id IS NOT NULL
      AND p.status <> 'pending' -- whoever adopts it still chooses whose it is
      AND (p.scope = 'shared' OR (NEW.scope = 'personal' AND NEW.owner_user_id = p.owner_user_id))
    FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the provider can''t have this browser profile' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_browser_provider() FROM PUBLIC;
CREATE TRIGGER connections_browser_provider BEFORE INSERT OR UPDATE OF browser_provider_id, scope, owner_user_id ON connections
  FOR EACH ROW WHEN (NEW.browser_provider_id IS NOT NULL) EXECUTE FUNCTION kelso_browser_provider();

--   provider          the provider's connector; provider_account: the project or account there that the key opens, as the
--                     provider says it; provider_profile: the profile's id there;
--   every_site        the profile may reach every public site, and hosts is empty;
--   unclear_start     what a start without a clear answer does to the profile: free (by itself, after a time) or wait (until
--                     a person frees it). NULL: as the workspace;
--   released_at       when the profile was given up for good, with no browser left that could write it.
ALTER TABLE browser_profiles
  ADD COLUMN provider         text,
  ADD COLUMN provider_account text,
  ADD COLUMN provider_profile text,
  ADD COLUMN every_site       boolean NOT NULL DEFAULT false,
  ADD COLUMN unclear_start    text CHECK (unclear_start IN ('free', 'wait')),
  ADD COLUMN released_at      timestamptz,
  ADD CONSTRAINT browser_profiles_provider CHECK (num_nonnulls(provider, provider_account, provider_profile) IN (0, 3)),
  ADD CONSTRAINT browser_profiles_every_site CHECK (NOT every_site OR hosts = '{}');
-- Two connections of one external profile would each have a queue of their own, and so two browsers. That holds across
-- the connections of one account too, and until the profile is released, not only until its connection is removed.
CREATE UNIQUE INDEX browser_profiles_external ON browser_profiles (workspace_id, provider, provider_account, provider_profile)
  WHERE released_at IS NULL;

ALTER TABLE workspaces
  ADD COLUMN browser_unclear_start text NOT NULL DEFAULT 'free' CHECK (browser_unclear_start IN ('free', 'wait'));

-- Browsers that run at a provider, or that may. A row is committed before the start is sent, and a start is sent once.
--   provider_id    the connection whose key starts and ends it;
--   connection_id  the profile; NULL for a browser that was found and whose profile nobody knows any more;
--   session_id     the session it was started for; NULL for one that was found, and for a restore that forgot whether
--                  something was started;
--   number         the profile's number when it was started;
--   root           the person on whose authority it is ended;
--   external_id    the provider's id of the running browser;
--   state          sending: whether it was sent isn't known yet. unclear: no clear answer so far; whoever sent it may still
--                  get one. refused: certainly not
--                  started. running. ending: the provider has been asked, or will be. ended: the browser is gone, and the
--                  profile may not be saved yet. saved: the profile can be used again. freed: still unclear, but the
--                  profile was given back;
--   holds          nobody else gets the profile while this is true;
--   sent_at        when the start was sent; for one that was found, when it was found;
--   started_at     when the browser started, as the provider or its answer says. NULL: not known. Only from here can the
--                  provider's limit be counted, because a start can be carried out late;
--   limit_s        after how long the provider ends the browser by itself; NULL: it has no such limit;
--   searched_at    when a complete search last found nothing of it;
--   next_try       when a gateway has to look at it again; NULL when nothing is left to do.
CREATE TABLE browser_runs (
  workspace_id  text        NOT NULL,
  id            text        NOT NULL CHECK (id LIKE 'brr\_%'),
  provider_id   text        NOT NULL,
  connection_id text,
  session_id    text,
  number        bigint,
  root          text        NOT NULL,
  external_id   text,
  state         text        NOT NULL CHECK (state IN ('sending', 'unclear', 'refused', 'running', 'ending', 'ended', 'saved', 'freed')),
  holds         boolean     NOT NULL,
  limit_s       integer     CHECK (limit_s > 0),
  sent_at       timestamptz NOT NULL,
  started_at    timestamptz,
  searched_at   timestamptz,
  ended_at      timestamptz,
  end_reason    text,
  freed_by      text,
  tries         integer     NOT NULL DEFAULT 0,
  next_try      timestamptz,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, provider_id) REFERENCES connections (workspace_id, id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
  FOREIGN KEY (workspace_id, session_id) REFERENCES browser_sessions (workspace_id, id),
  UNIQUE (workspace_id, provider_id, external_id),
  CONSTRAINT browser_runs_holds CHECK (NOT holds OR state NOT IN ('refused', 'saved', 'freed')),
  CONSTRAINT browser_runs_known CHECK (external_id IS NOT NULL OR state NOT IN ('running', 'ending', 'ended', 'saved'))
);
SELECT kelso_workspace_table('browser_runs');
CREATE UNIQUE INDEX browser_runs_one ON browser_runs (workspace_id, connection_id) WHERE holds;
CREATE INDEX browser_runs_due ON browser_runs (workspace_id, next_try) WHERE next_try IS NOT NULL;

-- A start is never made to look unsent, and what is over never runs again: it can only be ended once more, when the
-- provider still lists it. A profile that was given back can't be taken again by a browser that turns up late: somebody
-- else may have it. And a profile is let go only when nothing was started, when it is saved, or when it is given back.
-- +goose StatementBegin
CREATE FUNCTION kelso_browser_run() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.sent_at <> OLD.sent_at OR (OLD.external_id IS NOT NULL AND NEW.external_id IS DISTINCT FROM OLD.external_id)
     OR (NEW.holds AND NOT OLD.holds)
     OR (OLD.holds AND NOT NEW.holds AND NEW.state NOT IN ('refused', 'saved', 'freed'))
     OR (OLD.connection_id IS NOT NULL AND NEW.connection_id IS DISTINCT FROM OLD.connection_id)
     OR (NEW.state <> OLD.state AND NOT CASE OLD.state
           WHEN 'sending' THEN NEW.state IN ('unclear', 'refused', 'running', 'ending')
           WHEN 'unclear' THEN NEW.state IN ('refused', 'running', 'ending', 'freed')
           WHEN 'running' THEN NEW.state IN ('ending', 'ended')
           WHEN 'ending'  THEN NEW.state = 'ended'
           WHEN 'ended'   THEN NEW.state IN ('saved', 'ending')
           WHEN 'saved'   THEN NEW.state = 'ending'
           WHEN 'freed'   THEN NEW.state = 'ending'
           ELSE false END) THEN
    RAISE EXCEPTION 'a browser run can''t go back' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_browser_run() FROM PUBLIC;
CREATE TRIGGER browser_runs_forward BEFORE UPDATE ON browser_runs FOR EACH ROW EXECUTE FUNCTION kelso_browser_run();

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
