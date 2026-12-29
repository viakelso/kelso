-- The registered app an approval's requester acts with, for the approval page's return_to.

-- name: ApprovalRequesterApp :many
-- The active app of the nearest family in the approval's family lineage that carries one (principal.app), with
-- its registered redirect URIs. The walk stops after 16 hops, as GetTokenFamilyChain's does.
WITH RECURSIVE chain AS (
  SELECT f.workspace_id, f.id, f.parent_family_id, f.app_id, 0 AS hop
  FROM approvals a
  JOIN token_families f ON f.workspace_id = a.workspace_id AND f.id = a.family_id
  WHERE a.workspace_id = @workspace_id AND a.id = @id
  UNION ALL
  SELECT p.workspace_id, p.id, p.parent_family_id, p.app_id, c.hop + 1
  FROM token_families p
  JOIN chain c ON p.workspace_id = c.workspace_id AND p.id = c.parent_family_id
  WHERE c.hop < 16 AND c.app_id IS NULL
)
SELECT ap.id, ap.name, ap.redirect_uris, ap.status
FROM chain c
JOIN apps ap ON ap.workspace_id = c.workspace_id AND ap.id = c.app_id
ORDER BY c.hop
LIMIT 1;
