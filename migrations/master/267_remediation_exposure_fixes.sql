-- 267_remediation_exposure_fixes.sql
--
-- The fixes that close exposures (SPEC-authsec-iga-backend.md §7.2; SecOps
-- batch 3, track c6) are remediation kinds (W8, 230):
--
--   cognito_disable_self_signup      UpdateUserPool: admin-only sign-up
--   cognito_disable_unauthenticated  UpdateIdentityPool: no guest identities
--   cognito_set_identity_pool_roles  SetIdentityPoolRoles: replace or remove
--                                    the roles an identity pool hands out
--   s3_block_public_access           PutPublicAccessBlock on one bucket
--   iam_delete_user                  delete a user an attacker created:
--                                    always a prepared change, approved by
--                                    a second person; AuthSec never deletes
--
-- The kind CHECK of agent_remediation is widened to admit them. Expand only
-- (every existing kind stays); idempotent. 001_bootstrap.sql carries the
-- same statement.
--
-- MERGE NOTE: another batch-3 track that widens the same CHECK must keep the
-- union of both lists; the constraint is replaced as a whole.

ALTER TABLE public.agent_remediation DROP CONSTRAINT IF EXISTS agent_remediation_kind_check;
ALTER TABLE public.agent_remediation ADD CONSTRAINT agent_remediation_kind_check CHECK (kind IN (
    'remove_grant', 'rotate_secret', 'rotate_iam_key', 'rotate_provider_key', 'retire_agent', 'revert_snapshot',
    'cognito_disable_self_signup', 'cognito_disable_unauthenticated', 'cognito_set_identity_pool_roles',
    's3_block_public_access', 'iam_delete_user'));
