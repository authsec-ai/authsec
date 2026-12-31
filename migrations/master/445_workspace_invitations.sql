-- ============================================================================
-- 445: multi-user workspace access (track mu-backend, AS-250..AS-254)
--
-- 1. workspace_invitations: an administrator invites a person by email. The
--    person gets a single-use link; only the SHA-256 hash of its token is
--    stored (token_hash). A resend replaces the hash (the old link dies) and
--    renews expires_at. Accepting creates or activates the user, the admin
--    role binding and the membership in one transaction and marks the row
--    accepted. Email delivery is tracked on the row (delivery_*), apart from
--    the invitation's own status, so a failed email leaves a pending,
--    re-sendable invitation. invited_by / accepted_user_id are history
--    (no foreign key: an inviter may be a member from another workspace, and
--    the record outlives account deletions).
--
-- 2. workspace_memberships.status admits 'removed' (an administrator removed
--    the member; the row stays so every session and sign-in is refused).
--
-- 3. workspace_memberships.sessions_revoked_before: suspending or removing a
--    member ends every session issued before that moment (the per-request
--    check compares the token's iat); reactivation does not revive them.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.workspace_invitations (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id          uuid NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    email                 text NOT NULL,
    name                  text NOT NULL DEFAULT '',
    role                  text NOT NULL DEFAULT 'admin',
    token_hash            text NOT NULL,
    status                text NOT NULL DEFAULT 'pending',
    invited_by            uuid,
    expires_at            timestamptz NOT NULL,
    accepted_at           timestamptz,
    accepted_user_id      uuid,
    cancelled_at          timestamptz,
    cancelled_by          uuid,
    delivery_status       text NOT NULL DEFAULT 'pending',
    delivery_attempts     integer NOT NULL DEFAULT 0,
    delivery_last_at      timestamptz,
    delivery_last_error   text,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT workspace_invitations_role_chk CHECK (role IN ('admin')),
    CONSTRAINT workspace_invitations_status_chk CHECK (status IN ('pending', 'accepted', 'cancelled')),
    CONSTRAINT workspace_invitations_delivery_chk CHECK (delivery_status IN ('pending', 'sent', 'failed', 'not_configured')),
    CONSTRAINT workspace_invitations_email_lower_chk CHECK (email = lower(email)),
    CONSTRAINT workspace_invitations_workspace_id_id_key UNIQUE (workspace_id, id)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_workspace_invitations_token_hash
    ON public.workspace_invitations (token_hash);
-- One open invitation per (workspace, email).
CREATE UNIQUE INDEX IF NOT EXISTS uq_workspace_invitations_open_email
    ON public.workspace_invitations (workspace_id, email) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_workspace_invitations_ws_created
    ON public.workspace_invitations (workspace_id, created_at DESC);

ALTER TABLE public.workspace_memberships DROP CONSTRAINT IF EXISTS workspace_memberships_status_chk;
ALTER TABLE public.workspace_memberships ADD CONSTRAINT workspace_memberships_status_chk
    CHECK (status IN ('active', 'invited', 'suspended', 'left', 'removed'));

ALTER TABLE public.workspace_memberships ADD COLUMN IF NOT EXISTS sessions_revoked_before timestamptz;

COMMENT ON COLUMN public.workspace_memberships.sessions_revoked_before IS
    'Sessions of this member issued at or before this time are refused (suspend/remove); NULL = none.';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.workspace_invitations');
    END IF;
END $$;
