-- ============================================================================
-- 451: aws_managed_resource -- what AuthSec's own event-stream stacks created
-- in a customer account (track p1-provenance, AS-260..AS-264).
--
-- One row per resource one of a connector's own CloudFormation stacks reports
-- (DescribeStackResources through the discovery role): the single-region
-- stack, each StackSet member stack and the StackSet launcher, found by their
-- ConnectorId parameter. Detection reads it to tell AuthSec's own setup
-- (CloudFormation creating the invoke role with its template's trust and
-- inline policy, inside the stack's create or update window; EventBridge's
-- API destinations role reading the connection's own secret) from anything
-- else done to the same resources. A name or a tag never puts a row here.
--
-- expected: the template's trust principals, inline policy name and actions
-- for the logical resource (roles only). stack_created_at / stack_updated_at
-- bound the windows in which CloudFormation's own events count as setup.
-- Rows are never deleted by a refresh (a deleted stack's window stays the
-- window its events happened in); the purge deletes them.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.aws_managed_resource (
    id                 uuid        NOT NULL DEFAULT gen_random_uuid(),
    workspace_id       uuid        NOT NULL,
    connector_id       uuid        NOT NULL,
    account_id         text        NOT NULL,
    region             text        NOT NULL DEFAULT '',
    kind               text        NOT NULL,
    physical_arn       text        NOT NULL,
    stack_id           text        NOT NULL,
    logical_id         text        NOT NULL,
    stack_created_at   timestamptz NOT NULL,
    stack_updated_at   timestamptz,
    template_version   text        NOT NULL DEFAULT '',
    expected           jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_by_authsec boolean     NOT NULL DEFAULT true,
    source             text        NOT NULL,
    recorded_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT aws_managed_resource_pkey PRIMARY KEY (id),
    CONSTRAINT aws_managed_resource_workspace_fkey FOREIGN KEY (workspace_id)
        REFERENCES public.workspaces(id) ON DELETE CASCADE,
    CONSTRAINT aws_managed_resource_workspace_id_key UNIQUE (workspace_id, id),
    CONSTRAINT aws_managed_resource_connector_fkey FOREIGN KEY (workspace_id, connector_id)
        REFERENCES public.cloud_connector (workspace_id, id) ON DELETE CASCADE,
    CONSTRAINT aws_managed_resource_arn_key UNIQUE (workspace_id, physical_arn),
    CONSTRAINT aws_managed_resource_kind_chk CHECK (kind IN ('event_invoke_role', 'stackset_admin_role',
        'stackset_exec_role', 'region_plan_role', 'region_plan_function', 'trail', 'event_rule', 'guardduty_rule',
        'event_connection', 'api_destination', 'stackset')),
    CONSTRAINT aws_managed_resource_source_chk CHECK (source IN ('cloudformation:DescribeStackResources')),
    CONSTRAINT aws_managed_resource_account_chk CHECK (account_id ~ '^[0-9]{12}$'),
    CONSTRAINT aws_managed_resource_arn_chk CHECK (physical_arn LIKE 'arn:%' AND length(physical_arn) <= 2048),
    CONSTRAINT aws_managed_resource_stack_chk CHECK (stack_id LIKE 'arn:%' AND length(stack_id) <= 2048),
    CONSTRAINT aws_managed_resource_logical_chk CHECK (btrim(logical_id) <> '' AND length(logical_id) <= 256),
    CONSTRAINT aws_managed_resource_expected_chk CHECK (jsonb_typeof(expected) = 'object' AND pg_column_size(expected) <= 16384)
);
CREATE INDEX IF NOT EXISTS idx_aws_managed_resource_connector
    ON public.aws_managed_resource (workspace_id, connector_id, kind);

COMMENT ON TABLE public.aws_managed_resource IS
    'Resources AuthSec''s own event-stream CloudFormation stacks created, by connector (verified provenance for detection).';

DO $$
BEGIN
    IF to_regprocedure('public.tenancy_enable_rls(regclass)') IS NOT NULL THEN
        PERFORM public.tenancy_enable_rls('public.aws_managed_resource');
    END IF;
END $$;
