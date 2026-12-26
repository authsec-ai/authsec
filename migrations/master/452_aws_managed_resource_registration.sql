-- ============================================================================
-- 452: aws_managed_resource rows from a registration callback (P2 core,
-- AS-279; wt/CONTRACT-aws-unified.md §B.5).
--
-- The unified onboarding's Custom::AuthSecEventStreamRegistration reports the
-- rule, API destination, connection, invoke role, trail and GuardDuty detector
-- its stack created. Those are recorded as provenance with
-- source = 'registration' (the reconcile job still adds every member stack's
-- resources from cloudformation:DescribeStackResources), and a detector
-- AuthSec created is a new kind, guardduty_detector.
--
-- Expand only (the CHECKs only widen). Idempotent. 001_bootstrap.sql carries
-- the same block at its end.
-- ============================================================================

ALTER TABLE public.aws_managed_resource DROP CONSTRAINT IF EXISTS aws_managed_resource_kind_chk;
ALTER TABLE public.aws_managed_resource ADD CONSTRAINT aws_managed_resource_kind_chk CHECK (kind IN (
    'event_invoke_role', 'stackset_admin_role', 'stackset_exec_role', 'region_plan_role', 'region_plan_function',
    'trail', 'event_rule', 'guardduty_rule', 'event_connection', 'api_destination', 'stackset', 'guardduty_detector'));

ALTER TABLE public.aws_managed_resource DROP CONSTRAINT IF EXISTS aws_managed_resource_source_chk;
ALTER TABLE public.aws_managed_resource ADD CONSTRAINT aws_managed_resource_source_chk CHECK (source IN (
    'cloudformation:DescribeStackResources', 'registration'));
