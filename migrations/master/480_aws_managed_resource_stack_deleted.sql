-- ============================================================================
-- 480: when an AuthSec stack was deleted (aws_managed_resource.stack_deleted_at).
--
-- A successful DeleteStack of a stack recorded as one of a connected
-- connector's AuthSec stacks records its event time on that stack's rows
-- (tracking shadow, S12, AS-312). The tracking integrity classification reads
-- it: CloudFormation's deletion of that stack's recorded resources inside
-- [deleted - 5 min, deleted + 1 h] is the stack's teardown, not a separate
-- loss of monitoring. Nothing live reads it: detections, alerts and the
-- own-provisioning check are unchanged. A stack read that records another
-- stack for the same resource clears it.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.aws_managed_resource ADD COLUMN IF NOT EXISTS stack_deleted_at timestamptz;
