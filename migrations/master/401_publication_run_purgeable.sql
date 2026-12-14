-- ============================================================================
-- 401_publication_run_purgeable.sql
--
-- A purged integration's scan runs are deleted (AS-231). iga_publication is
-- the workspace's revision log: per workspace, monotonic and gap-free, and
-- governance records (evaluations, findings, plans, policy versions,
-- revalidations, service postures) name revisions by number. Deleting the
-- revisions an integration's runs published would leave gaps and break those
-- records; keeping the runs would keep the account's data. So the revision
-- stays and only its link to the purged run goes: scan_run_id becomes NULL
-- (igagraph.PurgeConnector), and the purged run's partitions leave every
-- manifest. A NULL scan_run_id reads as "this revision's run was purged".
--
-- Expand only (relaxes NOT NULL). Idempotent.
-- ============================================================================

ALTER TABLE public.iga_publication ALTER COLUMN scan_run_id DROP NOT NULL;

COMMENT ON COLUMN public.iga_publication.scan_run_id IS
    'The scan run this revision published; NULL once that run''s integration was purged (the revision number stays, gap-free).';
