-- ============================================================================
-- 495: cloud_resource.classification_observed_at -- when AuthSec first saw a
-- resource's CURRENT classification (tracking, Q10 temporal classification;
-- wt/DECISIONS-tracking-aditya-2026-12-21.md).
--
-- A classification counts at an event's time only when evidence supports it:
-- a crown-jewel tag first seen on Dec 15 says nothing about Dec 10. This
-- column is that evidence. It is kept by a trigger, so every writer (the AWS
-- tag pass, the SSM parameter inventory, the Azure upsert, a person's
-- classification) is covered without each remembering to:
--
--   - INSERT: now() unless the writer gave a time;
--   - UPDATE that changes sensitivity, crown_jewel or sensitivity_source:
--     now() (a new classification starts being observed);
--   - UPDATE that writes one of those columns with the SAME values while the
--     column is NULL: now() (a writer re-asserted the classification from a
--     fresh read; rows from before 495 get their first observation here);
--   - anything else keeps the value.
--
-- NULL means unknown (rows written before 495 and not re-classified since).
-- A person's classification keeps its own classified_at, which the tracking
-- read prefers for customer_classification.
--
-- Expand only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

ALTER TABLE public.cloud_resource
    ADD COLUMN IF NOT EXISTS classification_observed_at timestamptz;

COMMENT ON COLUMN public.cloud_resource.classification_observed_at IS
    'When AuthSec first observed the current classification (sensitivity, crown_jewel, sensitivity_source); NULL = unknown. Kept by trigger cloud_resource_classification_observed.';

CREATE OR REPLACE FUNCTION public.cloud_resource_classification_observed() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.classification_observed_at := coalesce(NEW.classification_observed_at, now());
    ELSIF NEW.sensitivity IS DISTINCT FROM OLD.sensitivity
       OR NEW.crown_jewel IS DISTINCT FROM OLD.crown_jewel
       OR NEW.sensitivity_source IS DISTINCT FROM OLD.sensitivity_source THEN
        NEW.classification_observed_at := now();
    ELSIF OLD.classification_observed_at IS NULL THEN
        NEW.classification_observed_at := now();
    ELSE
        NEW.classification_observed_at := OLD.classification_observed_at;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS cloud_resource_classification_observed_ins ON public.cloud_resource;
CREATE TRIGGER cloud_resource_classification_observed_ins
    BEFORE INSERT ON public.cloud_resource
    FOR EACH ROW EXECUTE FUNCTION public.cloud_resource_classification_observed();

DROP TRIGGER IF EXISTS cloud_resource_classification_observed_upd ON public.cloud_resource;
CREATE TRIGGER cloud_resource_classification_observed_upd
    BEFORE UPDATE OF sensitivity, crown_jewel, sensitivity_source ON public.cloud_resource
    FOR EACH ROW EXECUTE FUNCTION public.cloud_resource_classification_observed();
