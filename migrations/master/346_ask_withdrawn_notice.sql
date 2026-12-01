-- 346_ask_withdrawn_notice.sql
--
-- PR #114 review fix L4 (the case close rule): closing a case withdraws its
-- open asks, and everyone an ask's notice already reached (e-mail, Slack, the
-- workspace webhook) is told it was withdrawn, on the same channel. The
-- notification outbox delivers those notices with subject_kind
-- 'agent_ask_withdrawn' (subject_id = the ask). As 220 did for 'agent_ask',
-- the allowed kinds are read from the live constraint and the new kind
-- added, so a kind another migration admitted is kept; a later migration
-- that rewrites the list must keep 'agent_ask_withdrawn'.
--
-- Expand only; idempotent. A backend without the renderer (the rollback
-- window) ends such a notice dead ("no renderer"), sending nothing.
-- 001_bootstrap.sql carries the same statements at its end.

DO $$
DECLARE
    def  text;
    vals text[];
BEGIN
    IF to_regclass('public.iga_gov_notification') IS NULL THEN
        RETURN;
    END IF;
    SELECT pg_get_constraintdef(c.oid) INTO def FROM pg_constraint c
     WHERE c.conrelid = 'public.iga_gov_notification'::regclass AND c.conname = 'iga_gov_notification_subject_kind_check';
    IF def IS NULL OR def ~ '''agent_ask_withdrawn''' THEN
        RETURN;
    END IF;
    SELECT array_agg(m.v[1] ORDER BY m.n) INTO vals
      FROM regexp_matches(def, '''([a-z_]+)''', 'g') WITH ORDINALITY AS m(v, n);
    vals := COALESCE(vals, ARRAY[]::text[]) || ARRAY['agent_ask_withdrawn'];
    ALTER TABLE public.iga_gov_notification DROP CONSTRAINT iga_gov_notification_subject_kind_check;
    EXECUTE format('ALTER TABLE public.iga_gov_notification ADD CONSTRAINT iga_gov_notification_subject_kind_check CHECK (subject_kind IN (%s))',
        (SELECT string_agg(quote_literal(v), ', ' ORDER BY n) FROM unnest(vals) WITH ORDINALITY AS u(v, n)));
END $$;
