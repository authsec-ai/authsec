-- 301_consent_time_limited.sql
--
-- The consent page now asks how long a client may act for the person (1 hour,
-- 1 day, 7 days, 30 days or a custom length) instead of a fixed
-- "remember for 30 days" box. A grant given that way is time-limited: its
-- expires_at is when the client's access ends, so refresh tokens issued under
-- it stop working then too.
--
-- Additive and idempotent. Existing grants default to false and keep their old
-- meaning (expiry only re-shows the consent screen), so no live session is cut
-- off by this migration. 001_bootstrap.sql carries the same column, so a fresh
-- and an upgraded database match.

ALTER TABLE public.oauth_consent_grants
    ADD COLUMN IF NOT EXISTS time_limited boolean DEFAULT false NOT NULL;
