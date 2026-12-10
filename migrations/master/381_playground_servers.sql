-- ============================================================================
-- 381 · Playground: the built-in agent works with more than one MCP server
-- ============================================================================
-- The Playground agent connects to the Notes server and to any MCP server in
-- the workspace's Applications. Each run keeps, per server, its own ID-JAG,
-- access token (encrypted), MCP session and the tools the server listed.
--
--   playground_runs.servers   { "<resource server id>": { ... } }
--
-- Expand only. Idempotent: safe to run again. 001_bootstrap.sql carries the
-- same block at its end.
-- ============================================================================

ALTER TABLE public.playground_runs ADD COLUMN IF NOT EXISTS servers jsonb NOT NULL DEFAULT '{}'::jsonb;
