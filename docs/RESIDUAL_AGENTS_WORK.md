# Residual work: removal of the `clients` table

**Resolved** (checked 2026-12-22). Dropping the legacy `public.clients` table in May 2026
left the agent, delegation and client-management flows querying a table that no longer
existed. No non-test Go code queries or maps `clients` any more, and
`/authsec/clientms/*` answers 410 (`routes/routes.go`).

This file stays because `migrations/master/001_bootstrap.sql` refers to it. The original
list of broken surfaces is in the git history.
