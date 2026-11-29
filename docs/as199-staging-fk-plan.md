# AS-199 follow-up: keys for the production references B9 exempts

Written 2026-11-27. PR #110 fixed its own tables. The references below are
already in production (`authsec-staging`, migrations up to 163) and are listed
in `tests/igagraph/b9_staging_exemptions.txt`. That list is a ratchet: it can
only shrink, and a line may only name a table created by migration 163 or
earlier. This plan removes the lines in a PR of its own.

## What is listed

| Finding | References | What the fix is |
|---|---|---|
| `single-column` + `b20` | `agent_finding_identity_fkey`, `agent_suggestion_identity_fkey` (148): `(identity_id) -> cloud_identity(id)` | Replace with `(workspace_id, connector_id, identity_id) REFERENCES cloud_identity (workspace_id, connector_id, id)`, keeping each key's ON DELETE action |
| `no-case` | the composite connector keys of `agent_activity_cursor` (155), `agent_event_stream` (149), `agent_finding` and `agent_suggestion` (148, plus `decision` and `workload`), `cloud_dns_cursor` (153), `cloud_scan_schedule` (139), `cloud_trail_cursor` (147), `cloud_trail_seen_event` (160), and the workspaces anchors of the last three | No schema change: write the B9 cases (builders in `p2_bfk_fk_world_test.go`) and remove the lines |

## How (the two converted keys)

One migration per key or one for both, taking the next free number. In order:

1. **Find orphans and cross-workspace rows** on a production schema copy: rows
   whose `(workspace_id, connector_id, identity_id)` matches no
   `cloud_identity` row. Decide each case: delete it, or null `identity_id` if
   the key is `ON DELETE SET NULL`. Write that cleanup as the first statements
   of the migration, scoped by workspace.
2. **Add the new key `NOT VALID`**: `ALTER TABLE ... ADD CONSTRAINT ... FOREIGN
   KEY (...) REFERENCES ... NOT VALID`. New writes are checked at once, and
   the table is not scanned under a heavy lock.
3. **`VALIDATE CONSTRAINT`** in a separate migration (or a separate statement
   after the deploy): it scans under `SHARE UPDATE EXCLUSIVE`, which does not
   block writes.
4. **Drop the old single-column key** once the new key is validated.
5. **Keep bootstrap parity**: `001_bootstrap.sql` gets the final form, and
   `scripts/schema-parity.sh` must still show 0 differences.
6. **Rehearse on a production schema copy** (never the deployed database):
   build it from `origin/authsec-staging`, seed representative rows, including
   an orphan, upgrade, and check that the rows survive and the previous backend
   still starts (the PR #110 rehearsal in `docs/PROGRESS.md`, 2026-11-27).
7. **Remove the lines** from `b9_staging_exemptions.txt`, lower
   `b9_staging_exemptions.baseline`, and add the bfkIntegration cases.

Both tables already have `connector_id NOT NULL`, so no new column and probably
no code change are needed. Check the writers before the migration.
