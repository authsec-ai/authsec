# Splitting PR #110 (SecOps backend upgrade) into reviewable PRs

Written 2026-11-27 on `secops/a3-ci-session`. PR #110 is `secops/batch1` at
`84bb1774` (base `48ee78f5`): 254 files, migrations 163-243. This plan splits
it into 14 stacked PRs in the order the workstreams were merged, so every step
is a commit that already existed and built, plus the fixes this track made.

All branches are **local only** (`secops/split-NN-*`, built in the worktree
`wt/split-work`). Nothing is pushed. Each PR's base is the previous split
branch; PR 01's base is `authsec-staging` at `0a4b0672` (PR #113).

## How the branches were made

1. `secops/split-01-ci-w0` starts from `origin/authsec-staging` (`0a4b0672`),
   takes this track's CI and test-harness commits (hex TOTP key, migration
   test on DB_*, migrate-before-test workflow step, two stale DB tests, the
   groups test honouring DB_*, `TESTSUPPORT_PG_HOST`) and merges
   `fix/w0-combined`. Those commits were later carried up the stack by
   forward merges, so every step has them.
2. Every later step merges the next first-parent commit(s) of `secops/batch1`
   into the previous split branch with `--no-ff`. A workstream's own branch
   commits therefore arrive intact, with their merge commit.
3. Fixes from this track are added at the step that introduces the code they
   touch, so each step passes CI on its own:
   - 02: migration `163_gateway_runtime_pending_change.sql` becomes 171
     (staging owns 163).
   - 04, 06, 08, 10, 11, 13: the IGA isolation fixes for the files that step
     adds (`scripts/ci-iga-isolation-check.sh`, `services/workspace_registry.go`).
   - 04 and 12: `agent_alert.subject_label` keeps `possible_ai_workload`
     (170, 243) and 244 repairs databases that ran the narrow CHECK. Later
     branches took the 04 fix by forward merges.
4. Two bootstrap conflicts (13, 14) came from the 244 note appended at the end
   of `001_bootstrap.sql`. Each was resolved as "the workstream's block, then
   the 244 note", the order `secops/a3-ci-session` has.

5. `services/workspace_registry.go` joins `scripts/tenant-rls-files.txt` at 04
   (otherwise the ratchet counts `workspaceAdmins` once it moves there).

**Check:** the tree of `secops/split-14-wiring` equals `secops/a3-ci-session`
except `docs/` and `CLAUDE.md` (this plan, PROGRESS, ISSUES), which can ride
on PR 14.

## The PRs

| # | Branch | Head | Content | Migrations | Files | Builds alone | IGA isolation |
|---|---|---|---|---|---|---|---|
| 01 | `secops/split-01-ci-w0` | `52ce6d1b` | Go CI env fix (hex TOTP key, migration test uses DB_*). W0: AS-172 key never reactivated, AS-175 proof by refusal, AS-173 Action Guard approval, AS-176 drift reapply | none | 24 | yes | n/a |
| 02 | `secops/split-02-f5-gateway-stop` | `3d51faae` | F5 / AS-174: gateway refuses stopped agents locally, per-gateway fail mode and cache cap, generic `pending_change` | 171 (was 163) | 21 | yes | n/a |
| 03 | `secops/split-03-f68-alert-rules` | `7fdb7f14` | F6/F8 / AS-179, AS-180: versioned detection rules, alert reopen and outcomes, suppressions | 164-166 | 17 | yes | n/a |
| 04 | `secops/split-04-w1-evidence-coverage` | `6e89e6ea` | W1: evidence store, heartbeats, COV-01, capabilities C1-C13, Azure/K8s ingest, trail backfill. Isolation fix (coverage via IGA model; `listWorkspaceIDs`). 170 keeps `possible_ai_workload` | 170 | 25 | yes | passes |
| 05 | `secops/split-05-w3-cases` | `725295ef` | W3: cases, clustering, notes, split/move, close/reopen, export hash | 186 | 14 | yes | passes |
| 06 | `secops/split-06-w9-history` | `64ad2e69` | W9: daily snapshots with chain, as-of reads, SOC/posture metrics, reports, exports. Isolation fix and the agent-runtime read seams | 200-201 | 16 | yes | passes |
| 07 | `secops/split-07-f7-audit` | `0e862613` | F7 / AS-177: audit retention per class, hash chain, delete guard, operator governance | 167-169 | 25 | yes | passes |
| 08 | `secops/split-08-w7-agent-identity` | `5e6ac035` | W7: one agent id with aliases, instances, deployers, risk class, directory, responder groups, hygiene. Isolation fix (W7 tables declared; `workspaceAdmins`) | 177-181 | 38 | yes | passes |
| 09 | `secops/split-09-w2-stops` | `bc3f8fd6` | W2: proof states, new stop levels, holds, probe, narrow; gateway level map; `/capabilities` W1/W3 contract; batch-1 docs | 193-194 | 36 | yes | passes |
| 10 | `secops/split-10-w8-remediation` | `28717a9d` | W8: remediation role, prepared / IaC PR / write modes, writers, proof. Isolation fix (identity helpers, IGA model for `iga_gov_event`; `cloud_policy` declared) | 230 | 32 | yes | passes |
| 11 | `secops/split-11-w4-asks` | `9776a97f` | W4: asks, responder-group deciders, escalation, Slack/e-mail/webhook/Jira/ServiceNow/PagerDuty/Opsgenie | 220 | 34 | yes | passes |
| 12 | `secops/split-12-w6-gateway` | `3ce21ace` | W6: Vault provider keys, `agk_` keys bound to workloads, runs, holds, DNS/flow joins, usage reconciliation, USAGE-02/03. 243 keeps `possible_ai_workload`; 244 | 240-244 | 42 | yes | passes |
| 13 | `secops/split-13-w5-tiers` | `c08ae427` | W5: tier map and `TierGuard`, one second-person helper, approvals inbox, overdue reviews. Isolation fix (inbox) | 210-212 | 44 | yes | passes |
| 14 | `secops/split-14-wiring` | `e936fb77` | Wiring (`InstallSecOpsWiring`), hold -> case FK, cross-workstream tests, batch-2 docs | 195 | 11 | yes | passes |

"Builds alone" means `go build ./...` passes at that branch tip. Each tip also
passes `scripts/ci-migration-check.sh` (unique prefixes, no self-transacting
migration) and `scripts/check-tenant-exempt.sh` (69, baseline 72). "IGA
isolation" is `scripts/ci-iga-isolation-check.sh` at the tip. Steps 01-03
have no file the check scopes in, so it passes there trivially.

## What reviewers and the release need to know

- **Deploy order and migration numbers.** Each PR deploys on merge
  (`authsec-staging` auto-deploys). Numbers are not monotonic across the
  stack: 07 (167-169) lands after 06 (200-201), and 08 (177-181) after that.
  The runner records `(version, name)` and applies every unrecorded file in
  version order, so a lower number arriving later is still applied, and no
  migration in a step depends on a higher-numbered one from a later step.
  Only the tip was rehearsed end to end (fresh bootstrap == upgraded
  production-shaped copy, rows unchanged, previous backend serving). Rehearse
  each step before its merge if the PRs ship one by one.
- **Unit tests per step** were not run at every step, only at the tip.
- **Do not merge 01-03 without 04-14 in mind:** 02 introduces `pending_change`,
  which 13 (211) alters. 211 must stay above 171.
- **Squash or merge commits:** the steps contain the original workstream merge
  commits. Rebase-merging would flatten them, which is fine. Squashing loses
  the per-workstream history.
- **Approvals inbox and A1:** if `agent_containment_release_request` joins the
  inbox (A1, `governance_approvals.go`), note that this file is no longer IGA
  code for the isolation check (it names no `iga_*` table after step 13). If a
  later change makes it IGA code again, the table must be declared in
  `ALLOWED_SHARED`.

## Not done

- No PR is opened and nothing is pushed.
- `secops/split-00-base` is only `origin/authsec-staging` (`0a4b0672`), kept
  as the stack's base marker. Delete it if not wanted.

## Not yet in the split branches (AS-199, 2026-11-27)

`bbd96c04` (migration 245) and `671f1690` (B9 cases, staging exemption list)
are on `secops/a3-ci-session` only. To carry them into the stack: 245 and the
`iga_agent_instances` writer go in step 08 (W7, after W9's 201 exists at 06);
each B9 case goes in the step that introduces its table (04 `agent_ingest_secret`,
06 `iga_snapshot*` / `iga_history_approval` / `iga_export`, 08 `agent_ref`,
10 `cloud_remediation_binding`); the staging list and its ratchet go in 01.
Until then `TestB9ForeignKeyCatalogGuard` fails on the split steps as it did on
PR #110.
