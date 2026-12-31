# B3: evidence vs tracking decisions, model errors vs throttles

Workstream B3 of `wt/SPEC-2026-12-28-iga-backend.md`. Branch `feat/b3-reconcile` from `origin/authsec-staging` `6bf00c49` (81d6cb24 is an ancestor). Local investigation only: no production access was used. Every count below comes from the code or the scratch database. The production numbers are produced by the read-only queries in [`b3-reconciliation-queries.sql`](b3-reconciliation-queries.sql) (section 8 lists the exact steps).

The audit's numbers are leads, not defect counts: **49,272** AWS evidence rows against **49,170** decisions (including a missing decision for incident #74), and daily model **errors summing to 450** against **420 throttled**.

## 0. What is deployed matters first

`01a1df86` (26 Dec 2026, 15:49 IST, merged as `3eb67720`) fixed both leads on the code side, on the same day as the audit:

- **AS-427.** Migration 556 (`agent_tracking_work`) captures what a decision needs in the alert transaction. `RunTrackingDecisionRecovery` writes any decision that was not written. `GET /agent-runtime/tracking/gaps` names each state.
- **AS-430.** Throttles are counted apart from other errors (`errorSplit`). The first batch of an identity's records is no longer added to its days twice. `cmd/model-usage-day-report` was added to explain stored days.

So the audit may have read a database where neither fix had run, or where they had run for only a few hours. Block 0 of the queries reads `migration_logs` for 475 and 556. Their `executed_at` values are the boundaries every class below depends on. Never compare an interval before 556 with one after it as though they were the same population.

## 1. The denominators

### 1.1 AWS evidence: `agent_evidence_event`

- **Key.** One row per `(workspace_id, provider, event_id)`.
  - The first delivery sets `source` and `received_at`.
  - A later delivery by another path only appends its path to `delivery_paths` (migration 470).
  - So the stream and the poll delivering the same event make **one row**.
- **Written by** the evidence sink, which `cmd/main.go` registers **first**. `agentruntime.Dispatch` calls every sink even when an earlier one fails.
  - An event is stored before the alert sink sees it, whatever the alert sink then does.
- **Counted:** every event that was dispatched, whatever its path:
  - the stream, the CloudTrail poll and trail backfill;
  - `azure_diag` and `k8s_audit` (provider `azure`/`k8s`);
  - AWS service events;
  - activity from before `monitoring_since` (historical);
  - AuthSec's own traffic (it is stored and evaluated, then marked or kept quiet);
  - test-connection events;
  - events of a removed connector that is not yet purged.
- **Not counted:**
  - **Poll exclusion.** EventBridge's own AssumeRole of the connector's invoke role is left out on the poll (535, counted in `agent_poll_exclusion`) and dropped at the source by the stream rule.
  - **History floor.** Events before the history floor the operator chose.
  - **Bad ids.** Events with an empty event id or one over 256 characters.
  - **GuardDuty.** Findings are stored in `agent_guardduty_finding`, never here. Samples are TEST rows there.
  - **Retention.** Rows purged by retention: by `received_at`, unpinned only. The defaults are 90 days for default, 365 days for elevated (refusals, model calls, IAM/STS/KMS/Secrets Manager/CloudTrail) and 7 years for regulated.
  - **Purged connectors.** Rows of a purged connector.
- **The gaps report** (`agent_evidence_controller.go:378-404`, `agent_tracking_state.go:264`):
  - It counts the rows **received** in `[from, to)`: 30 days by default, at most 90.
  - It leaves out connectors that are purging or purged (`readscope.HistoricalInvestigation`).
  - Every provider is in `evidence_events`. Non-AWS rows read `unsupported`.

### 1.2 Decisions: `agent_tracking_decision`

- **Key.** `(workspace_id, provider, event_id, policy_version, revision)`.
  - **A row count is not an event count.**
  - A new revision is written only when the interpretation changes (`sameInterpretation`).
  - A new policy version (`tracking/1` to `tracking/4` today) writes a new row when an event is decided again. Earlier rows are kept.
  - Count events with `count(DISTINCT (provider, event_id))`.
- **`provider` is always `'aws'`.** It is a code constant (`decideTracking` in `agent_tracking_decisions.go`) and is not derived from the event.
- **Written by:**
  - the alert sink after its transaction commits, in a separate workspace transaction (`writeTrackingDecisions`);
  - the GuardDuty consumer, the same way;
  - the recovery worker, from captured inputs.
- **Counted:**
  - **GuardDuty finding updates.** `event_id = 'guardduty:<id>:<updated_at>'` has **no evidence row by design**. Samples have `test = true`.
  - **Events with no principal** (orphans).
  - **Historical events** (`historical = true`).
  - **Events older than the alert age limit**, which are decided but not alerted.
  - **AuthSec's own traffic.**
  - **Recovered decisions** (`context.recovery`).
  - **Azure and Kubernetes events** that reached the alert sink, before the fix below.
- **Not counted:**
  - **Before 475.** Events received before migration 475.
  - **Lost decisions.** Events whose decision was lost (section 2).
- **Retention.** Every hour, `PurgeTrackingDecisions` deletes a decision whose evidence row is gone, when its `evidence_id` was set. Otherwise it deletes one older than its record class's retention by `decided_at`.
- **Time columns.** `event_time` and `decided_at`. There is no `received_at`.

### 1.3 What the gaps report's other numbers are

| Field | Population | Time | Window |
|---|---|---|---|
| `evidence_events`, `states`, `counts` | evidence rows (all providers) | `received_at` | `[from, to)` |
| `processed_without_evidence` | alert "seen" markers with no AWS evidence row | `seen_at` | window, and markers are kept only 8 days |
| `excluded_at_collection` | `agent_poll_exclusion.total_count` | n/a | **all time** |
| `backlog` | `agent_tracking_work` pending/failed | `captured_at` | **all time** |
| `events` | the newest 200 undecided AWS rows | `event_time` order | window |

State order (`trackingStateSQL`):

1. `unsupported`: provider is not AWS.
2. `recorded`: any decision exists, of any policy version.
3. The work row's own state.
4. `unavailable`: received before 475.
5. `pending`: received in the last 5 minutes.
6. `missing`, either `processed_without_decision` (a marker, or an alert that cites the event) or `no_processing_record`.

### 1.4 Model calls: `cloud_usage` (source `cloudtrail`, service `bedrock`)

- **Scope.**
  - Only the **CloudTrail poll** counts. Stream-only calls are `live_*` counters, which hold no errors.
  - Only **attributed identities** count. Root calls are a separate finding, and unresolved principals are not counted.
  - A Bedrock event counts only inside the Bedrock pass's settled window.
  - Each event is counted once by event id (`cloud_trail_seen_event`, kept 7 days; the read overlaps the last one by an hour).
- **Totals and days.** The totals are all time. `attrs.days` holds UTC days and is kept 90 days.
- **Outcomes.** A model call (`IsModelCall`: a Bedrock runtime inference operation or bedrock-mantle, AwsApiCall only) is in exactly one of three:
  - `calls`: no error code.
  - `denied`: `AccessDenied`, `AccessDeniedException`, `UnauthorizedOperation` or `Client.UnauthorizedOperation`.
  - `errors`: any other code.
- **`throttled` is a subset of `errors`.** It counts the errors whose code is one of `Throttling`, `ThrottlingException`, `RequestLimitExceeded`, `TooManyRequestsException`, `SlowDown`, `RequestThrottled`, `Throttled`, `ThrottledException` or `RequestThrottledException`.
  - `errors_unsplit` are the errors counted before 01a1df86, when `throttled` was absent. They can never be divided.
  - So `errors = throttled + other + errors_unsplit`, by construction.
- **Day buckets before AS-430.** An older release added an identity's first batch to the day of its first call and then again to its own days. Those days are not rewritten. Since the fix, the window shown is capped by the totals and states `corrected` or `may_be_high`. `cmd/model-usage-day-report` lists each affected identity and its cause, as a dry run.
- **Legacy documents** without days get synthetic buckets (`legacyDays`): the whole total on the first call's day when that day is in the window, otherwise a single call.

## 2. Every way the two counts can differ

| # | Mechanism | Effect | Class | Original decision recoverable? | Shown by |
|---|---|---|---|---|---|
| 1 | Received before migration 475 | evidence, no decision | **unavailable** | No: nothing was decided at the time | `trackingDecisionsBegan`; query block 2 |
| 2 | Decision write failed after the alert committed, **before 556** (AS-427). A crash, a timeout on the delivery's own deadline or a lost connection. The redelivery is dropped as already seen. | evidence, no decision | **missing** (`processed_without_decision` while the marker or an alert citation exists, else `no_processing_record`) | **No.** The baseline before the event, the live findings, the provenance checks and the policy version of its time were not kept. Only a retrospective reading is possible. | AS-427 reproduction; query blocks 2 and 5 (`missing:lost_before_556_*`) |
| 3 | Decision write failed **after 556** | evidence, work row | **pending**, then **failed** after 10 attempts, retried daily | **Yes**, automatically, from the captured inputs and marked `context.recovery` | `TestTrackingDecisionSurvivesAFailureAfterTheAlert`, `TestB3InterruptedWriteRedeliveredByThePollIsRecovered` |
| 4 | Capture **and** decision write both failed: the savepoint was refused, the capture was over 30 KB even without features, or a panic | evidence, marker, no work row | **missing** `processed_without_decision`. The counter `agent_tracking_decisions_total{result="capture_failed"}` counts it. | No | `TestB3LateArrivalAndCaptureLoss`; query block 2 (`missing:processed_after_556`) |
| 5 | **The alert sink never committed for a poll or backfill delivery** (AS-482, fixed by migration 572). It failed before its transaction (resolver, settings, detection context, provenance refresh, instance profiles, chain record) or inside it (statement error, deadline), after the evidence sink had stored the event. | evidence, no marker, no decision, until it is offered again | **pending** `offered_again` (**failed** from the tenth try, offered once a day). Before 572: **missing** `no_processing_record`, and live detection never ran on it. | **Yes**: the next scan reads it from CloudTrail again, whatever its age up to 90 days (`agent_poll_pending_event`); a backfill runs again (`agent_trail_backfill.retry_at`). Before 572: no. | `TestPollOffersAgainWhatAConsumerFailedOn`, `TestBackfillRunsAgainForWhatAConsumerFailedOn`; query block 2 (`pending:offered_again`, `missing:never_offered`) |
| 5b | The same failure on the **stream** | the ingest answers 503 and keeps the ids undispatched. EventBridge retries, and the retry decides the events. | transient, then recorded | Yes | `TestB3AlertSinkFailureOnThePollLeavesEvidenceWithoutDecision` |
| 5c | EventBridge gives up retrying (its retry policy expires) | as 5 | **missing** `no_processing_record` | No | query block 2 |
| 6 | **The same event id from the poll and the stream**, in either order or at the same time | **no difference**: one evidence row with both paths, one marker, one decision. A per-identity advisory lock and `ON CONFLICT DO NOTHING` on the marker settle a race. | n/a | n/a | `TestB3OneEventByStreamAndPollIsOneRowAndOneDecision` |
| 7 | Revisions and policy versions | **decision rows above events**. Distinct events are unchanged. | n/a | n/a | query block 1 |
| 8 | GuardDuty findings | **decisions without evidence**, one per finding update, by design | n/a | n/a | query blocks 1 and 3 (`guardduty_*`) |
| 9 | **Azure and Kubernetes events reach the alert sink** through the same dispatch and were decided under `provider = 'aws'` | **AWS decisions without AWS evidence**: the AWS decision count rises while the evidence count does not | mislabelled (a bug, **fixed here** for new rows) | n/a. Old rows are left as they are and query block 3 names them (`non_aws_event_stored_as_aws`). | `TestB3NonAWSEventsGetNoAWSDecision` |
| 10 | Retention | The evidence purge runs first and the decision purge follows within an hour, so decisions briefly exceed evidence. Pinned evidence outlives its class. The alert "seen" marker is kept 8 days, after which an old loss reads `no_processing_record` unless an alert still cites the event. Alert retention removes those citations too. | **expired** | No | query blocks 2 and 3 (`evidence_purged_after_decision`) |
| 11 | Time columns and late arrival. Evidence is dated by receipt, decisions by event time. A late event crosses days. On a replica, the decision commits after the evidence in its own transaction, and the recovery worker waits 2 minutes and then backs off. | a by-day or windowed difference **with no loss** | **pending** (`just_received`) inside the grace | n/a | `TestB3LateArrivalAndCaptureLoss`; the `cutoff` parameter |
| 12 | The evidence sink failed while the alert sink succeeded (Dispatch carries on after a sink's error) | decision with `evidence_id` NULL. On the stream the retry stores the evidence. On the poll the next scan offers the event again until its evidence is stored too (572; before it, never beyond the overlap). | decision without evidence (`evidence_never_stored`) | n/a | query block 3 |
| 13 | A redelivery more than 8 days later (trail backfill, after the marker expired) | the event is evaluated live again: the same interpretation writes nothing, a changed one writes a revision. **If its first decision had been lost, this writes a decision built from the inputs of the later time, and it is not marked as recovered.** | a risk, not a count difference | n/a | read from the code (section 6) |
| 14 | Integration purge | deletes both the evidence and the decisions. The gaps report leaves out purging and purged connectors. | n/a | n/a | n/a |

### Model errors (450) against throttled (420)

`throttled` can never exceed `errors`, and no code outside the throttle list is counted as throttled (`TestB3DayErrorsAreThrottlesPlusOtherCodesPlusUnsplit`, `TestThrottledCallsAreCountedApart`). The 30 extra are therefore some mix of three things:

1. **Other error codes.** These are `ValidationException`, `ServiceUnavailableException`, `ModelNotReadyException`, `ModelTimeoutException`, `ModelErrorException`, `InternalServerException`, `ResourceNotFoundException`, `ServiceQuotaExceededException` and `ExpiredToken`-style codes.
   - `AccessDenied` and `AccessDeniedException` **cannot** explain any of the 30: they are `denied`, never errors.
2. **`errors_unsplit` on days written before 01a1df86.** If the audit summed `throttled` as 0 where it was null, every error from those days lands in the difference.
3. **Days counted twice before AS-430**, if the audit summed raw stored days instead of the capped window. Those days are inflated in `errors` as well.

Open question for the owner: `ServiceQuotaExceededException` is "a quota's answer", but it is not in the throttle list. Today it counts as an other error. Changing that changes the meaning of `throttled` and is not done here.

## 3. Root-cause hypotheses, ranked by the evidence available locally

**49,272 against 49,170 (a difference of 102, the decisions lower):**

1. **AS-427 losses before 556.**
   - The code had exactly this failure mode until 26 Dec, and AS-427 reproduced it on the released code: after one failed write and a healthy redelivery, 10 events had 0 decisions.
   - A missing decision for an event that #74's alert cites matches `processed_without_decision`.
   - If 556 ran after the audit, or the same day, the whole gap is historical and irrecoverable.
2. **Population mismatch, which can hide terms of both signs.**
   - The decision side may include GuardDuty finding updates, Azure or Kubernetes events stored as `aws`, revisions and older policy versions.
   - The evidence side may include non-AWS rows or a removed connector's rows, or be windowed by another time column.
   - The true event gap may then be larger than 102.
3. **Mechanism 5 on poll or backfill deliveries** (`no_processing_record`). This matters more than the count suggests, because detection was skipped for those events too.
4. **Mechanism 4** (capture failures after 556). Expected to be rare: one refused row no longer costs the others theirs.
5. **A backlog in flight at the time of reading** (pending or failed). This needs the replica cutoff.
6. **Events received before 475.**

**450 against 420:** other error codes, then `errors_unsplit`, then days counted twice. Query block 7 gives the per-code breakdown from the stored events. Block 8 and `cmd/model-usage-day-report` give the same breakdown as the identity page stores it.

## 4. What the queries confirm

| Block | Confirms |
|---|---|
| 0 | which migrations ran and when: 475, 556, and whether the fixes are deployed |
| 1 | the populations side by side, to match the audit's two numbers to one line each |
| 2 | evidence by UTC receipt day and by class: recorded, pending, failed, unavailable, `missing:lost_before_556_*`, `missing:processed_after_556`, `missing:never_offered` |
| 3 | decisions with no AWS evidence: GuardDuty, non-AWS stored as `aws`, evidence purged, evidence never stored |
| 4 | up to 20 redacted examples per class (a keyed hash of the event id, times, path, action and outcome) |
| 5 | incident #74's cited events and the state of each one's decision |
| 6 | **the post-fix interval separately from the historical one**, and the work queue |
| 7 | model calls by day and error code from the stored events, and errors = throttled + other |
| 8 | the identity page's stored days: errors, throttled, `errors_unsplit` and other, and days against totals |

## 5. Decision tree

1. **Block 0: is 556 applied?**
   - **No.** The fix is not deployed. Every gap is expected. Deploy (separately approved), then rerun blocks 2 and 6 on an interval that starts after it.
   - **Yes.** Go on.
2. **Block 6, post-fix half.** Is every row `recorded`, or `pending`/`failed` with a backlog that drains (rerun after an hour)?
   - **Yes: it reconciles.** Close B3 with no new machinery. The historical gap is classified by block 2. It is irrecoverable as original decisions, and nothing is written.
   - **No.** Go on.
3. **Post-fix `missing:*` rows. Which class?**
   - **`missing:processed_after_556`** (capture lost): read `agent_tracking_decisions_total{result="capture_failed"}` and the `[tracking] decision inputs not captured` log class for the same days.
     - Too large: fix the capture's cause. Most likely is the 30 KB limit for an event with large inputs. Next is a savepoint refused by a constraint.
   - **`missing:never_offered`** (mechanism 5): match the days to `agent-runtime dispatch` warnings in the scan logs.
     - Since migration 572 such an event is offered again and reads `pending:offered_again`; a `missing:never_offered` row after it is new and needs its own cause. `agent_poll_pending_event.last_error` says why one is still owed.
   - **`failed:work` that never drains:** read `last_error` (block 6).
     - `capture_unreadable`: a capture version the build cannot read. That needs a code fix and then recovery.
     - An SQL state: fix the constraint or the schema it names.
4. **Decisions above evidence (block 3):**
   - GuardDuty: by design.
   - `non_aws_event_stored_as_aws`: stopped by this branch's fix. Old rows are left.
   - `evidence_purged_after_decision`: lasts under an hour.
   - `evidence_never_stored`: mechanism 12.
5. **Model:**
   - Block 7: other codes added to throttled give the errors. That explains the difference. Close it.
   - Otherwise, block 8:
     - `day_rows_without_split` shows days from before the split. They are unsplit, never "not throttled".
     - `excess_errors_in_days` shows days counted twice. `cmd/model-usage-day-report` proposes the one-day rewrite only where the excess fits the first day.

## 6. Can it be repaired?

- **Pending and failed decisions.** Yes, and no repair is needed: the recovery worker writes them from their captured inputs, marks them as recovered and raises no alert.
- **Missing and unavailable decisions.** **No original decision can be made.** The inputs of the time were never kept. The gaps report already proposes `retrospective_only`: today's rules over the stored evidence, with `not_kept` naming what is lacking.
  - Writing that as a decision would be synthesising an original decision, which is forbidden.
  - Any later reading must be stored apart, marked as a later reading, and never raise an alert.
  - It needs a separate dry run, a rollback plan and explicit approval. None is built here.
- **Mechanism 13** (a backfill more than 8 days later writing a decision from later inputs). Recommendation: when an event's evidence is older than the marker retention and no decision exists, mark the decision as a late live decision (`context.late_live: true`, with `captured_at`), or skip it. This is a follow-up, not done here.
- **Model days.**
  - `first_batch_counted_twice`: the dry-run report names the one-day rewrite. Applying it needs approval.
  - `errors_unsplit` cannot be divided from `cloud_usage`. The stored evidence holds the codes, but over another population: stream events, unattributed principals, other regions. So the split must not be back-filled from it.

## 7. Bug fixed here

**Non-AWS events were decided under `provider = 'aws'`** (mechanism 9).

- Azure and Kubernetes events reach `AgentAlertSink.Process` through the same `agentruntime.Dispatch`. Tracking is an AWS policy: the gap report calls other providers `unsupported`.
- Yet the batch decided them and stored the rows with the hard-coded `'aws'`. Each such row counted as an AWS decision while matching no AWS evidence row, which hides part of an AWS shortfall in a raw comparison.
- **Fix** (`services/agent_tracking_decisions.go`): `trackingBatch.add` and `trackingOrphans` take AWS events only. Live alerting on those events is unchanged.
- Existing rows are not touched; audit history is not rewritten.
- Test: `TestB3NonAWSEventsGetNoAWSDecision`.

## 8. What an operator with production read access needs to do

1. **Pick the scope.** Use the workspace and AWS connector of the 26 December audit, the same UTC `[from, to)` the audit used, and a fresh salt (`openssl rand -hex 16`, kept private).
2. **Use a read replica**, and compute the cutoff on it:
   `SELECT now() - (now() - pg_last_xact_replay_timestamp()) - interval '10 minutes';`
   Use that value as `cutoff` for every block.
3. **Run the file** with a read-only role:
   `psql "$REPLICA_DSN" -X -v ON_ERROR_STOP=1 -v ws=<ws> -v conn=<connector or null> -v from=<from> -v to=<to> -v cutoff=<cutoff> -v fix_from=null -v case_number=74 -v salt=<salt> -f docs/b3-reconciliation-queries.sql > b3-<date>.txt`
4. **Run it again** with `from` = block 0's 556 `executed_at` and `to` = the cutoff day. That is the fresh post-fix interval on its own.
5. **Run the dry-run reports.** Neither can write.
   - `model-usage-day-report -workspace <ws> -json > usage-days.json`.
   - `GET /api/iga/v1/agent-runtime/tracking/gaps?from=&to=` for the same window, with `meta.mode = dry_run`.
6. **Read the logs** for the same days, as counts only:
   - `[tracking] decision inputs not captured`
   - `[tracking] decisions not written`
   - `aws workload scan: cloudtrail <region>: agent-runtime dispatch`
   - `[agent-event-ingest] stage=dispatch outcome=failed`
   - the metric `agent_tracking_decisions_total` by `result`
7. **Return** blocks 0 to 8 and the counts above. The output holds no raw id, ARN, account or body. Do not attach `usage-days.json`: it names identity and connector ids. Send only its causes and counts.

## 9. Tests and checks

Scratch database `b3rc__work` (`127.0.0.1:55250`, built by the flows harness with `TESTSUPPORT_PG_*`, prefix `b3rc_`); `IGA_TEST_DSN` pointed at it.

| Test | Shows | Result |
|---|---|---|
| `TestB3OneEventByStreamAndPollIsOneRowAndOneDecision` | mechanism 6: no divergence | pass |
| `TestB3InterruptedWriteRedeliveredByThePollIsRecovered` | mechanism 3 across paths: pending, then recovered once, no new alert | pass |
| `TestB3AlertSinkFailureOnThePollLeavesEvidenceWithoutDecision` | mechanism 5b, and what a failed dispatch leaves without the ledger | pass |
| `TestB3LateArrivalAndCaptureLoss` | mechanisms 11 and 4 | pass |
| `TestB3NonAWSEventsGetNoAWSDecision` | mechanism 9: fails before the fix, passes after | failed before the fix (3 decisions stored under `aws`); passes after it |
| `TestB3DayErrorsAreThrottlesPlusOtherCodesPlusUnsplit` (unit) | errors = throttled + other + unsplit | RESULT_UNIT |
| existing `TestTrackingDecisionSurvivesAFailureAfterTheAlert`, `TestTrackingGapReportNamesEveryState`, `TestOneRefusedCaptureKeepsTheOthers` | regression | pass, with the wider `Tracking|AgentAlert|AgentRuntimeAlert|Ingest` integration set |

The query file was run end to end on a seeded scratch database (`b3rc_q`, dropped afterwards). The seed held one event of each class: recorded with a revision and two policy versions, pending work, failed work, just received, `missing:never_offered`, `missing:processed_after_556`, before 475, an Azure event decided as `aws`, a GuardDuty decision, a decision whose evidence was purged, and model calls with throttle, other and denied codes plus a streaming completion record. Every block named each row's class correctly, and nothing raw was printed. The two `missing:lost_before_556_*` classes could not be seeded: a fresh database applies 475 and 556 in the same second.

Checks: `go build ./...` and `go vet ./services/ ./tests/integration/` are clean. The tenant ratchet reads 72 (baseline 72).

## 10. Release

- Local only, not pushed.
- The fix is one guard in the shadow tracking path. It has no migration and no API change, and it is backward compatible: older rows read as before.
- The queries and the document need no release.
- Proposed sequence:
  1. Run the queries (section 8).
  2. Decide by section 5.
  3. Merge the guard with the next tracking change.
  4. The poll dispatch ledger (mechanism 5) was built on 2026-12-30 (migration 572). Design the late-live mark (mechanism 13) only if block 6 shows post-fix gaps in that class.

## 11. Production result (2026-12-28, read replica, read-only)

Run by Ritam with cluster read access on 2026-12-28 against the production read
replica: `docs/b3-reconciliation-queries.sql`, every block READ ONLY and rolled
back, one workspace (the only one with AWS evidence, and the one holding #74),
every AWS connector, from 2026-01-01 to cutoff 2026-12-28T06:52:37Z (replica
replay point minus 10 minutes), fresh private salt. Counts only below.

**Deployed:** 475 at 2026-12-21 12:03 UTC, 556 at 2026-12-26 12:29:57 UTC (both
succeeded); the work queue exists.

**Evidence vs decisions (all time to cutoff):**

| | events |
|---|---|
| AWS evidence rows (distinct events) | 76,002 |
| decided events (distinct provider+event_id) | 75,900 |
| gap | 102 |

The gap is the audit's gap exactly (49,272 - 49,170 = 102): it did not grow
after the audit. Populations agree: no GuardDuty, test, historical, revision > 1,
multi-version or non-AWS decisions, no decision without an evidence row (block
3 empty), 37 decisions recovered from captured inputs, work queue empty.

**By interval (block 6):**

| interval | AWS evidence | recorded | pending | failed | missing |
|---|---|---|---|---|---|
| historical (before 556) | 50,502 | 50,400 | 0 | 0 | 102 |
| post-fix (556 to cutoff) | 25,500 | 25,500 | 0 | 0 | 0 |

**Every one of the 102 is `missing:lost_before_556_processed`** (50 received
2026-12-24, 52 on 2026-12-25, all first by the stream): the alert pipeline
handled each one (marker or alert citation) and the decision written after its
alert was lost, the AS-427 mechanism. None is `never_offered` (AS-482 did not
occur here) and none is pending, failed or expired. #74 cites five events; one
of them (an anonymous S3 GetObject of 2026-12-25 12:05 UTC) is among the 102,
the other four have a `tracking/4` decision.

**Model errors vs throttles.** From the stored evidence (block 7): 1,265 model
call errors, all `ThrottlingException`, all on 2026-12-24; 0 errors of any other
code; 2 AccessDenied (denied, not errors); 2,233 successful calls. In
`cloud_usage` (block 8): the 2026-12-24 day buckets hold 1,360 errors, all
`errors_unsplit` (written before throttles were split out), while the
identities' all-time totals hold 1,264 errors with throttled 0. The day buckets
hold 96 more errors than the totals over 7 of 8 identities, the
`first_batch_counted_twice` class. No later day has an error. So the audit's
"errors > throttled" difference is stored-count history (unsplit days, and day
buckets counting the first batch twice), not model errors other than throttles.

**Decision (§5).** The post-fix interval reconciles exactly (25,500 = 25,500),
and the model-error difference is fully explained by data written before the
split. B3 closes with no new machinery. AS-482 and AS-483 were risks that did
not occur in this data; AS-482 was fixed on 2026-12-30.

**Repair.** The 102 original decisions cannot be recreated: their inputs were
never captured (before 556), so only a retrospective reading is possible, which
would need its own dry run, rollback plan and approval; not proposed. The
model-usage day buckets could be recomputed from the stored evidence (kept 90
days), which holds every call and its code: a derivation, not a synthesis. That
also needs a dry run (`cmd/model-usage-day-report`), a rollback plan and explicit
approval before anything is written; not done.
