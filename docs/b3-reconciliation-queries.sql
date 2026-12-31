-- ============================================================================
-- B3: evidence vs tracking decisions, and model errors vs throttles.
-- READ-ONLY reconciliation queries for an operator with approved read access.
--
-- Spec: wt/SPEC-2026-12-28-iga-backend.md, B3. Findings: docs/b3-reconciliation.md.
--
-- Every block runs inside BEGIN READ ONLY ... ROLLBACK with a statement
-- timeout. Nothing here writes, and nothing here prints a raw event id, an
-- ARN, an account id, a principal, a session, an address, a user agent or a
-- record body. Examples carry only a keyed hash of the event id
-- (sha256(salt || event_id), 12 hex): pick a fresh salt per run and do not
-- share it with the output.
--
-- Run with psql against a READ REPLICA (preferred) or the primary:
--
--   psql "$DSN" -X -v ON_ERROR_STOP=1 \
--     -v ws=<workspace uuid> \
--     -v conn=<connector uuid, or the literal word null for every AWS connector> \
--     -v from=2026-12-01T00:00:00Z -v to=2026-12-27T00:00:00Z \
--     -v cutoff=<replica cutoff, UTC; see below> \
--     -v fix_from=<UTC start of the post-fix interval, or null to use migration 556's time> \
--     -v salt=<random string, kept private> \
--     -f docs/b3-reconciliation-queries.sql
--
-- cutoff: the replica's replay point minus a margin. On the replica:
--   SELECT now() AT TIME ZONE 'UTC' - (now() - pg_last_xact_replay_timestamp()) - interval '10 minutes';
-- Rows received at or after cutoff are left out of every count, so a decision
-- still in flight (written after its alert, in its own transaction, and by
-- the recovery worker up to two minutes later and then with back-off) cannot
-- read as missing. Use the same cutoff for every block of one run.
--
-- Time columns (state them with the result):
--   * evidence is counted by agent_evidence_event.received_at (first receipt),
--     as GET /agent-runtime/tracking/gaps does; event_time is shown beside it.
--   * a decision has no receipt time; decision-only rows are dated by
--     event_time. Day boundaries are UTC.
--   * every count is over [from, to) intersected with received_at < cutoff
--     (windowed), except where a block says "all time".
--
-- RLS: if the role is subject to row-level security (authsec_tenant), the
-- SET LOCAL app.workspace_id in each block scopes it; a BYPASSRLS read role
-- is filtered by the explicit workspace_id predicates anyway.
-- ============================================================================

\set ON_ERROR_STOP on
\pset null '(null)'

-- ----------------------------------------------------------------------------
-- 0. Deployed code and the schema boundaries the classes depend on.
--    475 = decisions can be stored; 556 = decision inputs are captured with the
--    alert and recovered (AS-427 fix, commit 3eb67720/01a1df86); 470 =
--    delivery_paths; 535 = poll exclusion counts. All time.
-- ----------------------------------------------------------------------------
BEGIN READ ONLY;
SET LOCAL statement_timeout = '30s';
SELECT version, name, success, executed_at
  FROM migration_logs
 WHERE db_type = 'master' AND version IN (170, 470, 475, 525, 535, 556, 557)
 ORDER BY version, executed_at;
SELECT to_regclass('public.agent_tracking_decision') IS NOT NULL AS has_decisions,
       to_regclass('public.agent_tracking_work')     IS NOT NULL AS has_work_queue,
       to_regclass('public.agent_poll_exclusion')    IS NOT NULL AS has_poll_exclusion,
       EXISTS (SELECT 1 FROM information_schema.columns
                WHERE table_name = 'agent_evidence_event' AND column_name = 'delivery_paths') AS has_delivery_paths;
ROLLBACK;

-- ----------------------------------------------------------------------------
-- 1. Denominators side by side (windowed by received_at, before cutoff).
--    Each line is a different population; the audit's "49,272 vs 49,170" must
--    be matched to one line on each side before anything is compared.
-- ----------------------------------------------------------------------------
BEGIN READ ONLY;
SET LOCAL statement_timeout = '120s';
SELECT set_config('app.workspace_id', :'ws', true);
WITH p AS (
    SELECT :'ws'::uuid AS ws, NULLIF(:'conn', 'null')::uuid AS conn,
           :'from'::timestamptz AS t0, :'to'::timestamptz AS t1, :'cutoff'::timestamptz AS cut
), ev AS (
    SELECT e.* FROM agent_evidence_event e, p
     WHERE e.workspace_id = p.ws AND e.received_at >= p.t0 AND e.received_at < p.t1 AND e.received_at < p.cut
       AND (p.conn IS NULL OR e.connector_id = p.conn)
), dec AS (
    SELECT d.* FROM agent_tracking_decision d, p
     WHERE d.workspace_id = p.ws AND d.event_time >= p.t0 AND d.event_time < p.t1 AND d.decided_at < p.cut
       AND (p.conn IS NULL OR d.connector_id = p.conn)
)
SELECT 'evidence: all providers, rows'                                AS population, count(*) AS n FROM ev
UNION ALL SELECT 'evidence: provider aws, rows (= distinct events: key is ws+provider+event_id)', count(*) FROM ev WHERE provider = 'aws'
UNION ALL SELECT 'evidence: provider aws, source aws_stream first',  count(*) FROM ev WHERE provider = 'aws' AND source = 'aws_stream'
UNION ALL SELECT 'evidence: provider aws, source cloudtrail_poll first', count(*) FROM ev WHERE provider = 'aws' AND source = 'cloudtrail_poll'
UNION ALL SELECT 'evidence: provider aws, source trail_backfill first', count(*) FROM ev WHERE provider = 'aws' AND source = 'trail_backfill'
UNION ALL SELECT 'evidence: provider aws, delivered by 2+ paths (deduped)', count(*) FROM ev WHERE provider = 'aws' AND cardinality(delivery_paths) > 1
UNION ALL SELECT 'evidence: provider aws, pinned (outlive retention)', count(*) FROM ev WHERE provider = 'aws' AND pin_count > 0
UNION ALL SELECT 'evidence: other providers (not assessed)', count(*) FROM ev WHERE provider <> 'aws'
UNION ALL SELECT 'decisions by event_time: rows (all revisions, all policy versions)', count(*) FROM dec
UNION ALL SELECT 'decisions by event_time: distinct (provider, event_id)', count(DISTINCT (provider, event_id)) FROM dec
UNION ALL SELECT 'decisions by event_time: rows with revision > 1', count(*) FROM dec WHERE revision > 1
UNION ALL SELECT 'decisions by event_time: events with 2+ policy versions', count(*) FROM (
          SELECT event_id FROM dec GROUP BY provider, event_id HAVING count(DISTINCT policy_version) > 1) x
UNION ALL SELECT 'decisions by event_time: GuardDuty findings (no evidence row by design)', count(DISTINCT event_id) FROM dec WHERE event_id LIKE 'guardduty:%'
UNION ALL SELECT 'decisions by event_time: test (GuardDuty sample)', count(DISTINCT event_id) FROM dec WHERE test
UNION ALL SELECT 'decisions by event_time: historical (before monitoring_since)', count(DISTINCT event_id) FROM dec WHERE historical
UNION ALL SELECT 'decisions by event_time: recovered from captured inputs', count(DISTINCT event_id) FROM dec WHERE context ? 'recovery'
UNION ALL SELECT 'decisions by event_time: evidence_id NULL', count(DISTINCT event_id) FROM dec WHERE evidence_id IS NULL
UNION ALL SELECT 'work queue (all time): pending', (SELECT count(*) FROM agent_tracking_work w, p WHERE w.workspace_id = p.ws AND w.state = 'pending')
UNION ALL SELECT 'work queue (all time): failed (retried daily)', (SELECT count(*) FROM agent_tracking_work w, p WHERE w.workspace_id = p.ws AND w.state = 'failed')
ORDER BY 1;
ROLLBACK;

-- ----------------------------------------------------------------------------
-- 2. AWS evidence by UTC receipt day and divergence class (windowed).
--    The classes add up to the AWS evidence rows of the day. Class names:
--      recorded                     a decision exists (any policy version)
--      pending:work                 inputs captured, decision on its way
--      pending:just_received        received < 5 min before cutoff
--      pending:offered_again        a consumer failed on it: the next scan or backfill
--                                   run offers it again (AS-482; needs migration 572)
--      failed:work                  writing kept failing; retried daily
--      unavailable:before_475       received before decisions could be stored
--      missing:lost_before_556      after 475, before 556: decision lost after the
--                                   alert committed (AS-427); inputs never kept;
--                                   _processed = marker or alert citation proves the
--                                   alert pipeline handled it
--      missing:processed_after_556  handled by the alert pipeline after 556, no
--                                   decision and no work row: capture failed (or
--                                   its row was purged); inputs not kept
--      missing:never_offered        no marker, no alert citation, no work row: the
--                                   alert sink never committed for it (failure
--                                   before or in its transaction on a poll or
--                                   backfill delivery, or the marker expired after
--                                   8 days). Live detection did not run either.
--    Marker evidence (agent_alert_event_seen) is kept only 8 days, so for older
--    days "processed" relies on alert citations and is a lower bound.
-- ----------------------------------------------------------------------------
BEGIN READ ONLY;
SET LOCAL statement_timeout = '300s';
SELECT set_config('app.workspace_id', :'ws', true);
WITH p AS (
    SELECT :'ws'::uuid AS ws, NULLIF(:'conn', 'null')::uuid AS conn,
           :'from'::timestamptz AS t0, :'to'::timestamptz AS t1, :'cutoff'::timestamptz AS cut,
           (SELECT min(executed_at) FROM migration_logs WHERE db_type = 'master' AND version = 475 AND success) AS m475,
           (SELECT min(executed_at) FROM migration_logs WHERE db_type = 'master' AND version = 556 AND success) AS m556
), ev AS (
    SELECT e.workspace_id, e.provider, e.event_id, e.received_at, e.event_time, e.source FROM agent_evidence_event e, p
     WHERE e.workspace_id = p.ws AND e.provider = 'aws' AND e.received_at >= p.t0 AND e.received_at < p.t1 AND e.received_at < p.cut
       AND (p.conn IS NULL OR e.connector_id = p.conn)
), cited AS MATERIALIZED (
    SELECT DISTINCT ref->>'event_id' AS event_id
      FROM agent_alert a, p, jsonb_array_elements(CASE WHEN jsonb_typeof(a.evidence) = 'array' THEN a.evidence ELSE '[]'::jsonb END) ref
     WHERE a.workspace_id = p.ws
), cls AS (
    SELECT ev.*, CASE
        WHEN EXISTS (SELECT 1 FROM agent_tracking_decision d WHERE d.workspace_id = ev.workspace_id AND d.provider = 'aws'
                       AND d.event_id = ev.event_id AND d.decided_at < p.cut) THEN 'recorded'
        WHEN w.state = 'pending' THEN 'pending:work'
        WHEN w.state = 'failed'  THEN 'failed:work'
        WHEN s.event_id IS NULL AND (EXISTS (SELECT 1 FROM agent_poll_pending_event o WHERE o.workspace_id = ev.workspace_id AND o.event_id = ev.event_id)
              OR ev.source = 'trail_backfill' AND EXISTS (SELECT 1 FROM agent_trail_backfill b WHERE b.workspace_id = ev.workspace_id
                 AND b.state IN ('queued', 'running') AND b.attempts > 0 AND ev.event_time >= b.window_from AND ev.event_time < b.window_to)) THEN 'pending:offered_again'
        WHEN ev.received_at > p.cut - interval '5 minutes' THEN 'pending:just_received'
        WHEN p.m475 IS NULL OR ev.received_at < p.m475 THEN 'unavailable:before_475'
        WHEN p.m556 IS NULL OR ev.received_at < p.m556 THEN
             CASE WHEN s.event_id IS NOT NULL OR c.event_id IS NOT NULL THEN 'missing:lost_before_556_processed'
                  ELSE 'missing:lost_before_556_no_record' END
        WHEN s.event_id IS NOT NULL OR c.event_id IS NOT NULL THEN 'missing:processed_after_556'
        ELSE 'missing:never_offered' END AS class
      FROM ev CROSS JOIN p
      LEFT JOIN agent_tracking_work w ON w.workspace_id = ev.workspace_id AND w.provider = ev.provider AND w.event_id = ev.event_id
      LEFT JOIN agent_alert_event_seen s ON s.workspace_id = ev.workspace_id AND s.event_id = left(ev.event_id, 128)
      LEFT JOIN cited c ON c.event_id = ev.event_id
)
SELECT (received_at AT TIME ZONE 'UTC')::date AS receipt_day_utc, class, source AS first_path,
       count(*) AS events,
       count(*) FILTER (WHERE (event_time AT TIME ZONE 'UTC')::date <> (received_at AT TIME ZONE 'UTC')::date) AS event_day_differs
  FROM cls GROUP BY 1, 2, 3 ORDER BY 1, 2, 3;
ROLLBACK;

-- ----------------------------------------------------------------------------
-- 3. Decisions with no AWS evidence row (the other direction, windowed by
--    event_time). Explains decisions > evidence and masks of a shortfall.
-- ----------------------------------------------------------------------------
BEGIN READ ONLY;
SET LOCAL statement_timeout = '300s';
SELECT set_config('app.workspace_id', :'ws', true);
WITH p AS (
    SELECT :'ws'::uuid AS ws, NULLIF(:'conn', 'null')::uuid AS conn,
           :'from'::timestamptz AS t0, :'to'::timestamptz AS t1, :'cutoff'::timestamptz AS cut
), d AS (
    SELECT DISTINCT ON (d.provider, d.event_id) d.provider, d.event_id, d.event_time, d.evidence_id, d.test, d.decided_at
      FROM agent_tracking_decision d, p
     WHERE d.workspace_id = p.ws AND d.event_time >= p.t0 AND d.event_time < p.t1 AND d.decided_at < p.cut
       AND (p.conn IS NULL OR d.connector_id = p.conn)
     ORDER BY d.provider, d.event_id, d.revision DESC
)
SELECT (d.event_time AT TIME ZONE 'UTC')::date AS event_day_utc,
       CASE WHEN d.event_id LIKE 'guardduty:%' THEN CASE WHEN d.test THEN 'guardduty_sample' ELSE 'guardduty_finding' END
            WHEN EXISTS (SELECT 1 FROM agent_evidence_event e WHERE e.workspace_id = p.ws AND e.provider <> 'aws' AND e.event_id = d.event_id)
                 THEN 'non_aws_event_stored_as_aws'
            WHEN d.evidence_id IS NOT NULL THEN 'evidence_purged_after_decision'
            ELSE 'evidence_never_stored' END AS class,
       count(*) AS events
  FROM d CROSS JOIN p
 WHERE NOT EXISTS (SELECT 1 FROM agent_evidence_event e WHERE e.workspace_id = p.ws AND e.provider = 'aws' AND e.event_id = d.event_id)
 GROUP BY 1, 2 ORDER BY 1, 2;
ROLLBACK;

-- ----------------------------------------------------------------------------
-- 4. Redacted examples: up to 20 per class (keyed hash of the event id only,
--    with times, path, action family and outcome; no ids, ARNs or bodies).
-- ----------------------------------------------------------------------------
BEGIN READ ONLY;
SET LOCAL statement_timeout = '300s';
SELECT set_config('app.workspace_id', :'ws', true);
WITH p AS (
    SELECT :'ws'::uuid AS ws, NULLIF(:'conn', 'null')::uuid AS conn,
           :'from'::timestamptz AS t0, :'to'::timestamptz AS t1, :'cutoff'::timestamptz AS cut, :'salt'::text AS salt,
           (SELECT min(executed_at) FROM migration_logs WHERE db_type = 'master' AND version = 475 AND success) AS m475,
           (SELECT min(executed_at) FROM migration_logs WHERE db_type = 'master' AND version = 556 AND success) AS m556
), cited AS MATERIALIZED (
    SELECT DISTINCT ref->>'event_id' AS event_id
      FROM agent_alert a, p, jsonb_array_elements(CASE WHEN jsonb_typeof(a.evidence) = 'array' THEN a.evidence ELSE '[]'::jsonb END) ref
     WHERE a.workspace_id = p.ws
), gap AS (
    SELECT e.*, w.state AS work_state, w.attempts, w.last_error, (s.event_id IS NOT NULL) AS marker, (c.event_id IS NOT NULL) AS cited,
           p.salt, p.m475, p.m556, p.cut
      FROM agent_evidence_event e CROSS JOIN p
      LEFT JOIN agent_tracking_work w ON w.workspace_id = e.workspace_id AND w.provider = e.provider AND w.event_id = e.event_id
      LEFT JOIN agent_alert_event_seen s ON s.workspace_id = e.workspace_id AND s.event_id = left(e.event_id, 128)
      LEFT JOIN cited c ON c.event_id = e.event_id
     WHERE e.workspace_id = p.ws AND e.provider = 'aws' AND e.received_at >= p.t0 AND e.received_at < p.t1 AND e.received_at < p.cut
       AND (p.conn IS NULL OR e.connector_id = p.conn)
       AND NOT EXISTS (SELECT 1 FROM agent_tracking_decision d WHERE d.workspace_id = e.workspace_id AND d.provider = 'aws'
                         AND d.event_id = e.event_id AND d.decided_at < p.cut)
), ranked AS (
    SELECT g.*, CASE
        WHEN work_state IS NOT NULL THEN work_state || ':work'
        WHEN NOT marker AND (EXISTS (SELECT 1 FROM agent_poll_pending_event o WHERE o.workspace_id = g.workspace_id AND o.event_id = g.event_id)
              OR g.source = 'trail_backfill' AND EXISTS (SELECT 1 FROM agent_trail_backfill b WHERE b.workspace_id = g.workspace_id
                 AND b.state IN ('queued', 'running') AND b.attempts > 0 AND g.event_time >= b.window_from AND g.event_time < b.window_to)) THEN 'pending:offered_again'
        WHEN received_at > cut - interval '5 minutes' THEN 'pending:just_received'
        WHEN m475 IS NULL OR received_at < m475 THEN 'unavailable:before_475'
        WHEN m556 IS NULL OR received_at < m556 THEN 'missing:lost_before_556'
        WHEN marker OR cited THEN 'missing:processed_after_556'
        ELSE 'missing:never_offered' END AS class
      FROM gap g
), per AS (
    SELECT r.*, row_number() OVER (PARTITION BY class ORDER BY received_at DESC) AS rn FROM ranked r
)
SELECT class,
       left(encode(sha256(convert_to(salt || event_id, 'UTF8')), 'hex'), 12) AS event_ref_hash,
       event_time, received_at, round(skew_ms / 1000.0) AS skew_s, source AS first_path, delivery_paths,
       event_source, event_name, outcome, (error_code <> '') AS has_error_code,
       marker, cited, work_state, attempts, last_error
  FROM per WHERE rn <= 20 ORDER BY class, received_at DESC;
ROLLBACK;

-- ----------------------------------------------------------------------------
-- 5. One incident (e.g. the audit's #74): its alerts' cited events and the
--    state of each one's decision. Set -v case_number=74. Redacted as in 4.
-- ----------------------------------------------------------------------------
BEGIN READ ONLY;
SET LOCAL statement_timeout = '60s';
SELECT set_config('app.workspace_id', :'ws', true);
WITH p AS (SELECT :'ws'::uuid AS ws, :'salt'::text AS salt, :'cutoff'::timestamptz AS cut,
                  NULLIF(:'case_number', '')::int AS num),
refs AS (
    SELECT DISTINCT a.id AS alert_id, a.detection, ref->>'event_id' AS event_id
      FROM p JOIN agent_case k ON k.workspace_id = p.ws AND k.number = p.num
      JOIN agent_case_alert ca ON ca.workspace_id = k.workspace_id AND ca.case_id = k.id
      JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id,
      jsonb_array_elements(CASE WHEN jsonb_typeof(a.evidence) = 'array' THEN a.evidence ELSE '[]'::jsonb END) ref
)
SELECT r.detection,
       left(encode(sha256(convert_to(p.salt || r.event_id, 'UTF8')), 'hex'), 12) AS event_ref_hash,
       (r.event_id LIKE 'guardduty:%') AS guardduty,
       e.received_at, e.event_time, e.source AS first_path,
       (SELECT count(*) FROM agent_tracking_decision d WHERE d.workspace_id = p.ws AND d.event_id = r.event_id AND d.decided_at < p.cut) AS decision_rows,
       (SELECT string_agg(DISTINCT d.policy_version, ',') FROM agent_tracking_decision d WHERE d.workspace_id = p.ws AND d.event_id = r.event_id) AS policy_versions,
       w.state AS work_state,
       EXISTS (SELECT 1 FROM agent_alert_event_seen s WHERE s.workspace_id = p.ws AND s.event_id = left(r.event_id, 128)) AS marker_kept
  FROM refs r CROSS JOIN p
  LEFT JOIN agent_evidence_event e ON e.workspace_id = p.ws AND e.provider = 'aws' AND e.event_id = r.event_id
  LEFT JOIN agent_tracking_work w ON w.workspace_id = p.ws AND w.provider = 'aws' AND w.event_id = r.event_id
 ORDER BY e.received_at NULLS FIRST;
ROLLBACK;

-- ----------------------------------------------------------------------------
-- 6. Fresh post-fix interval, separately from the historical one: the same
--    classes as block 2, split at fix_from (default: migration 556's time).
--    A persistent gap is any missing:* row in the post_fix half.
-- ----------------------------------------------------------------------------
BEGIN READ ONLY;
SET LOCAL statement_timeout = '300s';
SELECT set_config('app.workspace_id', :'ws', true);
WITH p AS (
    SELECT :'ws'::uuid AS ws, NULLIF(:'conn', 'null')::uuid AS conn,
           :'from'::timestamptz AS t0, :'to'::timestamptz AS t1, :'cutoff'::timestamptz AS cut,
           coalesce(NULLIF(:'fix_from', 'null')::timestamptz,
                    (SELECT min(executed_at) FROM migration_logs WHERE db_type = 'master' AND version = 556 AND success)) AS fix
), ev AS (
    SELECT e.workspace_id, e.event_id, e.received_at FROM agent_evidence_event e, p
     WHERE e.workspace_id = p.ws AND e.provider = 'aws' AND e.received_at >= p.t0 AND e.received_at < p.t1 AND e.received_at < p.cut
       AND (p.conn IS NULL OR e.connector_id = p.conn)
)
SELECT CASE WHEN p.fix IS NULL THEN 'no_fix_deployed' WHEN ev.received_at < p.fix THEN 'historical' ELSE 'post_fix' END AS interval,
       count(*) AS aws_evidence,
       count(*) FILTER (WHERE d.ok) AS recorded,
       count(*) FILTER (WHERE NOT d.ok AND w.state = 'pending') AS pending,
       count(*) FILTER (WHERE NOT d.ok AND w.state = 'failed') AS failed,
       count(*) FILTER (WHERE NOT d.ok AND w.state IS NULL) AS missing_or_just_received,
       min(ev.received_at) AS first_received, max(ev.received_at) AS last_received
  FROM ev CROSS JOIN p
  CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM agent_tracking_decision x WHERE x.workspace_id = ev.workspace_id AND x.provider = 'aws'
                                        AND x.event_id = ev.event_id AND x.decided_at < p.cut) AS ok) d
  LEFT JOIN agent_tracking_work w ON w.workspace_id = ev.workspace_id AND w.provider = 'aws' AND w.event_id = ev.event_id
 GROUP BY 1 ORDER BY 1;
-- What the recovery worker has done and still holds (all time).
SELECT state, last_error, count(*) AS rows, min(captured_at) AS oldest_captured, max(attempts) AS max_attempts
  FROM agent_tracking_work WHERE workspace_id = :'ws'::uuid GROUP BY 1, 2 ORDER BY 1, 2;
ROLLBACK;

-- ----------------------------------------------------------------------------
-- 7. Model errors vs throttles, from the stored evidence (one row per
--    CloudTrail event, stream and poll alike), by UTC event day and error
--    code. "error" here is exactly what cloud_usage counts as an error:
--    a model call whose code is not an authorization code
--    (AccessDenied, AccessDeniedException, UnauthorizedOperation,
--    Client.UnauthorizedOperation are outcome 'denied', never errors).
--    is_throttle uses awsdiscovery.ThrottleCodes() as deployed.
-- ----------------------------------------------------------------------------
BEGIN READ ONLY;
SET LOCAL statement_timeout = '300s';
SELECT set_config('app.workspace_id', :'ws', true);
WITH p AS (
    SELECT :'ws'::uuid AS ws, NULLIF(:'conn', 'null')::uuid AS conn,
           :'from'::timestamptz AS t0, :'to'::timestamptz AS t1, :'cutoff'::timestamptz AS cut
), mc AS (
    SELECT e.* FROM agent_evidence_event e, p
     WHERE e.workspace_id = p.ws AND e.provider = 'aws' AND e.event_time >= p.t0 AND e.event_time < p.t1 AND e.received_at < p.cut
       AND (p.conn IS NULL OR e.connector_id = p.conn)
       AND coalesce(e.body->>'event_type', 'AwsApiCall') = 'AwsApiCall'
       AND ((e.event_source = 'bedrock.amazonaws.com' AND e.event_name IN ('InvokeModel', 'InvokeModelWithResponseStream', 'Converse',
                 'ConverseStream', 'InvokeAgent', 'InvokeInlineAgent', 'RetrieveAndGenerate', 'RetrieveAndGenerateStream', 'InvokeFlow'))
            OR e.event_source LIKE 'bedrock-mantle%')
)
SELECT (event_time AT TIME ZONE 'UTC')::date AS event_day_utc, outcome,
       CASE WHEN outcome = 'success' THEN '' ELSE error_code END AS error_code,
       error_code IN ('Throttling', 'ThrottlingException', 'RequestLimitExceeded', 'TooManyRequestsException', 'SlowDown',
                      'RequestThrottled', 'Throttled', 'ThrottledException', 'RequestThrottledException') AS is_throttle,
       count(*) AS calls,
       count(*) FILTER (WHERE source = 'aws_stream' AND NOT ('cloudtrail_poll' = ANY(delivery_paths))) AS stream_only
  FROM mc GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3;
-- Totals over the window: errors = throttled + other; denied apart.
WITH p AS (
    SELECT :'ws'::uuid AS ws, NULLIF(:'conn', 'null')::uuid AS conn,
           :'from'::timestamptz AS t0, :'to'::timestamptz AS t1, :'cutoff'::timestamptz AS cut
)
SELECT count(*) FILTER (WHERE outcome = 'error') AS errors,
       count(*) FILTER (WHERE outcome = 'error' AND error_code IN ('Throttling', 'ThrottlingException', 'RequestLimitExceeded',
                 'TooManyRequestsException', 'SlowDown', 'RequestThrottled', 'Throttled', 'ThrottledException', 'RequestThrottledException')) AS throttled,
       count(*) FILTER (WHERE outcome = 'denied') AS denied,
       count(*) FILTER (WHERE outcome = 'success') AS successful
  FROM agent_evidence_event e, p
 WHERE e.workspace_id = p.ws AND e.provider = 'aws' AND e.event_time >= p.t0 AND e.event_time < p.t1 AND e.received_at < p.cut
   AND (p.conn IS NULL OR e.connector_id = p.conn)
   AND coalesce(e.body->>'event_type', 'AwsApiCall') = 'AwsApiCall'
   AND ((e.event_source = 'bedrock.amazonaws.com' AND e.event_name IN ('InvokeModel', 'InvokeModelWithResponseStream', 'Converse',
             'ConverseStream', 'InvokeAgent', 'InvokeInlineAgent', 'RetrieveAndGenerate', 'RetrieveAndGenerateStream', 'InvokeFlow'))
        OR e.event_source LIKE 'bedrock-mantle%');
ROLLBACK;

-- ----------------------------------------------------------------------------
-- 8. Model errors vs throttles as the identity page stores them
--    (cloud_usage source cloudtrail / service bedrock, attrs.days: per UTC
--    day, kept 90 days; the CloudTrail POLL only, attributed identities only;
--    stream-only calls are live_* counters and carry no errors). A day with
--    throttled NULL was written before the split (01a1df86): its errors are
--    errors_unsplit, never "not throttled". other = errors - throttled -
--    unsplit. stored_days vs total compares the days with the all-time total
--    (first_batch_counted_twice in cmd/model-usage-day-report).
-- ----------------------------------------------------------------------------
BEGIN READ ONLY;
SET LOCAL statement_timeout = '120s';
SELECT set_config('app.workspace_id', :'ws', true);
WITH p AS (
    SELECT :'ws'::uuid AS ws, NULLIF(:'conn', 'null')::uuid AS conn,
           (:'from'::timestamptz AT TIME ZONE 'UTC')::date AS d0, (:'to'::timestamptz AT TIME ZONE 'UTC')::date AS d1
), days AS (
    SELECT u.identity_id, d.key::date AS day,
           coalesce((d.value->>'calls')::int, 0) AS calls, coalesce((d.value->>'errors')::int, 0) AS errors,
           coalesce((d.value->>'denied')::int, 0) AS denied, (d.value->>'throttled')::int AS throttled,
           coalesce((d.value->>'errors_unsplit')::int, 0) AS errors_unsplit
      FROM cloud_usage u, p, jsonb_each(CASE WHEN jsonb_typeof(u.attrs->'days') = 'object' THEN u.attrs->'days' ELSE '{}'::jsonb END) d
     WHERE u.workspace_id = p.ws AND u.source = 'cloudtrail' AND u.service = 'bedrock'
       AND (p.conn IS NULL OR u.connector_id = p.conn)
       AND d.key::date >= p.d0 AND d.key::date < p.d1
)
SELECT day, count(DISTINCT identity_id) AS identities, sum(calls) AS successful, sum(errors) AS errors,
       sum(coalesce(throttled, 0)) AS throttled, sum(CASE WHEN throttled IS NULL THEN errors ELSE errors_unsplit END) AS errors_unsplit,
       sum(errors) - sum(coalesce(throttled, 0)) - sum(CASE WHEN throttled IS NULL THEN errors ELSE errors_unsplit END) AS other_errors,
       sum(denied) AS denied, count(*) FILTER (WHERE throttled IS NULL AND errors > 0) AS day_rows_without_split
  FROM days GROUP BY 1 ORDER BY 1;
-- Days vs all-time totals per identity (counts only; no identity id printed).
WITH p AS (SELECT :'ws'::uuid AS ws, NULLIF(:'conn', 'null')::uuid AS conn)
SELECT count(*) AS identities,
       count(*) FILTER (WHERE day_errors > total_errors) AS days_hold_more_errors_than_total,
       count(*) FILTER (WHERE day_errors < total_errors) AS days_hold_fewer_errors_than_total,
       sum(greatest(day_errors - total_errors, 0)) AS excess_errors_in_days,
       sum(total_errors) AS total_errors, sum(coalesce(total_throttled, 0)) AS total_throttled,
       count(*) FILTER (WHERE total_throttled IS NULL AND total_errors > 0) AS totals_without_split
  FROM (SELECT (u.attrs->>'errors')::int AS total_errors, (u.attrs->>'throttled')::int AS total_throttled,
               (SELECT coalesce(sum((d.value->>'errors')::int), 0) FROM jsonb_each(
                    CASE WHEN jsonb_typeof(u.attrs->'days') = 'object' THEN u.attrs->'days' ELSE '{}'::jsonb END) d) AS day_errors
          FROM cloud_usage u, p
         WHERE u.workspace_id = p.ws AND u.source = 'cloudtrail' AND u.service = 'bedrock'
           AND (p.conn IS NULL OR u.connector_id = p.conn)) x;
ROLLBACK;
