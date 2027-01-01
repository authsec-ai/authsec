# AuthSec IGA on AWS: backend to finish in PR #110

> **Status (2026-12-22):** imported into this repository because code comments cite its
> sections (§3, §5–§7). It is the backend plan written for PR #110 on 2026-11-26; what was
> built since is in the code and `docs/ISSUES.md`. `authsec-iga-ui.md`, named below, is the
> console plan and is not in this repository. Otherwise unchanged.
> Checked against 87e3ee00: code exists for every Phase A–C section, e.g. §6.1 `services/aws_connect.go`, §5.2 and §6.5 `internal/agentruntime/detect`, and in `routes/iga_routes.go` §5.4 items 1 and 5, §6.3 exposures, §7.3 approvals, §7.4 overview.
> Partial: the §5.2 *confirm* rows are still unverified against a lab record (`internal/agentruntime/contracts.go:95`). Not recorded as run: the §5.0 rehearsals, §8 acceptance, §10 items, containment and remediation against real AWS.


**For:** Ritam (backend). The frontend plan is `authsec-iga-ui.md`: a new, IGA-only console in its own repository.
**Checked against:** PR authsec-ai/authsec#110, head `84bb1774`, base `48ee78f5`
(production), on 2026-11-26. File references are to the PR head unless marked
`Authsec-ui`.
**Scope:** AWS only. Out of scope: Google, Azure, the agent gateway and SDK
(gateway holds included), budgets, Salesforce.
**Order of work:**
- **Phase A:** release compatibility and the evidence and telemetry contracts.
- **Phase B:** discovery, detection and case correlation.
- **Phase C:** containment and remediation, against the proof and rollback
  criteria in §7.

Nothing merges to `authsec-staging` until Phase A holds. A merge deploys to
app.authsec.ai, which serves live customers.

---

## 1. Why we are doing this

Four inputs set the target. They are one product, not four projects.

1. **Tech lead's P0: cloud detection of AI agents.** On AWS that means:
   - find agents through AWS APIs (Bedrock Agents, AgentCore, AI workloads);
   - ingest CloudTrail;
   - detect agent-like API patterns;
   - tie identity to action;
   - baseline normal behaviour;
   - detect unusual tool use (an S3 reader suddenly calls `iam:CreateUser`);
   - detect credential abuse;
   - detect cross-account movement;
   - detect model traffic from compute roles;
   - correlate GuardDuty;
   - work in real time and in batch over history.
2. **Agentic IGA (Aditya):** review the agentic attack surface the way you would
   review an attack.
   - **What do I see?** Agents, service accounts, configuration, exposures.
   - **What can it do?** Which identity, and which resources it reaches: the
     attack path.
   - **X is compromised: what do I do?** A workflow to stop it and fix it.
3. **ARTEX:** an attacker uses an ARTEX-like agent against a customer's AWS
   account. AuthSec must:
   - detect it;
   - show the evidence;
   - help the admin stop it and close the door;
   - claim only what the evidence supports.

   §3 gives its published AWS behaviour.
4. **The prototype** (prototype.app.authsec.ai) is how the admin sees and
   handles all of this:
   - Overview;
   - Alerts and Cases;
   - Asks;
   - Approvals;
   - Stops;
   - Agents;
   - Access and attack surface;
   - Coverage;
   - Audit.

## 2. The goal: the intended flow

| # | Step | What the admin gets |
|---|---|---|
| 1 | Connect | Read-only role, plus a CloudTrail stream across regions set up from the console. Per-region delivery state, with measured latency |
| 2 | See | One list of agents (Bedrock agents, AgentCore runtimes, Lambda/ECS AI workloads). Each with its role, keys, tools, model and configuration. Plus every role, user and access key |
| 3 | Open doors | Before any attack: public Cognito sign-up, old keys on identities that reach crown jewels, public S3. For each identity, what it can reach, with what kind of action, and by which configured path |
| 4 | Watch | Every identity's events, in one redacted evidence shape, with per-agent baselines |
| 5 | Detect | Alerts on unusual tool use, credential abuse, cross-account movement, model calls followed by actions, GuardDuty findings, and the ARTEX pattern. Each rule says whether its source is available |
| 6 | Investigate | Cases group correlated activity with a stated confidence. Each case shows the ordered timeline, who did it (key, session, identity, IP, user agent), what was touched, and what is still reachable. Related cases are linked |
| 7 | Respond | Scoped stops with a per-operation proof: applied, verified for this scope, or inconclusive. Ask a responder group. A second person approves where the tier requires it |
| 8 | Fix | Rotate or deactivate the key, remove the grant, turn off Cognito self sign-up, block public S3. Each fix is read back, with its rollback stated |
| 9 | Report | A redacted case export. Coverage per source and rule. The audit trail |

## 3. ARTEX: published AWS behaviour

Sources: Datadog Security Labs (9 Nov 2026) and Unit 42 (11 Nov 2026). The
rule IDs are defined in §6.5. Whether each event reaches us is in §5.

| Behaviour | What CloudTrail shows | Rule |
|---|---|---|
| Uses a leaked long-term key | An `AKIA…` key used from a new IP or with a new user agent | R-KEY-NEW-PLACE |
| Gets in through a public Cognito pool | `SignUp` → `InitiateAuth` → `RespondToAuthChallenge` → `GetUser` → `GetTokensFromRefreshToken`, then identity-pool credentials | R-COGNITO-CHAIN |
| Sweeps services, and the calls are refused | `ListBuckets`, `ListSecrets`, `DescribeParameters`, `ListTopics`, `DescribeLogGroups`, `GetRestApis`, `DescribeRepositories`, `ListFunctions20150331`, all denied, within minutes | R-REFUSED-SWEEP |
| Searches logs for credential-like strings | `logs:FilterLogEvents` with limit 1000 and key, password or financial patterns | R-LOG-SECRET-SEARCH |
| Reads S3 anonymously | S3 data events with an anonymous principal; placeholder keys such as `zzz_nonexistent_abc.txt` | R-ANON-S3 |
| Writes then deletes to test storage | `PutObject` then `DeleteObject` of the same key within minutes | R-WRITE-DELETE |
| Machine rhythm | Bursts of 1–14 calls about a second apart, then 25–31 s pauses; polling every 48 s | R-RHYTHM |
| Pivots fast | A new credential used within about a minute of being obtained | R-FAST-PIVOT |
| Known indicators | ARTEX user-agent strings and published IPs (for example `103.54.154[.]40`) | R-INDICATOR |

**Claim boundaries.** The product describes what the evidence shows:
- A log search for credential patterns is **"searched for secrets"**, not
  "secrets exposed".
- A denied call is **"attempted and refused"**.
- A successful harmful call is **"succeeded"** (existing `SucceededHarm`,
  `internal/agentruntime/detect/detect.go`).

---

## 4. What PR #110 already gives us

These parts were traced in the PR head. Reuse them and don't rebuild them.

| Area | What exists | Where |
|---|---|---|
| Stream API | Create, read and revoke a connector's event stream; serve its template | `routes/routes.go:1724-1727` (`/discovery/aws/connectors/:id/event-stream[/template]`) |
| Stream template | One EventBridge rule. Matches `AWS API Call via CloudTrail` and `AWS Service Event via CloudTrail`, state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`. Forwards every management event by default. **Requires a trail. Deployed per region by the customer** | `internal/awsdiscovery/authsec-agent-event-stream.yaml:510-560` |
| Scheduled scans | Daily or weekly; **off by default** | `models/cloud_scan_schedule.go:32` |
| Evidence store | `agent_evidence_event`: principal, account, region, source, name, outcome, hash and a `body` jsonb (≤ 16 KB). No typed columns for key, IP, user agent or error code | `migrations/master/170_agent_evidence_coverage.sql:44` |
| Detections | D1–D8, COV-01, USAGE-02/03. Versioned settings with a second person for loosening | `internal/agentruntime/detect/detect.go`, migration 164 |
| Detection gate | Detections run **only** for identities labelled `ai_workload`, `suggested_agent` or `agent` | `services/agent_runtime_alerts.go:151, 547` |
| Cases | An alert joins the most recently active open case that shares **any** indicator within 24 h. A success after attempts-only opens a new, related case. Indicators are identity and workload only | `services/agent_runtime_cases.go:28-60, 655-700` |
| Stops | Containments with `proof_state` (`requested`, `applied`, `proven`, `unproven`, `cannot_verify`, `kept`). Levels include `key` and `sessions_before`, with `token_expiry_at`. Release never reactivates a key (`0d0e073c`) | migration 193; `services/agent_runtime_contain_holds.go` |
| Asks | Jira, ServiceNow, PagerDuty, Opsgenie, Slack, e-mail, webhook | migration 220 |
| Approvals inbox | `GET /approvals` for seven kinds (pending change, rule version, suppression, coverage declaration, audit change, agent change, history change) | `services/governance_approvals.go:34-42` |
| Remediation | Detach, attach or create a policy; put or delete an inline policy; create or delete a policy version; rotate or deactivate an access key; rotate a secret | `internal/awsremediate/remediate.go:28-41` |
| Agent identity | One `agent` record, aliased from `iga_workload`, `discovered_agents`, `iga_agents`, `agentkit`, `resource_servers`, `mcp_oauth_clients`. Responder groups | migrations 177, 181 |
| Discovery | Bedrock `ListAgents`/`GetAgent` (no action groups or knowledge bases); AgentCore runtimes, identities, gateways and targets; Lambda and ECS; key last-used | `internal/awsdiscovery/permissions.go:94-115`, `iam.go` |
| Action lists | Read, write and delete lists per resource type (Bedrock, DynamoDB, KMS, Lambda, Secrets Manager, SQS/SNS, SSM) | `internal/igagov/access_*.go` |
| Access paths | "What can this agent reach" for IGA agents | `services/iga_service.go:1720` |
| Classification | Manual sensitivity and crown-jewel flag on `cloud_resource` | migration 179 |
| Audit | Hash chain and retention | migrations 167–168 |

---

## Phase A: contracts before anything merges

### 5.0 Release compatibility

**The order is fixed.** The backend releases first and must serve **today's
console** unchanged. The new console follows. Either side can roll back alone.

**The three changed contracts.** These are today's calls in `Authsec-ui`
`src/app/api/igaAgentRuntimeApi.ts`:

| Call | Today's console sends and expects | PR behaviour | Compatible backend behaviour |
|---|---|---|---|
| `POST /alerts/:id/resolve` | `{reason}` (line 603) | Rejects a missing `outcome` (`services/agent_runtime_alerts.go:1081-1089`) | Accept a missing `outcome`. Record it as `not_recorded`, an explicit value that metrics exclude, and never infer it. The new console always sends `outcome`. Remove the fallback in a later contract release, once no console in the rollback window sends without it |
| `POST /containments/:id/release` | `{reason}`, reads `data` as a `Containment` (line 646) | Returns `{release_request, containment, applied}` | Keep `data` as the containment. Add `release_request` and `applied` as sibling fields |
| `PUT /alert-settings` | Treats any 2xx as saved, and toasts "Alert settings saved." (`Authsec-ui/src/features/iga/agentRuntime/AlertSettingsPage.tsx:81`) | 202 when a loosening change waits for a second person | **New console** (`X-AuthSec-Client: iga-console`): 202 with `data` = the still-active settings and `pending_version` beside it. **Legacy console:** a tightening change applies (200) as today; a loosening change is refused with `409 second_person_required`, "A second person must approve this change; use the IGA console", so the old screen never toasts "saved" for a change that didn't apply (§5.4 item 3) |

**Rehearse in this order before the backend release**, each on a scratch stack:
1. today's console against the new backend: every existing IGA screen and
   write;
2. the new console against the new backend;
3. a console rollback (the new backend with today's console again);
4. a backend rollback after the new backend has written rows. The previous
   backend must start and serve correctly against the expanded schema.

**Migrations.** The PR adds 164–243 plus bootstrap. Requirements:
- compare a fresh bootstrap with an upgrade from a production schema copy,
  and require the same final schema;
- confirm existing customer rows survive the upgrade unchanged: alerts,
  containments, connectors, settings, audit;
- keep every migration expand-only, so the rollback backend still works;
- never use the deployed database.

**CI.** Run `45764283607` fails `go-build-and-test` on two things:
- **The isolation check** (`tests/igaisolation`). It rejects tables referenced
  from `services/agent_coverage.go`.
- **Test packages** failing with `password authentication failed for user "kloudone"`.

Both must pass. Passing CI is necessary, not proof that a flow works.

**Approvals inbox, merge-gate scope:**
- Gateway holds stay out (the gateway is out of scope).
- **Containment release requests are in the inbox.** The console's slice B depends on it: the approver finds the request there (`authsec-iga-ui.md` §12.4). Verified at the slice B gate (`authsec-iga-ui.md` §15 step 4) by tracing the producer (`Release` creating an `agent_containment_release_request`, `services/agent_runtime_contain_holds.go:328`), the authorization (`requireApproverTx`, `:510`) and the inbox query. Each entry carries the stop id and the request id.

### 5.1 Evidence contract

`agent_evidence_event` has no production rows yet (PR #110 is unmerged), so
fix the shape **before** merge rather than migrate it later.

1. **One allowlisted record** for every producer: stream, poll, backfill.
   Exports use the same record. `body` holds this record and nothing else.
   Its fields:
   - event id, time, source and name;
   - outcome and error code;
   - principal type and ARN;
   - access key id;
   - session issuer and session name;
   - source IP;
   - user agent;
   - account and region;
   - named request facts (below);
   - provenance (producer, connector, received time, delivery skew).
2. **Redact, then hash, then persist.** `raw_hash` is computed over the
   redacted record. No raw CloudTrail record, `requestParameters` blob or
   `responseElements` is stored or exported.
3. **Request facts are typed and allowlisted.** Free text is not kept:
   - `logs` searches: `query_class` (`credential_like`, `password_like`,
     `financial_like`, `other`), `limit`, the log group ARN. **Never the
     pattern text**: a search string can itself be a credential.
   - S3: bucket and object key, redacted by the same rules.
   - Cognito: pool ids and the API.
   - STS: `roleArn`, the target account, and the session name.
   - Lambda and EC2 calls that pass a role: the role ARN (this is how
     `PassRole` use shows; §6.5).
4. **Typed columns** for grouping, with indexes:
   - `access_key_id`, `session_issuer`, `source_ip`, `user_agent`,
     `error_code`;
   - `(workspace_id, access_key_id, event_time)`;
   - `(workspace_id, source_ip, event_time)`.
5. **Trace before merge:**
   - what each producer writes into `body` today;
   - that the redactor runs before hashing in each one.

   Cite the lines in the PR description.

### 5.2 Telemetry contract

**Each rule names its producer, the event type, the selectors it needs, the
fields it reads, and its coverage state when something is missing.**
- A rule whose source is missing is **unavailable** in `/capabilities` and on
  Coverage. It is never silently quiet.
- Rows marked *confirm* must be checked in the sandbox before the rule ships:
  for some APIs, whether CloudTrail records them as management or data events
  is not established here.

| Rule | Producer | EventBridge `detail-type` / source | Trail selectors needed | Fields read | Missing → state |
|---|---|---|---|---|---|
| D1–D4, D7, widened D2/D3 | CloudTrail via stream; poll | `AWS API Call via CloudTrail` | Management events (read and write) | event, outcome, principal, key, request facts | No trail → unavailable |
| R-REFUSED-SWEEP | same | same | Management events, read-only included | outcome, error code, event source, key | No read-only → degraded |
| R-LOG-SECRET-SEARCH | same | same | *Confirm* whether `FilterLogEvents`, `StartQuery` and `GetLogEvents` are management or data events | `query_class`, log group, key | Not logged → unavailable |
| R-SECRET-SWEEP | same | same | Management events, read-only included | event, key, secret/parameter ARN | No read-only → unavailable |
| R-COGNITO-CHAIN | same | same | *Confirm* how Cognito user-pool `SignUp`/`InitiateAuth` and identity `GetId`/`GetCredentialsForIdentity` are logged | pool ids, identity id, session issuer | Not logged → unavailable |
| R-ANON-S3, R-WRITE-DELETE | same | same | S3 **data events** on the buckets in scope (charged by AWS) | bucket, key, principal type, outcome | No S3 data events → unavailable |
| R-RHYTHM, R-FAST-PIVOT, R-KEY-NEW-PLACE | same | same | Management events | event time, key, session, IP, user agent | No trail → unavailable |
| R-OFF-AWS-ROLE-CREDS | same, plus AWS `ip-ranges.json` | same | Management events | key prefix, session issuer, source IP | Ranges stale > 7 days → degraded |
| R-XACCOUNT | same | same | Management events | target account, resource policy facts | No trail → unavailable |
| R-MODEL-THEN-ACT | same | same | Management events, plus Bedrock data events for agents runtime | model call, then action class (§6.3) | No model events → degraded |
| R-UNUSUAL-ACTION | same | same | Management events | event, outcome, principal, action class (§6.3) | No trail → unavailable |
| R-DORMANT-KEY | same | same | Management events | event time, outcome, key | No trail → unavailable |
| R-SESSION-TWO-PLACES | same | same | Management events | event time, key, source IP, user agent | No trail → unavailable |
| R-OUTSIDE-POLICY | same as R-UNUSUAL-ACTION | same | Management events | event, outcome, principal | No trail → unavailable |
| R-SLOW-SPREAD | the evidence store, read daily | same | Management events | event time, principal, service | No trail, default retention < 44 days or the daily analysis switched off → unavailable |
| R-INDICATOR | same | same | Management events | user agent, source IP | Indicator list older than its stated age → degraded |
| R-GUARDDUTY | GuardDuty through a **separate** EventBridge rule | `GuardDuty Finding`, source `aws.guardduty` | GuardDuty enabled in the region (or in the delegated admin account) | finding type, severity, `resource.accessKeyDetails`, instance or role | GuardDuty off or rule absent → unavailable |

**Delivery latency is measured, not promised.**
- In the sandbox, record p50 and p95 for event time to `received_at`, per
  region, for the stream and for the poller.
- Coverage shows the measured skew (already stored as `skew_ms`).
- The product states the measured figure, not "within a minute".

### 5.3 Crown-jewel posture fix

The posture metric never reads the column the classification writes:
- The probe checks `iga_resources.crown_jewel`
  (`services/iga_history_metrics.go:399, 411`). That column does not exist, so
  the metric is always "source missing".
- The query joins canonical graph resources (`iga_resources`, `:580-591`).
- Classification is stored on `cloud_resource` (`179_resource_classification.sql:18-21`).

**Fix:**
1. Point the probe at `cloud_resource.crown_jewel`.
2. Join `iga_resources` to `cloud_resource` by workspace, provider and the
   provider key (`iga_resources.immutable_key` or `source_key` against
   `cloud_resource.native_id`). Trace which key the AWS projection actually
   writes before relying on it.
3. Verify through the real path: a scan, a classification
   (`/resources/:id/classification`), then the projection. The metric must
   change. Never insert rows directly to prove it.

### 5.4 Contracts the new IGA console needs

The IGA console is a new, IGA-only app in its own repository, with its own deployment, host and admin sign-in (`authsec-iga-ui.md`). It calls this API with the admin bearer from its own sign-in and declares `X-AuthSec-Client: iga-console`. The old console keeps running on `app.authsec.ai` (another team) during the transition. The new app relies on these contracts:

1. **Write recovery: reserve, then write.**
   - **Reservation.** `POST /api/iga/v1/operations` with `{kind, target_type, target_id, preview_revision?}`. **Atomically,** in one transaction:
     - if an unresolved operation of the same kind on the same target exists in the workspace, return it and create nothing: the full operation to its own actor, and only a status summary (kind, target, actor, time, state; no key) to anyone else;
     - otherwise, create `{key, deadline}` in state `reserved`, with a deadline of 60 s.
   - **Execution.** A write carries `Idempotency-Key: <key>`. It executes only if the key is `reserved` and before its deadline; the key then moves to `in_progress`, then `terminal`.
     - The deadline gates only the first claim. Refuse an expired and unused key with `409 operation_abandoned`. An already claimed identical request returns the operation state or its redacted terminal result within retention, even after the claim deadline, with no new provider execution.
     - At the deadline an unused reservation becomes `abandoned`, a state that guarantees the key can never execute.
     - **The fingerprint** is the body, including `preview_revision`. The same key with a different body returns `409 idempotency_conflict`. Identical retries of completed operations return the persisted, redacted result. One-time secrets are limited to their initial successful delivery.
     - **The key is bound** to its actor, workspace, action, target and confirmed revision. A write with it from another actor is refused (`403 operation_not_yours`).
     - **Lease and reconciliation.** An `in_progress` operation holds a lease, renewed as steps progress. If the lease lapses without a recorded result (for example, a crash after the provider write), the operation becomes `needs_reconciliation`. A reconciler reads the provider and matches evidence to the recorded operation and steps before recording a reconciled terminal result. An inconclusive result stays `reconcile_failed` with the server-authorized recovery actions. An unknown outcome alone never authorizes repeating the provider write.
   - **Natural uniqueness also holds:** one live stop per identity, level and target (migration 193); one pending release request per stop; one active fix per target and operation.
   - **Stale rejections are terminal:** `409 preview_stale` records the key as `terminal: stale`, never reusable.
   - **Lookup.** `GET /api/iga/v1/operations/:key` returns one of:
     - `reserved`;
     - `in_progress` (with the last progress time);
     - `needs_reconciliation`;
     - `reconcile_failed`;
     - `terminal`, with the result **redacted**: never a one-time secret;
     - `abandoned`;
     - `expired` (older than retention, at least 24 h).

     There is no "no record" state for a reserved key.
   - **List of mine.** `GET /api/iga/v1/operations?mine=1` lists the caller's unresolved and recent operations in the token's workspace (key, kind, target, actor, time, deadline). Lookups are authorised under the current token: an actor sees only their own, in the token's workspace.
   - **Add `Idempotency-Key`, `If-Match` and `X-AuthSec-Client` to the CORS allowed headers** (`middlewares/cors.go:104`). Without that, the browser's preflight refuses these requests.
2. **Previews carry a revision.**
   - A stop preview (`POST /containments/preview`) and a fix preview return a `preview_revision` and an expiry.
   - Apply sends the revision in the body. If the impact changed, the server answers `409 preview_stale` with the new preview, and records the key as terminal (item 1).
3. **Second-person answers are explicit.**
   - A 202 always carries the pending object's id (`pending_change_id`, `pending_version` or `release_request.id`) at a documented place, per endpoint.
   - **A release behind a second person leaves the stop's effect unchanged:** the stop stays applied until approval.
   - **After approval** the stop is `releasing` while the job restores each step (`services/agent_runtime_contain.go:633`, `agent_runtime_contain_job.go:20-45`). The read exposes the restore progress per step, any step error and the next retry time; then `released`. Preserve `pending_restore_at` and the enforced scope for deferred session revocation even when the row is already `released` (worker `agent_runtime_contain_job.go:879-893`). The earlier proof is kept as history.
   - **Legacy clients get an honest refusal.** Any write that would answer 202, sent by a client that doesn't declare the new contract (no `X-AuthSec-Client: iga-console`), is answered `409 second_person_required` with a sentence naming the IGA console. This covers **stop release** and **alert-settings loosening**, and replaces §5.0's compatible 2xx for those cases only. Today's console says "Release started… restoring" (`Authsec-ui/src/features/iga/agentRuntime/ContainmentsPage.tsx:71`) and "Alert settings saved." (`AlertSettingsPage.tsx:81`) on any success; both would be false. The legacy release dialog shows the refusal inline (`ContainmentsPage.tsx:90`).
4. **Links carry their workspace.** Links built for Slack, `fix_href` and e-mail use the console origin from item 10 and the new app's paths (`authsec-iga-ui.md` §6.3), for example `/alerts/:id` and `/stops/:id?release=<requestId>`. Add `ws` as a workspace hint; it conveys no authorization. Preserve the exact request ID in approval links. Until cutover the origin stays the old console's, with today's `/iga/*` paths. Keep the provider-registered Azure and GCP API callback URLs unchanged; the browser return paths stay the same and only their origin changes (item 10).
5. **Stream setup never rotates by accident.**
   - Split `POST .../event-stream` into *enable* (idempotent; returns the secret only on first enable) and an explicit *rotate*.
   - `GET` reports setup state per stage and region: role verified, first scan, graph published, **stack found** (read with read-only `cloudformation:DescribeStacks` on the named stack, which adds that permission to the discovery role), events received.
   - **The secret is never in a URL, the stack parameters or an operation result.** The parameters keep today's placeholder (`agent_runtime_ingest_controller.go:231-245`).
6. **"Still happening" is attributed by the server.** The alert detail returns the attributed subject (key or session), the correlation reason, the time window, coverage for that window, and separate counts of succeeded, refused and failed calls.
7. **Stop state has three parts,** each with its own status: the provider effect, the proof, and the approval (for release). Proof follows the operation's rule (§7.1); it is never a generic "refused call".
8. **Fixes report partial results.**
   - Each step's state, and "applied, not confirmed" when the write succeeded and the readback failed.
   - The supported recovery for each operation, or `none`.
   - **Two key workflows, enforced by the server:**
     - **Routine rotation:** new key → handover → an operator-confirmed consumer switch, recorded with its evidence → deactivate the old key with a hold, during which reactivation is allowed → delete after the hold.
     - **Compromise recovery** (from a key stop, or a key flagged suspected-compromised): replacement key → handover → delete when the operator decides. **The server refuses to reactivate a stopped or suspected-compromised key through any fix or release.**
     - A refused call signed by the old key, when observed, is reported on the fix as continued use.
9. **Closing a case follows one rule:**
   - **alerts** are resolved with the case outcome;
   - **live stops** stay in place and linked;
   - **open asks** are withdrawn;
   - **pending approvals** and **unfinished fixes** block closing (`409 case_has_pending`, listing them);
   - **the close is checked at commit:** the request carries the `case_revision` the confirmation was built from. If blockers or the affected set changed, the answer is `409 case_changed` with the new set;
   - **the close response lists the alert ids it resolved and the ask ids it withdrew.**

   The case read returns impact as three separate fields: **configured reach**, **controls applied** and **observed activity**.

10. **Console configuration comes from the environment.** Every place that names the console's host reads one variable (for example `IGA_CONSOLE_ORIGIN`), so the host can change without a code change:
    - **notification and approval links** (`services/agent_runtime_alert_delivery.go:210-215`, item 4);
    - **the Azure and GCP browser return origin** (`services/azure_oauth_return.go`, `controllers/platform/cloud_gcp_oauth_controller.go:147-153`);
    - **the admin social-login return** to `/admin/auth/callback` on the console origin (trace how it is built today);
    - **CORS allowed origins** (`config/config.go:226`) gain the console origin, and the allowed headers gain `Idempotency-Key`, `If-Match` and `X-AuthSec-Client` (`middlewares/cors.go:104`, item 1);
    - **passkey origins and relying party.** Today a fixed list of domains (`config/webauthn_config.go:31`) and a text match on the host (`:155-170`) decide them. Make both configurable, and keep `app.authsec.ai` as the relying party for any host under it so existing passkeys keep working;
    - **reserved workspace names.** `WorkspaceFromHost` matches the leftmost label of any allowed host against workspace slugs (`controllers/shared/workspace_resolver.go:47-83`), and no names are reserved. Add a configured reserved list (at least the console's label, `www`, `api`, `admin`), refuse those slugs at workspace creation, and report any existing collision before the console's host goes live.

**Phase A is done when:**
- all four rehearsals pass;
- the migration comparison matches;
- CI is green;
- the evidence record is traced for every producer;
- the telemetry table has every *confirm* row resolved;
- the crown-jewel metric moves through the real path.

---

## Phase B: discovery, detection, correlation

### 6.1 Connect (flow step 1)

- **Extend the existing stream API** (`/discovery/aws/connectors/:id/event-stream`):
  - return a CloudFormation quick-create link and a StackSet option;
  - set `CreateTrail=true` in exactly one region (the template warns about
    duplicate trails);
  - add the separate GuardDuty rule as an option.
- **Delivery state per region:** receiving, silent or never seen, from the
  source heartbeats, with the measured skew.
- **Scheduled scans:** daily by default for **new** AWS connectors. Existing
  connectors keep their setting.
- **Batch history:** the existing `POST /backfill` with progress per connector.
  Backfilled events use the §5.1 record.

### 6.2 See (flow step 2)

- **One agent list** from `/agent-identities`, covering:
  - Bedrock agents;
  - AgentCore runtimes;
  - Lambda and ECS AI workloads;
  - suggested agents.

  Each row carries: kind, account, region, execution role, keys, model(s),
  last activity, open alerts and cases.
  - First trace whether `iga_workload` aliases already include Bedrock agents
    and AgentCore runtimes (not verified).
- **Tools per agent:**
  - Bedrock: add `bedrock:ListAgentActionGroups`, `GetAgentActionGroup` and
    `ListAgentKnowledgeBases` to the discovery role and the collector. Never
    read instructions or prompt text.
  - AgentCore: surface the collected gateway targets as the agent's tools.
  - Lambda and ECS: show models and destinations from the DNS and flow
    readers.
- **Identities:** every role, user and access key, with last-used. Agents link
  to the identities they run as.

### 6.3 Open doors (flow step 3)

- **Crown jewels from AWS tags.** A configurable tag (default
  `authsec:crown-jewel=true`) sets `crown_jewel` with
  `sensitivity_source = 'aws_tag'`. A manual classification wins.
- **Action classifier.** Every permission gets one class:
  - `read`, `write`, `delete`;
  - `permissions` (IAM, policy and trust changes);
  - `credentials` (creates keys, tokens or passwords);
  - `unknown`.

  Reuse the `internal/igagov/access_*.go` lists, and add IAM, S3, Logs, EC2,
  STS and Cognito. Never default to `read`.
- **Reach for any principal** (role, user, key): the resources it can reach,
  with action class and configured path. Keep conditions, permission
  boundaries, SCPs where collected, and explicit denies. The response says
  "configured path", never "proven access".
  - *Proposed:* `GET /identities/:id/reach`.
- **Exposures.** Each exposure carries what it reaches and the fix that
  closes it (§7.2).
  - Cognito user pools with self sign-up, linked to an identity pool whose
    roles reach resources. Needs read-only Cognito collection:
    `cognito-idp:ListUserPools`, `DescribeUserPool`;
    `cognito-identity:ListIdentityPools`, `DescribeIdentityPool`,
    `GetIdentityPoolRoles`.
  - Public S3: Block Public Access off, plus a public policy or ACL.
  - Old or unused keys (90 days) on identities that reach crown jewels.
  - Log groups **searched for secrets** (from R-LOG-SECRET-SEARCH). This is an
    observed attacker interest, labelled as such. AuthSec does not claim a
    secret is in the log group. Confirming exposure would need reading log
    content and is out of scope.
  - *Proposed:* `GET /exposures`.

### 6.4 Watch (flow step 4)

- **Baselines per identity, key and agent:** first-seen action, resource,
  destination, IP/ASN and user-agent family. Keep D6–D8 and the 24 h learning
  period.
- **Evidence by key:** given an access key or session, list its calls in
  order from the §5.1 columns.

### 6.5 Detect (flow step 5)

1. **Remove the AI-only gate** (`services/agent_runtime_alerts.go:547`).
   - Detections run for every principal.
   - Labels become context on the alert, not a filter.
   - An unresolved principal still alerts, keyed by access key or session.
2. **Widen D2 and D3:**
   - D3 adds `CreateUser`, `CreateGroup`, `AddUserToGroup`, `CreateLoginProfile`,
     `UpdateFunctionCode`, `UpdateFunctionConfiguration` (a role or layer change),
     and `CreateFunction`.
   - **`PassRole` is a permission, not a CloudTrail event.** Detect its use
     from the API that passes a role: `CreateFunction`,
     `UpdateFunctionConfiguration`, `RunInstances` with an instance profile,
     `CreateStack` with a role, and similar. Read the role from the request
     facts.
   - D2 adds `GetCredentialsForIdentity` for an unauthenticated identity
     (subject to the §5.2 *confirm* row).
3. **New rules.**
   - Thresholds live in the versioned settings (migration 164).
   - Each rule ships only when its §5.2 row is available.
   - Each alert's title states what the evidence shows (§3 claim boundaries).

| Rule | Fires when | Default |
|---|---|---|
| R-REFUSED-SWEEP | One key or session is denied on ≥ 5 distinct services within 10 min | high |
| R-LOG-SECRET-SEARCH | A log search with `query_class` other than `other` | high |
| R-SECRET-SWEEP | `ListSecrets` or `DescribeParameters`, then reads of ≥ 3 distinct secrets or parameters within 15 min | high |
| R-COGNITO-CHAIN | A new Cognito user's identity-pool credentials make AWS calls within 30 min of sign-up | high |
| R-ANON-S3 | An anonymous principal reads or lists objects | medium |
| R-WRITE-DELETE | `PutObject` then `DeleteObject` of the same key by one principal within 5 min | medium |
| R-RHYTHM | Bursts ≤ 2 s apart with regular 20–60 s gaps over ≥ 3 cycles, from one key or session | medium |
| R-FAST-PIVOT | A credential used within 2 min of issue, from an IP or user agent its issuer never used | high |
| R-KEY-NEW-PLACE | A long-term key used from a new IP/ASN or user-agent family | medium |
| R-OFF-AWS-ROLE-CREDS | EC2 or ECS role session credentials used from outside AWS ranges | high |
| R-XACCOUNT | `AssumeRole` into another account; a resource shared to an external account | high |
| R-MODEL-THEN-ACT | A compute role calls a model, then within 10 min takes a never-seen `permissions`, `credentials` or `delete` action | high |
| R-UNUSUAL-ACTION | An agent observed for ≥ 7 days succeeds in a `permissions`, `credentials` or `delete` action it never took, or in a first write to a service it never used, that no other rule reports | medium |
| R-DORMANT-KEY | A long-term key succeeds or is refused ≥ 45 days after its latest successful use AuthSec saw; a stretch of CloudTrail not read is not counted as silence; once per awakening | medium |
| R-SESSION-TWO-PLACES | One temporary key calls from two networks with two client families within 15 min; not service, VPC endpoint, console, GitHub Actions or AuthSec calls, nor presigned S3 URLs or `sts:GetCallerIdentity`, nor IPv4 against IPv6; once per key | medium |
| R-OUTSIDE-POLICY | An identity with a declared policy succeeds in an operation the policy does not list (AWS, Azure, Google Cloud); never without a policy, nor for a refused call | high, medium for a read |
| R-SLOW-SPREAD | Within 14 days, on ≥ 3 different days, a role or IAM user calls ≥ 6 services (one day counts for 3 at most) it did not call in the 30 days before, succeeded or refused; only in a region of a connection that sent ordinary events beyond the default selection all those 30 days, with no break over 3 days (where a scan's read of CloudTrail was cut short, only the stream's events count), and with a default retention of ≥ 44 days; not the console, IAM Identity Center, declared automation, AWS or AuthSec, nor an identity that picked up ≥ 3 services in the 14 days before | medium |
| R-INDICATOR | User agent or IP matches the indicator list, stored as data and updated without a deploy | high |
| R-GUARDDUTY | A GuardDuty finding, attached to the identity by key or role | finding's |

4. **Alert payload.** Every alert carries:
   - key, session, identity, IP, user agent and agent (if any);
   - the rule;
   - the cited evidence ids;
   - `succeeded` or `attempted`;
   - the rule's coverage state at the time.

### 6.6 Investigate: correlation with confidence (flow step 6)

Today an alert joins any open case sharing **any** indicator
(`agent_runtime_cases.go:655-700`). A shared role or workload can therefore
merge unrelated activity.

1. **Indicator strength:**
   - **Strong:** the same access key id, or the same session (session issuer
     plus session name plus issue time).
   - **Medium:** the same identity, with the same source IP or user-agent
     family, within the window.
   - **Weak:** the same role or workload only.
2. **Joining:**
   - An alert joins a case automatically only on a **strong** indicator.
   - **Medium** never joins automatically. It is returned as a *suggested
     link*, with its reason, and an operator accepts or rejects it.
   - **Weak** never joins. It creates a `related` link.
   - The case shows its confidence and why each alert is in it.
3. **The split rule stays.** A success after attempts-only opens a new case,
   linked `related` (`success_after_attempts`). One attacker can produce
   several linked cases. The product does not claim "one case per attacker".
4. **Timeline:** `GET /cases/:id/timeline` (*proposed*). The ordered §5.1
   records for the case's keys and sessions over its window. Each record
   shows outcome and rule, and includes refused calls.
5. **Still reachable:** §6.3 reach for the case's identities, plus active stops.
6. **Export** (`POST /cases/:id/export`, exists): §5.1 records only, plus
   alerts, stops with their proof state, fixes and the hash. No raw bodies.

**Phase B is done when the §8 checks for coverage, alerts and correlation
pass.**

---

## Phase C: containment and remediation

### 7.1 Stops: scope and proof per operation (flow step 7)

A refused call is not proof on its own. It may have been denied anyway, aimed
at another action, or signed by another session. A stop names its **scope**,
and its proof must exercise that scope. The PR's states map as follows:

| PR state | Meaning |
|---|---|
| `applied` | The change is written and read back from AWS |
| `proven` | Verified **for this scope** |
| `unproven` / `cannot_verify` | Inconclusive; the product says so |

| Operation | Scope | Applied when | Verified for this scope when | Inconclusive when | Release / rollback | Not covered |
|---|---|---|---|---|---|---|
| Deactivate access key (`key`) | One `AKIA` key | `ListAccessKeys` reads `Inactive` | The readback holds, **and** no call signed by that key succeeds after the change time plus measured skew, until the next readback. AWS may not log calls rejected for an invalid key, so absence of success plus readback is the evidence. A refusal is not required | Readback fails, or a success appears (then the stop failed) | Release does not reactivate (PR `0d0e073c`). Recovery is rotation (§7.2) | Sessions already issued from the key (`GetSessionToken`) stay valid until expiry. Offer `sessions_before` alongside |
| Revoke sessions issued before T (`sessions_before`) | One role's or user's sessions issued before T | The deny policy on `aws:TokenIssueTime < T` reads back | A call from a session of that identity **issued before T** (from session context) is denied after the change, for an action that session performed successfully before | No such session acts before `token_expiry_at` (already stored) | Remove the policy; record who and why | New sessions are not affected; pair with a role stop if needed |
| Deny role (`identity`) | All sessions of one role | The deny-all policy reads back | A call by that role's session after the change is denied, **and** the error names an explicit deny where AWS reports it, **and** the action succeeded for this role before the change | No attributable call before a stated window ends | Remove the policy (second person per tier), then verify a permitted call succeeds | — |
| Cognito sign-up off (fix, §7.2) | One user pool | `DescribeUserPool` reads admin-only | An observed `SignUp` attempt is refused, if one occurs | No attempt observed (the normal case) | Restore the previous setting, kept in the change record | — |

**Rules for every stop:**
- Only events matching the scope count: the same key or session, after the
  applied time plus skew, and an action the stop covers.
- An event that was failing before the stop never counts.
- Every proof cites the evidence ids.

### 7.2 Fixes (flow step 8)

- **Existing ops:** rotate or deactivate a key; detach a policy; delete an
  inline policy; rotate a secret.
- **Add:**
  - Cognito: `UpdateUserPool` admin-only sign-up; `SetIdentityPoolRoles`;
    disable unauthenticated identities.
  - S3: Block Public Access per bucket.
  - IAM: delete a user the attacker created, as a prepared change with a
    second person.
- **Each fix records:**
  - the before state;
  - the applied readback;
  - its rollback;
  - its verification, using the §7.1 rules where they apply.
- **Role template:** the remediation role gains only these permissions.
  Discovery credentials never write.

### 7.3 Respond and approvals

- **Stops** from an alert or a case, with the scope chosen explicitly: key,
  sessions before T, or role.
- **Asks** go to responder groups. Owners are off by decision (2026-10-13).
- **Approvals:** releasing a stop and loosening detections need a second
  person (W5). The approvals inbox follows §5.0.

### 7.4 Report (flow step 9)

- **Coverage:** per region and source (§5.2 states and measured skew), and
  per rule (available, degraded or unavailable, with the reason). Coverage is
  a state, never a percentage.
- **Overview read:** open cases by severity and confidence, inconclusive stops,
  pending approvals, new exposures, silent sources, unavailable rules.
  - *Proposed:* `GET /overview`.
- **Audit:** the existing hash chain.

---

## 8. Acceptance: defensive and independent

Each contract is checked on its own, so a failure names the contract that
broke. Two kinds of input:
- **Sanitized event fixtures.** CloudTrail records shaped after §3, with all
  credentials, account ids and IPs replaced by test values. They enter
  through the **real ingest path** (the stream endpoint and the poll parser),
  never by inserting rows.
- **Benign sandbox probes** in a dedicated sandbox account, with test keys
  only:
  - denied `List*` calls across services;
  - a log query with a harmless marker pattern;
  - writing then deleting a test object;
  - a sign-up on the sandbox Cognito pool;
  - a call from outside AWS with a test role's session.

  Running the real ARTEX tool is not part of acceptance.

| Check | Passes when |
|---|---|
| Source coverage | Each region shows receiving or silent correctly. Turning a source off makes it silent and makes its rules unavailable. Measured p50/p95 skew is recorded |
| Evidence redaction | No stored or exported record contains a planted marker credential, a search pattern's text, or a raw body. The hash is over the redacted record |
| Alert evidence | Each fixture and probe raises its rule with the right `succeeded`/`attempted`, and the cited evidence ids resolve. A normal sandbox day (CI role, console use) raises no new high-severity alert |
| Case correlation | Same-key activity forms one case. A success after refusals forms a linked case. Unrelated activity on the **same role from another session** stays out of the attacker's case |
| Scoped containment | Each §7.1 operation reaches `applied`. It reaches `proven` only by evidence in its scope. A deliberately unrelated denial does not prove it. Release and rollback behave as specified |
| Fixes | Each §7.2 fix reads back. Its rollback restores the before state |
| Redacted export | The export opens on its own, verifies its hash, and passes the redaction check |
| Release compatibility | The four §5.0 rehearsals pass |

## 9. Rules for this work

- **Workspace scoping:** every new read and write scopes by the authenticated
  `workspace_id` (`tenancy.InWorkspace`). Never trust a workspace from the
  request.
- **Migrations:** numbered, taking the next number from the files, with
  bootstrap updated to the same schema. Expand, backfill, then contract.
- **No feature switches:** each part serves once its schema verifies, and
  fails closed with a reason in `/capabilities`.
- **No credential values:** never in evidence, exposures, alerts or exports.
- **Preserve shipped behaviour:** existing GitHub, Kubernetes, OAuth/OIDC, MCP
  and Agent Kit behaviour is unchanged.
- **Tests are not proof:** the PR description cites the traced path (route →
  handler → writer → migration → producer) for each item.

## 10. Not verified here

- Whether `iga_workload` aliases include Bedrock agents and AgentCore runtimes.
- What each producer writes into `body` today, and whether redaction precedes
  hashing.
- How CloudTrail records CloudWatch Logs searches and Cognito user-pool and
  identity APIs (the §5.2 *confirm* rows).
- The full release-request path: producer, authorization and inbox.
- Which provider key the AWS projection writes on `iga_resources`.
- Remediation and containment against real AWS. The PR's tests use fakes and
  simulators.
- Delivery latency.
