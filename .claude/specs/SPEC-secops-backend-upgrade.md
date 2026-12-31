# Backend upgrade for the SecOps flows

> **Status (2026-12-22):** imported into this repository because code comments cite it by
> workstream and item (W1–W9, P-, C-, F-items). It is the 2026-11-24 proposal, written
> against a November checkout; what was built since is in the code and `docs/ISSUES.md`.
> Only references to files outside this repository were changed.
> Checked against 87e3ee00: W1–W9 each have code that cites them and mounted routes (`routes/iga_routes.go`): evidence (W1), containment probes, holds and release requests (W2), cases (W3), asks (W4), approvals, pending changes and operator suspension (W5), `/gateway-*` and `/authsec/pdp/v1/holds` (W6), agent identities and responder groups (W7), remediations (W8), history (W9).
> §2.1 is built as responder groups (ownership stays off); the §2.2 role is `internal/awsdiscovery/authsec-aws-remediation-role.yaml`. W0 was not traced as a unit. No live run of §9's items is recorded.


**Status: proposed (2026-11-24).** What the AuthSec backend must add or change so
the SecOps flows (`SPEC-secops-flows.md`, in the console prototype repository) run on
real data, not only in the prototype.

**How it was checked.**
- **Code read:** the local `authsec` checkout at `161b0745` (branch
  `docs/spec-cleanup`, committed 2026-11-17, migrations up to `161`). Production
  ran newer heads at the time, including
  Agent Kit commits that are not in this checkout.
- **What "Works" means:** wired in code, from route to handler to store to
  migration to a producer that sends the data. It does not mean seen working;
  nothing was run.
- **Evidence:** four read-only traces gave file and line citations. The claims
  everything below depends on were re-read by hand:
  - release reactivating keys (`internal/agentcontain/engine.go:573-588`);
  - proof by absence (`internal/agentcontain/verify.go:116-128`);
  - containment drift not re-applied (`services/agent_runtime_contain_job.go:631-633`);
  - action approval checking only the workspace (`services/agent_action_service.go:336-343`);
  - alert states, and no reopen (`migrations/master/150_agent_runtime_alerts.sql:47`,
    `services/agent_runtime_alerts.go:940`);
  - no customer classification setter (`models/cloud_discovery.go:234` is the
    only reference);
  - no rotation writer.

  Paths are relative to `authsec/` unless stated.

**One decision conflicts with this whole document.** The flows ask named
people (owner, sponsor, governance admin). The backend has run with
ownership off since 2026-10-13: the workspace admin owns everything
(`cmd/main.go:262-264`). §2 sets out what to decide before building.

## 1. Summary

**Where it stands.** The backend already has:
- most of the collection for AWS;
- eight CloudTrail detections;
- an AWS stop with blast-radius preview;
- access policies that re-apply themselves on AWS, Azure and Kubernetes;
- a gateway PDP with a decision log;
- Slack and SIEM delivery;
- immutable governance events.

**What the flows need that it lacks:**
- a case;
- asks with due times and escalation;
- proof that a stop worked;
- separation of duties on weakening;
- remediation writers;
- an evidence store;
- coverage per capability;
- one agent identity across sources.

**Four things are wrong today and contradict the flows.** Fix them first (§4):
1. Releasing a containment turns IAM access keys back on, leaked ones included.
2. A stop is "verified" by the absence of successful calls, never by a refused
   call naming the stop.
3. Any workspace member can approve an Agent Action Guard request, and the
   biometric flag comes from the client.
4. Containment drift is logged and never re-applied.

| Area | Backend today | Gap for the flows | Size |
|---|---|---|---|
| Evidence and coverage (C1–C5, P8, principle 7) | AWS stream (customer-deployed), CloudTrail polling, DNS lookups of model endpoints, provider usage hourly, per-surface coverage | No raw evidence store; Azure polled every 12 h as aggregates; no Kubernetes audit, flow logs or backfill; capabilities report schema health, not sources | Large |
| Stops and proof (C8, C9, P4, P13, P15) | AWS identity, model and workload stops; `TokenIssueTime` deny on the role | Proof by absence; key reactivation bug; no chained-role, federation, `sourceIdentity`, token, Entra, Kubernetes-token or platform stops; no case holds; drift not re-applied | Large |
| Cases (P2) | Absent | Everything | Medium |
| Asks and delivery (P1, C13) | Slack and SIEM for alerts (non-interactive); Slack DMs and answers for governance only | Named decider, due time from policy, escalation, alert answers from Slack, ticketing, paging | Medium |
| Tiers and separation (P3, P6, P18) | Coarse rights; second person on policy versions and R3 holds | Release, rule changes and suppressions are one person; S2 approval bug; no alert suppressions; audit weak | Medium |
| Gateway (C6, P17) | PDP, metadata decision log, rate limit per policy, strict JSON | Keys not vaulted or issued by AuthSec; workload *or* key, not both; no run id, argument bounds, holds or resolved model version | Medium |
| Joins (C3–C5, P15) | Provider key to estate matched by name only | Bypass and outside use need per-minute usage joined to DNS, flows and the gateway | Medium |
| Inventory and lifecycle (P10–P12, P14, P16, C10, C12) | AWS suggestion → confirm with reason and actor; projector retires recreated workloads | No retire, merge or transfer decision; no instances; no risk class; classification heuristic only; no directory attributes; five agent tables with no shared id | Large |
| Remediation (C11, P5) | Boundaries and splits through approved policy versions; IaC pull requests through the GitHub App | No grant removal, rotation or retire; no remediation permission; IaC detection is manual | Large |
| History and metrics (P9, §4) | Revision history; governance metrics hourly | No daily as-of snapshots; no SOC metrics; no posture endpoint | Medium |

## 2. Decide before building

1. **Ownership, or the same mechanics for a team.** Asks (P1), role assignments
   (P10), reviews (P11) and purpose (P16) need someone to address. Two options:
   - **Reverse the 2026-10-13 decision for agents only.** Revive the owner
     tables (`047_iga_gov_ownership.sql`, `050_iga_gov_plans_reviews.sql`), add
     sponsor and acceptance, and leave the existing owner gates off.
   - **Address a responder group per estate scope.** Same routes; an ask goes to
     a group, and any member answers. Separation then excludes the person who
     acted, not the owner.

   Recommended: the second option now, with the schema shaped so a named owner
   can replace the group later. It keeps the no-ownership decision and still
   gives every ask a decider.
2. **A remediation permission.** Tier 4 writes to the customer's cloud. Decide:
   - a separate AWS template (`authsec-aws-remediation-role.yaml`), and the Azure
     and Kubernetes equivalents;
   - which actions a new workspace gets by default;
   - which actions only produce a prepared change or pull request.
3. **A collection permission.** Turning on data-event selectors, query logging,
   diagnostic settings and role trust conditions is a write. Either AuthSec holds
   a collection role, or it generates templates the customer applies.
4. **Who may loosen.** Tier 3 needs a second person. Decide:
   - whether the console enforces "requester ≠ approver" for every release,
     rule change and suppression;
   - whether a workspace with one admin gets break-glass with review.
5. **Retention and cost.**
   - Raw evidence by risk class: 90 days, 1 year, 7 years.
   - Data events billed to the customer.
   - Snapshots kept daily.

## 3. By capability (target §7)

| # | Capability | Backend today | Missing | Work |
|---|---|---|---|---|
| C1 | Streams | **AWS: works.** `POST /authsec/ingest/aws/events` (`routes/routes.go:1509`, `services/agent_runtime_ingest.go:664-787`): workspace from a per-connector secret, deduped by eventID, dispatched to sinks. The stack `internal/awsdiscovery/authsec-agent-event-stream.yaml` is deployed by the customer per region and forwards selected services only. CloudTrail polling by cursor (`cloudtrail_window.go:63-76`, migrations 147, 160). **Azure: polled.** Sign-ins and activity every 12 h over 7 days, aggregated into `cloud_usage` (`services/azure_scheduler.go:33`). **Kubernetes audit: absent** | Forward every event the detections and evidence need; Azure through diagnostic settings to Event Hub; Kubernetes audit webhook in iga-agent; backfill from the trail bucket and DLQ after 24 h | Stream rule pattern widened; `POST /authsec/ingest/azure/events` (Event Hub pull or push) and `POST /authsec/ingest/k8s/audit` (from iga-agent); trail-bucket backfill worker |
| C2 | Data events | Opt-in stack parameters for Bedrock, AgentCore and S3 (`yaml:296-340`). Data events become activity rows for labelled identities only. AuthSec never writes selectors | Selectors kept in line with classification; Lambda invoke and DynamoDB; Key Vault and storage diagnostics; Kubernetes secret reads | Collection writer (`PutEventSelectors` on AuthSec's trail, under the collection permission); Azure diagnostic-setting writer; selector state shown as coverage |
| C3 | DNS lookups | Route 53 Resolver lookups of model endpoints through Logs Insights (`internal/awsdiscovery/dns_query_logs.go:25-46, 216-230`). Joined to the ENI's current holder (`services/agent_runtime_dns.go:431-470`). Output is a finding per workload; lookup rows are not stored | Tool and egress hosts; stored lookup rows for joins; CoreDNS or node-cache awareness (candidates, not attribution); Azure DNS security-policy logs; S3 and Firehose destinations | Lookup table (§7); host list per workspace; Azure reader |
| C4 | Flow logs | **Absent** | Bytes out per source and destination; DNS caching covered | VPC and VNet flow-log reader filtered to provider and egress addresses; join to lookups |
| C5 | Provider usage per key | OpenAI and Anthropic hourly per key (`internal/modelprovider/openai.go:168`, `anthropic.go:180`), kept 180 days (migration 154). Bedrock from CloudTrail into `cloud_usage`. Azure OpenAI: absent | Per-minute buckets; cost per key; Azure OpenAI per deployment and principal | Sync cadence to minutes for active keys; cost from the providers' cost endpoints; Azure Monitor metrics reader |
| C6 | Gateway on every path | PDP (`/authsec/pdp/access/v1/evaluation(s)`) and metadata decision log (migration 156). The binary (`cmd/agent-gateway`) authenticates SPIFFE *or* an agent key (`gateway/gateway.go:245-312`), reads provider keys from local env, and takes agent keys made by a local CLI. Strict JSON (`strictjson.go:29`). No holds, run id or argument bounds | Workload *and* key; provider keys in AuthSec's vault and gateway keys issued by AuthSec; run id across hops; argument bounds; resolved model version; fail mode set from AuthSec; holds | §6 W6 |
| C7 | Who is behind a call | R3 brokered `AssumeRole` sets `SourceIdentity=authsec-<human>` and tags (`internal/awsbroker/broker.go:121-128`). XAA puts the user in `sub` and the agent in `act` (`internal/tokens/issuer.go:190-198`) behind flags that are on in production | Agent and instance in `sourceIdentity` or transitive tags; trust conditions that only the broker may set; an alert for sessions the broker did not open | Broker change; trust-condition template; detection D9 |
| C8 | Session revocation | AWS role: `aws:TokenIssueTime` deny with identity containment, kept 13 h (`engine.go:183-187`, `internal/igagov/r2.go:80-99`). IAM users, Entra, Kubernetes: none | Every role in the chain; IAM users (deactivate keys, deny the user); Entra service principal and agent identity disable; ServiceAccount token invalidation | §6 W2 |
| C9 | Platform stops | **Absent.** Azure reads `accountEnabled` only (`internal/azure/graph_agents.go:85-108`) | Disable an Entra agent identity or service principal; platform admin APIs where they exist; stop by ask as the fallback | Azure write path (Graph `PATCH accountEnabled`), under an Azure enforcement consent |
| C10 | Directory attributes | SCIM stores `active` and `department` (`controllers/platform/scim_controller.go:374, 590-605`) | Manager, employment status, contractor flag, leave dates | Graph and Okta reads into a `directory_person` table |
| C11 | Remediation writers | Boundaries (R1a, R1b), role split for Lambda, R2 temporary grants and session revocation, IaC pull requests (`internal/iacpr/github.go`) | Grant removal, key rotation, retire, revert of customer changes, force routing; remediation permission | §6 W8 |
| C12 | Classification | `cloud_resource.sensitivity` low/med/high with a heuristic source only (`services/cloud_aws_permission_scan.go:1242-1261`) | Crown jewel; data category; residency; customer labels from Macie, Purview and tags; resource owner raises; lowering is tier 3 | §6 W7 |
| C13 | Delivery both ways | SIEM signed webhook with retries (`services/agent_runtime_alert_delivery.go:32-76`). Slack for alerts: approvals channel, no buttons. Slack interactions for governance approvals with replay protection (`services/slack_integration_interactions.go:20-90`) | Interactive alert and ask messages; answers bound to a request id; console step-up for tier 2+; e-mail for asks; ticketing and paging | §6 W4 |

## 4. Fix first: behaviour that contradicts the flows

| # | Problem | Where | Change |
|---|---|---|---|
| F1 | Release reactivates an access key that was Active before the stop, whatever happened since | `internal/agentcontain/engine.go:573-588` | A stop of a key has no undo. Release never reactivates. Record the key as "left off; issue a new one" and raise an ask to rotate |
| F2 | "Verified" means no successful call after the cut-off; refused calls are skipped | `internal/agentcontain/verify.go:116-128` | Proven only by a refused call naming the stop's policy (`AuthSecContain-*` in the error message or event), later than applied time plus the source's skew. Otherwise *unproven*, never verified (§5 P4) |
| F3 | Any workspace member approves an Agent Action Guard request; `biometric_verified` comes from the body | `routes/routes.go:1205-1211`, `services/agent_action_service.go:336-343`, `controllers/platform/agent_action_controller.go:179` | Require a permission, refuse the requesting user and the agent's own token, and verify step-up server-side |
| F4 | Containment drift is an event, never re-applied | `services/agent_runtime_contain_job.go:631-633` | Re-apply as access policies do (`services/iga_gov_r2_grants.go:1189-1232`), with the loop breaker and pause in P15 |
| F5 | Gateway revocation can fail open: fail mode `auto` allows while the workspace is in observe mode; allows are cached up to 300 s | `internal/agentgateway/gateway/pdp.go:207-261` | A stopped agent is refused locally at once (push a deny list); fail mode set by AuthSec at tier 3 |
| F6 | Alert settings (disable a detection, change a threshold) are one row, unaudited | `services/agent_runtime_alerts.go:976-1003` | Versioned rules; changes are tier 3 with a second person and an event (P6) |
| F7 | `audit_events` is deleted after 90 days across all workspaces, writes can be lost silently, there is no chain | `cmd/main.go:568-577`, `monitoring/audit.go:61-75, 225-238` | Retention per workspace and record class; a hash chain anchored daily; write failures alert (P9, P18) |
| F8 | Resolved alerts cannot be reopened; acknowledge records no actor; the outcome is free text | `services/agent_runtime_alerts.go:923-962` | States and outcomes in §5 P2 |

## 5. By building block (target §9)

Each row: what exists, and what to add.

| P | Block | Exists | Add |
|---|---|---|---|
| P1 | Ask | Agent Action Guard push (no escalation); R3 holds with expiry, no named approver; owner reviews (off) | `agent_ask` with decider, role, path, due time from policy, escalation worker, answers recorded, "not mine" passes on; delivery through C13 |
| P2 | Case | **Absent.** `agent_containment` has no alert link (migration 151); alert evidence is at most 25 event references, deleted with the alert at 90 days | `agent_case`, membership of alerts, assignee, notes, links, outcome; evidence pinned (principle 7); stops held by cases |
| P3 | Tiers and separation | Rights `governance:read/author/approve/enforce/emergency` per role binding (`services/workspace_permission_check.go:16-26`; all on every admin, migration 055). Author ≠ approver on policy versions (`services/iga_gov_approval_service.go:163, 412`) and R3 holds | A tier per action; second person on every tier-3 action; break-glass with review; case subjects excluded; people-only deciders; a remediate right for tier 4 |
| P4 | Proof | Write readback per step (`engine.go:349-424`); behavioural verdict by absence, "unverifiable" after 24 h | States requested → applied → proven / unproven / cannot verify → kept; refused call naming the rule; source skew recorded; active probes with AuthSec-issued credentials only |
| P5 | Remediation | Boundary, split, IaC pull request (§3 C11) | W8 |
| P6 | Exceptions | Governance finding exceptions with `excepted_until`, cap 365 days, no approver (`048_iga_gov_findings.sql:97`, `services/iga_gov_finding_rules.go:79`) | Alert suppressions scoped to agent, rule, instance digest; 90-day cap; approver ≠ requester; renewals counted per agent × rule; never silence a succeeded harmful outcome; pause re-application as an exception |
| P7 | Baseline | `agent_alert_baseline` per identity: model, role, ip, region, hourly, denied (migration 150:110-121), AWS only | Per credential and agent; ASN, user agent, workload identity, spend per minute, resources, egress hosts; Azure, Kubernetes, provider keys |
| P8 | Coverage | `GET /api/iga/v1/coverage` per account and surface (`internal/igaread/coverage.go:18-61`); AWS stream heartbeat (`agent_runtime_ingest.go:216-235`), shown on one view, no alert | Each §7 capability per estate scope with state and fallback; declared vs broken gaps; blind-since per agent; silence alerts; capabilities endpoint reporting sources |
| P9 | Snapshots | Revisions and lifecycle events, `GET …/:id/changes?rev=` (`internal/igaread/changes.go`); hourly governance metrics | Daily snapshots by stable id of inventory, policy text, reach, metric values and definitions, rule versions; as-of reads; legal hold; redaction; anchored chain |
| P10 | Role assignments | Owner tables and routes present, flow off (`047`, `050`; `controllers/platform/iga_gov_policy_controller.go:92-127`) | Per §2.1: group or owner/sponsor, candidate → accepted, delegated, handover |
| P11 | Reviews | Owner reviews (off) | Reviews and attestations with frozen data, reasons, carried items, reach diff since last decision |
| P12 | Instances | `iga_agent_instances` exists, nothing writes it (`004_agentic_iga.sql:563-588`); each recreation is a new `iga_workload` | Version (digest or artifact hash), model and version, environment, deployer from CloudTrail creator or pipeline, spawned-by, promotion reach diff |
| P13 | Stop scopes | Identity, model, workload (Lambda, ECS); session revocation on the role; gateway deny as a hand-written tool policy | Standalone key; credential and token; chain and federation; one agent on a shared role by `sourceIdentity`; Entra; Kubernetes; platform; gateway stop as a containment level; fleet-wide tool |
| P14 | Labels | Region in `cloud_usage` attributes; R3 budgets per session | Data category, residency policy, cost and budget per agent |
| P15 | Reconciliation | Access policies re-applied (AWS every 10 min, Azure, Kubernetes) | Containment re-apply; event-driven watch of `/authsec/` artefacts in CloudTrail; AuthSec's own calls checked against the provider log; three-removals loop breaker; pause; gateway log vs DNS vs usage |
| P16 | Purpose and risk class | Free-text purpose on a classification (`029_iga_workload.sql:75`); `risk_tier` only on Agent Kit and MCP rows | Versioned purpose, assessor, risk class, obligations; control or continuity duty |
| P17 | Argument bounds | Gateway logs `args_digest` only | Bounds evaluated in the gateway; bounded fields kept with a held call |
| P18 | Operator governance | `audit_events` from 23 explicit call sites, no operator filter; manual suspension | All console writes audited synchronously; per-operator view; baseline of operator actions and reads; out-of-pattern alerts; suspend and roll back by actor and window |

## 6. Workstreams

Ordered so each one unblocks the next. Migration numbers are not assigned:
take the next free number from `migrations/master` when building. Every new
table carries `workspace_id`, a foreign key, a composite index and
`tenancy_enable_rls` (CLAUDE.md §4, §7). Bootstrap and the upgrade path must end
with the same schema (`scripts/schema-parity.sh`).

### W0. Fix what contradicts the flows
F1–F8 in §4. Small changes, mostly in existing files.

### W1. Evidence store and coverage (P8, principle 7, C1)
- **Tables:**
  - `agent_evidence_event`: normalised event, source, event time, received
    time, skew, raw-hash and redacted body. Keep events for every principal in
    a connected account, not only labelled ones, so a stolen key on an
    unlabelled user is still on record.
  - `agent_capability_state`: workspace, estate scope, capability `C1..C13`,
    state `on|partial|off`, declared or broken, since, detail, fallback.
  - `source_heartbeat`: per source, last event, expected floor, silent after.
- **Workers:**
  - retention purge by record class, skipping pinned rows;
  - trail-bucket backfill;
  - silence detection that raises a coverage alert (a new detection, `COV-01`).
- **Endpoints:**
  - `GET /api/iga/v1/capabilities` gains `sources` and `capabilities[]` per scope;
  - `GET /api/iga/v1/coverage/capabilities`;
  - `PUT /api/iga/v1/coverage/capabilities/:id/declare` (tier 3: declares a gap);
  - `GET /api/iga/v1/agent-runtime/evidence?principal=&from=&to=`.
- **Collectors:** Azure diagnostic-settings ingest; Kubernetes audit forwarded
  by iga-agent; wider EventBridge pattern.

### W2. Proof and stops (P4, P13, P15, C8, C9)
- **`agent_containment` changes:**
  - `proof_state` (`applied|proven|unproven|cannot_verify|kept`), plus
    `proven_by_event_id`, `skew_ms` and `token_expiry_at`;
  - wider `identity_kind` (IAM user, Entra service principal or agent identity,
    ServiceAccount);
  - wider `level` (`key`, `credential`, `sessions_before`, `chain`,
    `source_identity`, `gateway`, `platform`).
- **Verifier:** a refused call whose error or deny names the stop's policy ARN.
  Absence never verifies.
- **New stop levels:**

  | Level | What it does |
  |---|---|
  | Key | Standalone; no undo |
  | Chain and federation | A deny on each assumer and federated trust |
  | Source identity | A deny conditioned on `aws:SourceIdentity` for one agent on a shared role |
  | Entra | `PATCH accountEnabled=false` on the service principal or agent identity, plus a role-assignment hold; unproven until token expiry |
  | Kubernetes | Delete or rebind the ServiceAccount; deny its federations |
  | Gateway | A containment level that pushes a deny to the gateway at once |

- **Holds:** a `agent_containment_hold` table (case id). Release drops one hold
  (tier 3); the stop ends with the last hold.
- **Re-apply:** containment re-apply with a counter (three removals by one
  actor in an hour → stop re-applying, alert, case) and a pause exception.
- **Endpoints:**
  - `POST /api/iga/v1/agent-runtime/containments` takes the new levels and
    `case_id`;
  - `POST …/containments/:id/holds/:case/release` (tier 3, second person);
  - `POST …/containments/:id/probe`;
  - `POST …/containments/:id/narrow` (apply the narrower stop, then release the
    wider once the narrower is proven).

### W3. Cases and the alert lifecycle (P2)
- **Tables:**
  - `agent_case`: title, severity, state `open|closed`, outcome
    `true_positive|benign|false_positive|duplicate`, assignee (operator),
    classification time, exercise id, opened and closed by;
  - `agent_case_alert`: one case per alert;
  - `agent_case_link`;
  - `agent_case_note`;
  - `agent_case_evidence`: pins rows of `agent_evidence_event`.
- **Clustering:** a new alert joins the open case that shares an indicator
  (agent, identity, key); a success breaks the group. Same rule as the
  prototype's `server/respond.mjs`.
- **Alert changes:**
  - states add `reopened`;
  - acknowledge and resolve record the actor;
  - resolution becomes an outcome code;
  - add `low` severity;
  - add rule D10, success after refusal;
  - alerts for unlabelled principals' tripwires.
- **Endpoints, under `/api/iga/v1/agent-runtime`:**

  | Route | Notes |
  |---|---|
  | `GET /cases`, `GET /cases/:id` | Includes alerts, evidence, asks, stops, notes, log |
  | `POST /cases` | From alerts |
  | `POST /cases/:id/assign` | |
  | `POST /cases/:id/notes` | |
  | `POST /cases/:id/split` | |
  | `POST /cases/:id/alerts` | Move an alert in |
  | `POST /cases/:id/close` | With an outcome; tier 0 |
  | `POST /cases/:id/reopen` | |
  | `POST /cases/:id/export` | One case; tier 0 |
  | `POST /alerts/:id/reopen` | |

### W4. Asks and delivery (P1, C13)
- **Tables:**
  - `agent_ask`: about (agent, alert, key, case), question, choices, decider
    (group or person per §2.1), role, path, step, due at, hours per step,
    state `open|answered|withdrawn`, overdue;
  - `agent_ask_event`: asked, escalated, disputed, answered.
- **Due times:** from a workspace policy table by severity (default 4 h high,
  24 h medium, 72 h otherwise) or from a recorded external deadline. Never from
  the request body.
- **Workers:**
  - escalation every minute;
  - delivery through the existing governance outbox to Slack (interactive
    buttons bound to the ask id, signed as in
    `slack_integration_interactions.go`), e-mail and webhook.
- **Answers:** an answer from Slack needs a console step-up for tier 2+.
- **New channels:** ticketing (Jira, ServiceNow: create and sync state) and
  paging (PagerDuty, Opsgenie) for tier-2 second-person requests and pages.
- **Endpoints:**
  - `GET /api/iga/v1/agent-runtime/asks`;
  - `POST /asks` (the server picks the decider and the due time);
  - `POST /asks/:id/answer`;
  - `POST /asks/:id/withdraw`;
  - `GET/PUT /asks/policy` (due times; tier 3).

### W5. Tiers, exceptions, operator governance (P3, P6, P18)
- **Tiers and rights:**
  - a static map from each action to its tier, used by every write handler;
  - a new right `governance:remediate` for tier 4;
  - tier-3 actions create a `pending_change` that a second person with
    `governance:approve` applies (author ≠ approver, as in
    `iga_gov_approval_service.go`);
  - break-glass: a tier-2 action applied alone when nobody answers in 15
    minutes and a harmful outcome keeps succeeding, alerted and reviewed
    within 24 h.
- **Rules and suppressions:**
  - `agent_detection_rule_version` replaces the settings row;
  - `agent_alert_suppression` holds scope, reason, approver, `ends_at` (90 days
    at most) and renewals.
- **Audit:**
  - every console write goes to `audit_events` synchronously, with the operator;
  - per-operator filter;
  - daily chain anchor;
  - retention per workspace.
- **Operator baseline:** tier 2/3 actions, exports and read volume per
  operator; out-of-pattern alert; `POST /authsec/admin/operators/:id/suspend`;
  rollback of an operator's decisions over a window.
- **Automation identities** (SOAR, an AI triage agent): a service principal
  with tier 1 only, a case per stop, and never a decider.

### W6. Gateway and joins (C3–C6, P15, P17)
- **Keys:**
  - provider keys move to AuthSec's vault;
  - the gateway fetches them with its `agw_` credential;
  - AuthSec issues per-agent gateway keys and stores only hashes;
  - a gateway key is accepted only from its workload identity.
- **Calls:**
  - a run id is carried across agent hops and logged;
  - the resolved model version from the provider's response goes into the
    decision log;
  - argument bounds are evaluated in the gateway;
  - holds become a decision (`ask`) with a named approver and an expiry;
  - the fail mode and cache TTL are set from AuthSec (tier 3).
- **Joins:**
  - store DNS lookup rows (`agent_dns_lookup`) and flow summaries
    (`agent_flow_summary`) for provider and egress hosts;
  - provider usage per minute;
  - a reconciliation job labels each key-minute observed (gateway), *bypass*
    (an estate workload with a connection or lookup) or *outside use* (none),
    each with its evidence;
  - new detections `USAGE-02` (outside use) and `USAGE-03` (bypass).

### W7. Inventory and lifecycle (P10–P12, P14, P16, C10, C12)
- **One agent id.** An `agent` table keyed by a stable id, with aliases into
  `iga_workload`, `discovered_agents`, `iga_agents` and Agent Kit
  `resource_servers` rows. Decisions move all of them together.
- **Endings.** Retired (by decision, sponsor or group), Merged (alias kept),
  Transferred (scope removed), Deleted at source (raises an ask), Not an agent
  (reason required on every source, not only AWS).
- **Instances.** `iga_agent_instances` gets digest or artifact hash, model and
  version, environment, deployer and spawned-by. Write it from projection and
  admission. A new instance from an unrecorded deployer raises an alert.
- **Purpose and risk class.** `agent_purpose_version` and `agent_risk_class`,
  each with an assessor and obligations.
- **Classification.** A resource-owner setter for crown jewel, data category and
  residency. Raising is tier 0; lowering is tier 3. Read Macie, Purview and tags.
- **Directory.** A `directory_person` table: manager, status, contractor, leave.
  When a person leaves, an ask is raised for every agent they decide for.
- **Hygiene detections:** stale agents (no call in 30 days on a source that sees
  use; `iga_agents.rollup_state 'stale'` is defined and never written);
  overdue keys (key dates are already collected,
  `internal/awsdiscovery/credential_report.go:69-72`).

### W8. Remediation (P5, C11)
- **Permission:** a remediation template per provider, separate from discovery
  and enforcement.
- **Writers:**
  - **Remove a grant:** detach or delete the customer's policy statement, after
    a collateral check. Today R1a only adds an AuthSec boundary.
  - **Rotate:** trigger the secret store's own rotation, never reading the value.
  - **Rotate an IAM key:** create, hand over through the store, deactivate the
    old key.
  - **Rotate a provider key:** a key the gateway holds is rotated centrally;
    where the provider's admin API cannot create keys, the create step is an
    ask.
  - **Retire:** keys inactive, identity blocked, gateway rule removed.
  - **Revert from snapshot:** needs W9.
- **Proof:** the change event, then a read showing the end state.
- **IaC:**
  - detect CloudFormation stack membership and Terraform tags;
  - a managed resource gets a pull request instead of a write;
  - the pull request is an ask to the code owners;
  - closed unmerged reopens the decision (today it becomes `failed`,
    `services/iga_gov_iac_transitions.go`).
- **Endpoints:**
  - `POST /api/iga/v1/remediations` (kind, target, case);
  - `GET /api/iga/v1/remediations/:id`;
  - `POST /api/iga/v1/remediations/:id/apply` (tier 4);
  - `GET /api/iga/v1/remediations/:id/proof`.

### W9. History and metrics (P9, §4)
- **Snapshots:** a daily snapshot job writing `iga_snapshot` (date, kind, stable
  id, hash, body) for inventory, policy text, reach, metric values and metric
  definitions. As-of reads take `?as_of=`.
- **SOC metrics** from case and alert timestamps, median and p90, under the
  definitions in the flows spec §4.3:
  - time to first action;
  - time to contain, counted only at a covering level;
  - unproven stops by age;
  - time to resolve;
  - outcome mix;
  - success after refusal.
- **Posture metrics** (§4.2) and the CISO seven (§4.4), each with its coverage
  printed beside it and its previous period under the same definition.
- **Endpoints:**
  - `GET /api/iga/v1/metrics/soc?period=`;
  - `GET /api/iga/v1/metrics/posture?as_of=`;
  - `GET /api/iga/v1/reports/ciso?month=`;
  - `GET /api/iga/v1/reports/population?from=&to=` (the auditor's whole
    population);
  - `GET /api/iga/v1/reports/audit?from=&to=&format=json|html` (one document
    for an auditor: evidence by SOC 2 and ISO 27001 control, access reviews,
    approvals, metrics and chain checks; counts only, and it never says a
    control is met; `window.to` is excluded, and a `to` date without a time
    includes that day);
  - `POST /api/iga/v1/exports` (beyond one case: tier 3).

## 7. New tables at a glance

| Table | Workstream | Purpose |
|---|---|---|
| `agent_evidence_event` | W1 | Every received event, redacted, retained by class |
| `agent_capability_state` | W1 | Each §7 capability per estate scope |
| `source_heartbeat` | W1 | Silence per source |
| `agent_containment_hold` | W2 | Cases holding a stop |
| `agent_case`, `agent_case_alert`, `agent_case_link`, `agent_case_note`, `agent_case_evidence` | W3 | Cases |
| `agent_ask`, `agent_ask_event`, `agent_ask_policy` | W4 | Asks |
| `pending_change` | W5 | Tier-3 requests awaiting a second person |
| `agent_detection_rule_version`, `agent_alert_suppression` | W5 | Rules and exceptions |
| `operator_baseline` | W5 | Operator governance |
| `agent_dns_lookup`, `agent_flow_summary`, `model_provider_usage_minute` | W6 | Joins |
| `agent`, `agent_alias`, `agent_purpose_version`, `agent_risk_class`, `directory_person` | W7 | One agent, lifecycle, people |
| `agent_remediation`, `agent_remediation_step` | W8 | Tier-4 changes and proof |
| `iga_snapshot` | W9 | As-of history |

## 8. Build order

Matches the prototype's order (`SPEC-secops-flows.md` §10):

| Step | Workstreams | Unblocks |
|---|---|---|
| 1 | W0 | Trust in what the console already says |
| 2 | W1 (store, capability state, heartbeat) | Freshness and coverage on every answer |
| 3 | W2 (proof states, refused-call verifier, holds) | Honest stop states |
| 4 | W3 then W4 | Cases, asks, escalation |
| 5 | W5 | Tiers, exceptions, operator governance |
| 6 | §2.1 decision, then W7's role assignments | Owned or team-addressed agents |
| 7 | W8 | Remediation |
| 8 | W9 | Reports and auditor population |
| 9 | W6, the rest of W2 and W7 | Bypass and outside use, chain and platform stops, instances |

Steps 1–4 match what the prototype already shows. With them done, a console
built on the real backend can run demo flows 1–4.

## 9. Not traced

- Live behaviour: nothing was run against AWS, Azure, Kubernetes, providers,
  Slack or a SIEM. Code marks the `bedrock-mantle` namespace, Lambda session
  names and STS brokering as unverified.
- The newer production heads (Agent Kit commits) and iga-agent 0.6.3, whose
  source is not in the local checkouts.
- The Bedrock `cloud_usage` writer in detail, retention of scan runs and
  lifecycle events, and whether the gateway forwards the canonical arguments
  it checked.
- Azure access-policy writers beyond the cited lines, and whether the
  Kubernetes quarantine is enforced by the cluster agent.
