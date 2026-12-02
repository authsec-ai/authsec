# PR #114: traced paths (SPEC-authsec-iga-backend §5.1.5, §5.2, §9)

The lines below are at branch `secops/next-pr114-fixes` after every next-PR merge (F1-F4, N1-N4 on `origin/authsec-staging` @ 01d8ab34, which includes PR #114 and PR #117). They were first written at N2's tip (e8028c06) and re-anchored to this tree on 2026-12-02. Each chain reads route → handler → parser → evidence writer → redact → hash → insert. These are traces read from the code. No chain has been run against real AWS.

## 1. The common tail: every producer reaches one writer

Every producer below hands its normalised `agentruntime.Event`s to `agentruntime.Dispatch`, marked with its delivery kind. From there the chain is the same for all of them:

| Step | Where |
|---|---|
| Sink registered at boot | `cmd/main.go:330` → `services/agent_evidence.go:131` `RegisterAgentEvidenceSink` → `agentruntime.RegisterSink` (`internal/agentruntime/parse.go:291`) |
| Fan-out | `internal/agentruntime/parse.go:333` `Dispatch` → each sink's `Process` |
| Writer | `services/agent_evidence.go:154` `AgentEvidenceSink.Process` (schema gate first; delivery read from ctx, `agentruntime.DeliveryFrom`) |
| Row per event | `services/agent_evidence.go:204` `evidenceRowOf` |
| Allowlist + redact | `services/agent_evidence.go:211` → `internal/agentruntime/record.go:109` `NewEvidenceRecord`: typed fields only. User agent, session name and source IP go through `RedactFree` (`redact.go:54`); ARNs through `RedactPrincipalARN` (`redact.go:137`); keys, event names and error codes through `RedactMarkers` (`redact.go:40`). Facts are allowlisted (`record.go:133-141`; each goes through L1's shared `RedactFact`, which uses `RedactFree` on free-text facts). No request/response blob and no error message. |
| Canonicalise | `services/agent_evidence.go:212` `rec.Canonical()` → `record.go:227` → `internal/agentruntime/canonical.go:34` `CanonicalJSON` (N2) |
| Hash (after redaction) | `services/agent_evidence.go:224` `RawHash: agentruntime.RawHash(body)`: sha256 over exactly the stored canonical bytes |
| Insert | `services/agent_evidence.go:187` (inside `tenancy.InWorkspace`) → `:285` `insertEvidenceRows`, `record_version` = `agentruntime.EvidenceRecordVersion` (3), `ON CONFLICT (workspace_id, provider, event_id) DO NOTHING` (`:310`) |
| Schema | migrations 170 (table), 270 (typed columns, indexes), 355 (record_version 3, N2). Gate: `services/agent_evidence.go:82-88` |
| Verify / export | `canonical.go:181` `RecordHashAlgorithm`, `:194` `VerifyRecordHashVersion`; case export `services/agent_runtime_cases.go` `Export` → `AgentCaseCanonicalJSON` (= `CanonicalJSON`). Each timeline entry carries `hash_algorithm` (`services/agent_case_investigate.go`, `agentCaseTimelineEntry`). |

The detection sink (`services/agent_runtime_alerts.go:559` `AgentAlertSink.Process`, registered at `services/agent_runtime_alert_delivery.go:150`) receives the same events from the same `Dispatch`.

## 2. Producers

### 2.1 Event stream (EventBridge API destination)
1. Route: `routes/routes.go:1521` `POST /authsec/ingest/aws/events`
2. Handler: `controllers/platform/agent_runtime_ingest_controller.go:69` `IngestAWSEvents` → `:106` `ctl.svc.Ingest`
3. Service: `services/agent_runtime_ingest.go:680` `Ingest`. The workspace and connector come from the event secret, never from the body.
4. GuardDuty findings split off at `:712` `classifyGuardDutyFinding` and go to `guardDutySink()` at `:852`, never to the evidence sink.
5. CloudTrail events: `:736` `classifyAgentEventRegion` → `:655` `agentruntime.ParseEventBridge` (`internal/agentruntime/parse.go:257`) → request facts `serviceFacts` (`parse.go:173`, `internal/agentruntime/parse_facts.go`)
6. Dispatch: `:867-868` `WithDelivery(DeliveryAWSStream)` → `s.dispatch` (= `agentruntime.Dispatch`) → §1

### 2.2 CloudTrail poll (during AWS scans)
1. No HTTP route: the AWS scan runs `services/cloud_aws_workload_scan.go:696` `scanCloudTrail`.
2. Read: `:730` and `:736` `trail.ReadWindow` (general and Bedrock passes) → `internal/awsdiscovery/cloudtrail_window.go:182` `ReadWindow` (`LookupEvents`)
3. Parse: `cloudtrail_window.go:308` `TrailRecordFrom` → `:320` `normaliseTrailEvent` → `:321` `agentruntime.ParseCloudTrailRecord` (`parse.go:95`)
4. Dispatch: `services/cloud_aws_workload_scan.go:850-852` `WithDelivery(DeliveryCloudTrailPoll)` → `agentruntime.Dispatch` → §1

### 2.3 Trail-bucket backfill
1. Route: `controllers/platform/agent_evidence_controller.go:93` `POST /api/iga/v1/agent-runtime/backfill` → `RequestBackfill` → `services/agent_trail_backfill.go:396` `Request` (queues it)
2. Worker: `agent_trail_backfill.go:655` → `:457` `RunDue` → `:486` `Run` → `:525` `execute`
3. Parse: `:247` `agentruntime.ParseCloudTrailRecord` (each record of the trail's S3 objects)
4. Dispatch: `:536-539` `WithDelivery(DeliveryTrailBackfill)` → `s.dispatch` (= `agentruntime.Dispatch`, `:378`) → §1

### 2.4 Azure collector
1. Route: `controllers/platform/agent_evidence_controller.go:113` `POST /authsec/ingest/azure/events`, mounted from `routes/iga_routes.go:157`. Workspace from the `azev_` secret.
2. Handler: `:571` `IngestAzureEvents` → `:602` `collectors.IngestAzure`
3. Service: `services/agent_ingest_collectors.go:313` `IngestAzure` → `:326` `agentruntime.ParseAzureRecord` (`internal/agentruntime/collectors.go:142`)
4. Dispatch: `:358` → `:367-368` `WithDelivery(DeliveryAzureDiag)` → `s.dispatch` (= `agentruntime.Dispatch`, `:98`) → §1

### 2.5 Kubernetes collector
1. Route: `controllers/platform/agent_evidence_controller.go:114` `POST /authsec/ingest/k8s/audit`. Workspace from the actuation credential or ingest token.
2. Handler: `:607` `IngestK8sAudit` → `:643` `collectors.IngestK8sAudit`
3. Service: `services/agent_ingest_collectors.go:458` `IngestK8sAudit` → `:471` `agentruntime.ParseK8sAuditEvent` (`collectors.go:389`)
4. Dispatch: `:486` → `:367-368` `WithDelivery(DeliveryK8sAudit)` → `agentruntime.Dispatch` → §1

## 3. Rules: producer, selector, consumer, coverage

The contract rows are in `internal/agentruntime/detect/telemetry.go` (line of each row below). Each row names its needs and its exact events (`Events`, N2).

Detection: `services/agent_runtime_alerts.go:752` `detect.EvaluateCtx` (`detect/detect.go:623`). The D rules are in `detect.go`; the R rules are the `ruleRun` methods in `detect/rules.go`. The coverage recorded when an alert opens is at `agent_runtime_alerts.go:795` `ruleCoverageTx`.

How coverage is worked out, in `services/agent_rule_coverage.go`:
- Needs: `ruleCoverageNeedsWith` `:214`
- How each connection is fed: `trailFeeds` `:189`. Forwarding is read from what was delivered, using `streamSelectionSQL` `:141` (DECISION N2-2).
- Exact events: `eventReaches` `:291` and `eventsCoverage` `:307`
- Combination: `ruleCoverageFrom` `:362`
- Read paths: `RuleCoverageList` `:476` (`GET /coverage/rules`) and `DetectionRulesCapabilities` `:495` (`/capabilities`)
- Trail and GuardDuty states: `services/secops_coverage.go:341` `trailNeed` and `:367` `guardDutyNeed`
- The unified read: `SourceCoverageReport` `:545`

The stream's selection is parsed from the embedded template: `internal/awsdiscovery/stream_selection.go:42` `StreamSelection` (`:120` `parseStreamSelection`) over `authsec-agent-event-stream.yaml` `AuthSecEventRule`.

| Rule | Producer (all §2.1 and §2.2 unless noted) | Exact events / selector (telemetry.go) | Consumer | Missing → state |
|---|---|---|---|---|
| D1, D2, D4, D6, D7, D8 | stream, poll | `:130`: kms Decrypt, GetSecretValue, ssm GetParameter*, CloudTrail, logs DeleteLogGroup, Bedrock, STS issuance, iam CreateAccessKey. All are in the selection. | `detect.go:682-744` | no trail → unavailable |
| D3 | stream, poll | `:141`: IAM, plus PassRole calls: Lambda (in the selection); EC2 RunInstances, RequestSpotInstances, AssociateIamInstanceProfile, ReplaceIamInstanceProfileAssociation; ECS; CloudFormation (not in the selection) | `detect.go:691`, `rules.go:591` `widenedD3`, `:630` `passedRoles`. The instance profile is resolved to its role from `cloud_identity.attrs.instance_profiles` (`services/agent_runtime_detect_context.go` `loadInstanceProfileRoles`). The facts are set in `parse_facts.go` (EC2 PassRole calls `EC2PassRoleCalls`). | not forwarded → degraded |
| D5 | stream, poll | `:145`: authorization refusals of any service | `detect.go:763` | selection only → degraded |
| R-REFUSED-SWEEP | stream, poll | `:149`: refusals of any service, plus read-only events (`body.read_only`) | `rules.go:695` | no read-only → degraded |
| R-LOG-SECRET-SEARCH | stream, poll | `:153`: logs FilterLogEvents, StartQuery, GetLogEvents, StartLiveTail (in the selection) | `rules.go:713` | not logged (30 d) → unavailable |
| R-SECRET-SWEEP | stream, poll | `:158`: ListSecrets, GetSecretValue, BatchGetSecretValue, DescribeParameters, GetParameter(s). Its own need is `secret_reads`, at `agent_rule_coverage.go:247`. | `rules.go:766` | not seen (30 d) → **unavailable** (N2-1) |
| R-COGNITO-CHAIN | stream, poll | `:163`: cognito-idp SignUp, cognito-identity GetId/GetCredentialsForIdentity; the follow-on calls (any service) | `rules.go:1244` | not logged → unavailable; follow-on calls not forwarded → degraded |
| R-ANON-S3, R-WRITE-DELETE | stream only (data events) | `:171`: S3 data events (GetObject in the selection; PutObject/DeleteObject as writes) | `rules.go:861`, `:880` | no S3 data event (7 d) → unavailable |
| R-RHYTHM, R-FAST-PIVOT, R-KEY-NEW-PLACE | stream, poll | `:174`: issuance calls; every call of the key or session | `rules.go:941`, `:982`, `:1056` | selection only → degraded |
| R-OFF-AWS-ROLE-CREDS | stream, poll, plus ip-ranges.json | `:178`: every call of EC2/ECS role sessions | `rules.go:1118` | ranges stale or selection only → degraded |
| R-XACCOUNT | stream, poll | `:182`: sts AssumeRole; sharing calls. Lambda, S3, KMS, Secrets Manager and IAM are in the selection. EC2, RDS, SNS, SQS, RAM, ECR and Backup are not. Plus every call. | `rules.go:1159` (`parse_facts.go` `sharingCalls`) | selection only → degraded, naming the services |
| R-MODEL-THEN-ACT | stream, poll | `:200`: Bedrock model calls; any permissions/credentials/delete action | `rules.go:1200` | no model events or selection only → degraded |
| R-INDICATOR | stream, poll | `:204`: every call | `rules.go:662` | stale list or selection only → degraded |
| R-GUARDDUTY | GuardDuty rule on the stream endpoint (§2.1 step 4) | `:208`: `aws.guardduty` / `GuardDuty Finding` | `services/agent_guardduty.go:171` `ProcessGuardDutyFindings`, installed by `services/secops_b3_wiring.go:50` | no finding (7 d) or stream off → unavailable |

Notes on the poll and the selection:
- The poll reads the account's CloudTrail event history (`LookupEvents`). That covers every management event, read-only ones included, and no data events. A connection read by a scan within 8 days therefore covers every event row above except S3 data events.
- The stream covers every management event only when ForwardAllManagementEvents is 'true'. On this base that is observed rather than read from the stack (DECISION N2-2). Otherwise the stream covers only the selection.
