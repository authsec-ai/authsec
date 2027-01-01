# AuthSec — Progress Log

Newest first. Each session records what was done, what was learned, and what's next.

---

## 2027-01-01 — Alerts on calls outside a declared policy

Branch `feat/declared-policy-alerts`, on `feat/alert-automation-azure-gcp`. Migration 584 (one table, one more value in two checks; expand only).

- The other rules compare an identity with its own past. Here a workspace says what one is for: `PUT /agent-runtime/declared-policies/:identity` with the operations it may perform, e.g. `s3:Get*`, `Microsoft.Storage/storageAccounts/*`, `storage.googleapis.com:storage.objects.*`.
- `R-OUTSIDE-POLICY` alerts when that identity succeeds in any other operation: high for a change, medium for a read. It works for AWS, Azure and Google Cloud, and needs no learning time.
- It only reports. Nothing is blocked and no permission changes.
- A first policy, and one that allows no more than the one in force, apply at once. One that allows more, and ending one, wait for a second person.
- Left out: refused calls, calls made before the policy was set, calls a cloud service made for the identity, AuthSec's own calls, and `sts:GetCallerIdentity`.
- Limits: a policy names operations, not resources. Only calls that reach the logs count; most reads of data don't unless the customer logs them. Azure sign-ins and Microsoft Graph requests are not judged.

## 2027-01-01 — Suppressing alerts of a known Azure or Google Cloud caller

Branch `feat/alert-automation-azure-gcp`, on `feat/gcp-audit-alerts`. Migration 583 (one column, one check, two unique indexes; expand only).

- A scoped suppression needed an AWS ARN, so a pipeline that assigns Azure or Google Cloud roles kept alerting. `principal_pattern` may now be `azure:<object id>`, `gcp:<address>` or `gcp:principal://<federated subject>`.
- It names one caller exactly, by the id the cloud states, never by a display name and never with `*`.
- `operation` narrows it to one operation, written as the log names it: `Microsoft.Authorization/roleAssignments/write`, `cloudresourcemanager.googleapis.com:SetIamPolicy`. D1-D4 and the other rules that record harm need one.
- The rest is as for AWS: a second person, 30 days at most for those rules, and the alerts are still stored and counted.
- A Google Cloud grant to everyone is never suppressed.
- An Azure or Google Cloud event no longer matches a scope written for an ARN.
- Limits: a method is matched whole, so two API versions of one need a suppression each. The automation declarations (`/automation-identities`) still know only AWS.

## 2027-01-01 — Google Cloud audit logs and their alerts

Branch `feat/gcp-audit-alerts`, on `feat/azure-behaviour-alerts`. Migrations 581 (wider checks, one column; expand only) and 582 (validates the evidence table's checks).

- `POST /authsec/ingest/gcp/events/<connector>` takes Cloud Audit Logs from a Pub/Sub push subscription. Pub/Sub can't send AuthSec's secret header, so a request is accepted only with a Google-signed token for the service account set on the connector and for the connector's own audience. Nothing secret is stored.
- Set, read and revoke it at `/agent-runtime/gcp/connectors/:id/ingest`.
- A message that can never be accepted is answered 202 and counted as rejected: any other answer makes Pub/Sub send it again for days.
- Alerts (`detect/gcp.go`): D2, D3 and D4 on the activity log, D5 on refusals, R-UNUSUAL-ACTION, R-SLOW-SPREAD, and R-KEY-NEW-PLACE and R-DORMANT-KEY on service account keys.
- Google's logs name no token, so R-SESSION-TWO-PLACES has nothing to compare. R-KEY-NEW-PLACE covers a stolen key instead.
- R-DORMANT-KEY needs the project's Data Access logs, which are off by default. R-UNUSUAL-ACTION needs them for Vertex AI: a model call there is what makes a service account an AI workload.
- A service account is matched to the inventory by its email. People and outside identities are alerted under theirs.
- Limits: reading a secret raises nothing. An audit-logging setting changed inside an IAM policy is reported only as an access change. Rule coverage and suppression still know only AWS. An organization's or folder's connector takes any project its sink sends.
- Built from Google's documented formats. Not tried against a live project.

## 2027-01-01 — Azure alerts on behaviour

Branch `feat/azure-behaviour-alerts`, on `feat/azure-alert-rules`. No migration.

- Four rules that read only CloudTrail now read Azure too: R-UNUSUAL-ACTION and R-SLOW-SPREAD from the activity log, R-DORMANT-KEY from `ServicePrincipalSignInLogs`, R-SESSION-TWO-PLACES from `MicrosoftGraphActivityLogs` (`detect/azure_behaviour.go`, `services/agent_slow_spread_azure.go`).
- A log the customer doesn't send leaves its rule silent. R-DORMANT-KEY and R-SLOW-SPREAD also stay silent when the log had a gap, so missing records are not taken for silence.
- R-UNUSUAL-ACTION learns for a week per subscription, so one connected later doesn't look new.
- Alerts on Azure identities now say when the identity is an agent: declared by Entra, Foundry, Copilot Studio or the agent registry, or registered by a person. One AuthSec only inferred is a suggested agent.
- The Graph log's request URL is never read or stored. The user agent of Azure sign-ins and Graph calls now is.
- Left out: people (token and slow-spread rules), Microsoft's own apps (all but R-UNUSUAL-ACTION), AuthSec's own app.
- Limits: the activity log has no reads, so neither do its rules. A token used outside Graph is not compared. Rule coverage still describes AWS logs only. Suppression still needs an AWS ARN.
- Microsoft documents these logs' columns, not the JSON an event hub delivers; the field names follow the columns. Not tried against a live tenant.

## 2026-12-31 — Azure changes raise alerts

Branch `feat/azure-alert-rules`, on `feat/history-slow-spread`. No migration.

- The Azure collector's events raise D2 (credentials), D3 (access) and D4 (logging), not only D5 (refusals). `detect/azure.go` lists the operations: activity log (role assignments and definitions, elevated access, federated credentials, diagnostic settings, Log Analytics workspaces, flow logs) and Entra audit log (directory roles, app permissions and credentials, consent, owners, domain federation, Conditional Access changes).
- Only an operation whose record says it succeeded counts: an activity-log operation is logged as Start and Accept first. An Entra failure stated only in `properties.result` is now recorded as a failure.
- An Azure caller is matched to the inventory by its directory object id. One the inventory doesn't hold is alerted under that id, not its sign-in name.
- Lowered, never hidden: a role assignment made with the app AuthSec is connected with (low), and a role added under Privileged Identity Management's name (medium; the record proves only the display name).
- Not read: which role, permission or target. A role assignment is therefore medium whatever the role, and changes to a diagnostic setting (not its deletion) raise nothing. A federated credential on an app registration may be logged only as "Update application", which raises nothing.
- Open: D2, D3 and D4 alerts on Azure callers cannot be suppressed or declared as automation. Both need an AWS ARN (DECISION L2-1, and a database check); an Azure form is a decision of its own.
- An unresolved Azure caller's subject id changes once, from sign-in name to object id: a D5 alert already open under the old one is not extended.
- Built from Microsoft's documented record formats. Not tried against a live tenant.

## 2026-12-31 — Console sign-in with Google and Microsoft (AS-514..AS-518)

Branch `feat/console-sso` from `authsec-staging` `4fc1098c`. Migration 573 (two nullable columns; expand only).

- Providers come from the environment at boot (`CONSOLE_SSO_GOOGLE_CLIENT_ID`, `CONSOLE_SSO_MICROSOFT_CLIENT_ID` + the client secrets); unset changes nothing.
- The console's providers prove the person with a verified id_token alone (AS-514). Microsoft is keyed on tenant + object id; its email counts only with `xms_edov`.
- No workspace named: eligible console operators only, linked identity first, then the verified email (AS-516). The link waits on the login ticket and is written when the session is issued after MFA.
- A provider ticket verifies an existing second factor and never enrols one (AS-517); an administrator without one is told to sign in with the password once.
- The service keeps no request state; a console sign-in returns to `<IGA_UI_ORIGIN>/sign-in/callback`, and the exchange sends the same redirect_uri (AS-515).
- Password sign-in, invitations and MFA enrolment on password and invitation tickets are unchanged.
- Open: workspace-owned providers still read unverified claims (AS-518). Not tried against real Google or Microsoft.

## 2026-12-30 — Events a scan could not finish, and fixes that stop holding (AS-482, AS-207)

Branch `fix/iga-poll-redelivery-and-fix-proof` from `authsec-staging` `81e720ef`. Migration 572 (one table, two columns, two wider checks; expand only).

- The CloudTrail poll has a ledger like the stream's (AS-482): an event a consumer failed on is offered again until every consumer took it. An alert found this way is raised late, never twice: every consumer drops an event it has already handled. Older than seven days, an event is decided but raises no alert, as before.
- A backfill reads its log files again instead: they hold data events, and events older than CloudTrail's own 90 days.
- A verified fix that a check disproves is `proof_failed` until a check proves it again (AS-207). It is found when someone checks the fix or opens its proof, and for seven days after by the sweep. Nothing checks every verified fix on a schedule; the account scan is what finds the resource exposed again.
- AuthSec still never repeats a fix or reopens its approval by itself.
- Open: Cognito's refusal code for a SignUp on an admin-only pool is still taken from its documentation, not seen on AWS.

## 2026-12-30 — From a finding to its fix and back (AS-508..AS-512)

Branch `fix/iga-finding-to-fix` from `authsec-staging` `6ef12c10`. Migration 571 (two tables, one column; expand only).

- A finding's resource is read again by itself after its fix (AS-508, `services/exposure_reassess.go`). It starts when AWS shows the settings, not when the fix is verified: CloudTrail's record takes minutes, and for Cognito sign-up it may never come. The queue is the table, so a restart loses none; the exposure sweep runs what is left.
- Two writers of one reading: the inventory keeps the newer (`last_seen_at`), and evaluations of a workspace run one at a time.
- Every check of a fix is kept (AS-509). The proof of the first verification is still never overwritten.
- One stage and one queue for a finding and its fix (AS-510, `resolveExposure`). `GET /exposures/:id/history` is built from the records, never from times that happen to match.
- `GET /exposures/:id/incidents` (AS-511) and the public statements of a bucket policy (AS-512).
- Not built: an owner per finding (ownership is off by decision, 2026-10-13), and a fix for a searched log group (AuthSec never reads or deletes log content).
- #198 merged but its pipeline stopped at the tenant-scoping check: the new files weren't in `scripts/tenant-rls-files.txt`, and the check read only files git tracks, so it had passed before the commit. They are listed now, and the check counts untracked files too.

## 2026-12-29 — What the end-to-end review had left open (AS-497..AS-505)

Branch `fix/iga-remaining-limits` from `authsec-staging` `3f097bfa`. No migration, nothing removed from an answer.

- `GET /agent-runtime/cases?order=consequence` (AS-497): the evidence is ranked over every matching case, not over the page. `cited_answers` counts how the cited calls were answered; `no_record` and `not_cited` mean not known, never failed.
- `GET /agent-runtime/siem-endpoints/:id/deliveries` and `deliveries` on the list (AS-498, `services/agent_alert_siem_history.go`).
- `runs` on `GET /coverage/rules` (AS-499, `services/agent_rule_runs.go`). Rules have no schedule: a rule's last run is the newest call of its kind that was processed. Read over 400,000 calls it takes about 0.13 s.
- `deletion` on a retired identity (AS-501, `services/agent_identity_deleted.go`), only from the matching CloudTrail record.
- A boundary's own Deny counts in reach (AS-500); affected workloads for Azure and Kubernetes policies (AS-502); a published indicator stops at its age (AS-503).
- The IGA console's reads have their own request budget per address (AS-505, `middlewares/mennanov_ratelimit.go`): the general one, 100 a minute, was spent by opening about 15 pages.
- Found and left open: AS-504, the 1,000-resource cap of reach is applied before the sort.

## 2026-12-29 — End-to-end review: what was compared, verified and approved (AS-486..AS-489)

Branch `fix/iga-end-to-end` from `authsec-staging` `6a3db8aa`. No migration. No production data was read and nothing was changed in AWS.

- `GET /identities/:id/permission-check` (AS-486, `internal/igaread/permission_check.go`, feature `permission_check`): one action on one exact resource against every statement the identity holds.
- `after_fix` on `GET /exposures/:id` (AS-487, `services/exposure_after_fix.go`). The scan stamps the time it started and a failed read never advances `last_seen_at`, so a `last_seen_at` after `proven_at` is a real later read: the setting changed after the verification. Who changed it is only what CloudTrail recorded.
- `GET /agent-runtime/cases/:id/setup-comparison`, and comparison states and totals on `setup_refusals` (AS-488). CloudTrail names EC2 and Application Auto Scaling the same: an operation both have is `service_ambiguous`.
- `fix` and `exposure` on audit events (AS-489, `services/audit_governance_subject.go`).
- Two administrators deciding one request at once: exactly one decision stands and AWS is written at most once (`TestRemediationOneRequestTwoAdmins`; no code change was needed).

## 2026-12-28 — AS-481: why a bucket or key policy is not known (B2)

Branch `feat/b2-coverage-gaps` from `authsec-staging` `6bf00c49` (after PR #187). Migration 570. AS-476..480 are left for the parallel B1 work.

- Gap inventory first: `docs/b2-coverage-gap-inventory.md`. Only the graph scan's bucket and key policy reads lacked a per-object record. Identity policies, SSM parameters and the governance pipeline get their cause from data already stored.
- Migration 570 `cloud_resource_policy_read`: one row per scan run and object. It holds the outcome, the cause, the call, AWS's code, the denying policy type and the remedy. RLS, purge rule, B9 classification and bootstrap block are included.
- The collector now tells three answers apart: no such bucket or key, no policy, and no client.
- Reads:
  - `GET /resources/:id` gains `resource_policy_coverage`.
  - `meta.coverage` notes and `GET /coverage` surfaces gain `cause` and `remedy`.
  - The account's `resource_policies` note leaves a bucket whose own read was answered.
- Parity: a fresh database (208 migrations applied) matches a 558 database upgraded by this build (1 applied).
- Tests:
  - Integration: `TestB2PolicyCoverageEveryOutcome`, `TestB2DeniedThenGrantedClearsTheWarning`, `TestB2WorkloadDeniedIsNotCollectorDenied`, `TestB2PolicyCoverageTwoTenants`.
  - Unit: `TestSurfaceCause`, `TestPolicyReadFailed*`, `TestResourcePolicyAnswers`.
  - The existing rdetail, contract, coverage, S3b, purge, B9 and RLS suites pass.

## 2026-12-28 — AS-485: which policies could affect this resource (B1)

Branch `feat/b1-resource-reach` from `authsec-staging` `6bf00c49`. No migration.

- `GET /api/iga/v1/resources/:id/policies` (`iga:read`): the statements that name the resource directly, through a pattern (`*`, `?`) or through a policy variable (`${...}` read as `*`), at one published revision, with their holders. `/capabilities` `features.resource_policies`.
- Each statement: `category` allow / deny / exclusion (a NotResource that matches the resource is an exclusion whatever the effect, never a deny), `basis`, `action_scope` (reach's `reachApplicable`), every matching expression in `matches` (the implicit `*` of a NotResource statement marked), `exclusions` (NotResource entries, NotAction), `conditions` (verbatim, `evaluated: false`), `freshness`, `applies_to: holders_only`, holders (capped at 25, `holders_total`, groups not expanded) and `limitations`.
- `summary` keeps statement totals (by category and basis, distinct statements), match totals and holder totals apart; a statement that names the resource only by a pattern and none of whose actions apply to its service is left out and counted in `not_applicable`.
- Bounded: 5,000 pattern references, 20,000 (statement, target) rows; past either, `truncated.bound_by` and lower-bound totals. Paged by statement (deny, allow, exclusion; exact before pattern; policy; index) with cursors bound to the workspace, revision, resource and filters. `category` filter, `include_ended` (retired statements, ended assignments).
- `/resources/:id/access` and its exact counts are unchanged.
- Matching reuses `awsactions.MatchARN` and reach's `reachApplicable`. EXPLAIN ANALYZE under RLS on 5,000 statements (500 wildcard, 23 pattern references, 16,900 grants, 840 assignments, 1,373 references), shared laptop: an exact bucket /policies 76 ms p50 (SQL 42 ms) against /access 34 ms (SQL 8 ms); "*" /policies 59 ms (SQL 20 ms) against /access 125 ms (SQL 84 ms). Heaviest statements: the pattern scan of iga_resources (no index on kind; about 6-9 ms here, linear in references), the statement read and one-pass holder counts (no index on iga_policy_assignment.policy_id).
- Tests: `TestB1ResourcePoliciesMatching`, `TestB1ResourcePoliciesForwardReversePairing`, `TestB1ResourcePoliciesRetiredStaleAndMissingData`, `TestB1ResourcePoliciesTwoWorkspaces`; contract cases for the route.
- Next: the console's resource page can read it (`src/entities/inventory/api.ts`); pattern-to-pattern overlap for pattern anchors is not computed.

## 2026-12-28 — B3: evidence vs tracking decisions, model errors vs throttles (AS-479..AS-483)

Branch `feat/b3-reconcile` from `authsec-staging` `6bf00c49`. No migration. No production access: code investigation, local tests, and read-only queries for an operator.

- **Traced every denominator.**
  - The gaps report counts evidence received in `[from, to)` (30 days by default, 90 at most), every provider, and leaves out purged connectors.
  - Decisions are keyed by event, policy version and revision, so a row count is not an event count. GuardDuty decisions have no evidence row by design.
  - `cloud_usage` counts model calls from the CloudTrail poll only, attributed identities only. Throttled is a subset of errors. Errors are throttled, plus other codes, plus `errors_unsplit` from before 01a1df86.
- **Fourteen mechanisms, each classified** (`docs/b3-reconciliation.md` §2).
  - AS-427 losses from before 556 are missing and irrecoverable.
  - A write failure after 556 is pending or failed, and recovered automatically.
  - Losing the capture and the write together is missing.
  - A poll or backfill delivery whose alert-sink pass fails is never offered again (AS-482). Detection does not run on it either.
  - Poll plus stream with the same event id does not diverge.
- **Fixed AS-479.** Azure and Kubernetes events were decided under provider `aws`.
  - `trackingBatch.add` and `trackingOrphans` now take AWS events only. Live alerting is unchanged, and old rows are left as they are.
- **Operator queries.** `docs/b3-reconciliation-queries.sql` holds read-only blocks 0 to 8: denominators, classes by day, the reverse direction, redacted examples, incident #74, the post-fix interval, and model errors by code.
  - Validated on a seeded scratch database, with every class represented.
- **Tests.** Integration on the scratch database `b3rc__work` (`127.0.0.1:55250`):
  - `TestB3OneEventByStreamAndPollIsOneRowAndOneDecision`
  - `TestB3InterruptedWriteRedeliveredByThePollIsRecovered`
  - `TestB3AlertSinkFailureOnThePollLeavesEvidenceWithoutDecision`
  - `TestB3LateArrivalAndCaptureLoss`
  - `TestB3NonAWSEventsGetNoAWSDecision`, which failed before the fix.
  - Unit: `TestB3DayErrorsAreThrottlesPlusOtherCodesPlusUnsplit`.
  - The existing recovery, gap, tracking, alert and ingest integration tests pass.
- **Checks.** `go build ./...` and `go vet ./services/ ./tests/integration/` are clean. The tenant ratchet reads 72 (baseline 72).
- **Next.**
  1. An operator runs the queries (`docs/b3-reconciliation.md` §8).
  2. If the post-fix interval reconciles, close B3.
  3. Otherwise follow the decision tree in §5: the poll dispatch ledger for AS-482, the late-live mark for AS-483.

---

## 2026-12-27 — AS-465: the audit log by who acted

Branch `feat/audit-kinds` from `authsec-staging` `0e1cbec1`. No migration.

- `GET /api/iga/v1/audit/events?kind=people|sign_ins|automated`. Every record is exactly one kind; without `kind` all are listed, as before.
- A sign-in is told by its record class or its resource, so a refused one with no user is never counted as a job.
- Test: `TestAuditEventsByKind` (integration).

---

## 2026-12-27 — AS-464: the identity list says what waits on each identity

Branch `feat/identity-attention` from `authsec-staging` `77a4a0a4`. No migration.

- `GET /api/iga/v1/identities` rows carry `attention`: the inventory `identity_id`, its open alerts (count and highest severity) and its open findings, by the detail's own rules. `null` when it could not be read, never 0.
- `attention=open` lists only those, and `facets=attention` counts them.
- `sort=origin` puts the customer's own identities first, then those with AuthSec's setup tag, then AWS's service-linked ones. The default order stays `name`.
- Never sorted by live counts: a row would move between pages while they are read.
- Test: `TestIdentityListSaysWhatWaits` (integration).

---

## 2026-12-26 — AS-423, AS-425, AS-426: a policy names who made it and says what is happening to it

Branch `fix/policy-record-names` from `authsec-staging` `9eab0c43`. No migration.

- An access policy and its versions name their author by email when the account has no name, and after the author has left (`PeopleNamed`, display only; it never says who may act). Sign-up stored a single space for an account without a name; it now trims it.
- Audit records of a policy change carry the policy's name, a deleted one's too.
- A deployment says why it waits or is retried (`state_reason`, sent only when there is a reason) and what its removal left behind (`left`, always sent, empty for nothing).
- An AWS policy whose tags no longer mark it as AuthSec's is not detached. Its row says `still_attached`, and its history says the removal failed, not that it was removed.
- Editing a Kubernetes block no longer puts the ServiceAccount back in between: the old version hands what it took out to the new one.
- Once its window has ended, a policy that failed on one role reads `ending` while it comes off the others.
- A failed apply reads `failed` while AuthSec undoes it, unless its window has passed, and keeps why it failed however often the undo is retried. That is AWS only: on Azure a retry's error still replaces the cause.
- `finish` in `services/iga_gov_r2_grants.go` is shared: a finished temporary grant or session revocation no longer keeps a drift code from its life either. The change stays in its history as an event.
- Found by saving, confirming and ending a real policy from the console. AS-424 (open) is a separate gap: a workspace creator without a membership row.
- Tests: `TestAccessPolicyNamesItsAuthor`, `TestAccessPolicyFailedApplyKeepsItsCause`, `TestAccessPolicySaysWhatIsLeft`, `TestAccessPolicyEndedAt`, `TestAccessPolicyScheduledOnceInPlace`, `TestAccessPolicyK8sSaysWhatHappened`, `TestAccessPolicyK8sEditKeepsItOut` (integration), `TestAccessEnded`, `TestAccessWindowEndsBeforeAFailureIsResolved` (unit).

---

## 2026-12-25 — AS-422: activity without AuthSec's routine calls

Branch `fix/activity-own-traffic` from `authsec-staging` `de7085c0`. No migration.

- `GET /agent-runtime/tracking/events?exclude_self=true` leaves out AuthSec's routine calls: its scans, its principal opening its own roles, and event delivery. `meta.exclude_self` says it was applied. A page may hold fewer rows than `limit`.
- It is narrower than `/tracking/self-traffic` on purpose. Any other call by AuthSec's roles (a change, a read AuthSec doesn't make, a log search, a call that hands out credentials), what a stack does, and calls an alert cites are always listed. `routineReads` is an exact list by service and name: a new read in the code goes there too, or it is simply listed.
- Evidence records keep `principal_id`, the unique id of a caller in another account. With it, AuthSec's principal opening its own roles is recognised (`authsec_role_assume`); records written before have no id and stay independent.
- Tests: `TestC5ActivityWithoutAuthSecsRoutineCalls` (integration) covers 20 calls, among them a write by the read-only role, reads AuthSec never makes, a call that hands out credentials, a lookalike and a federated user who chose the role's ARN as a name.

---

## 2026-12-25 — AS-421: activity names a decrypt's key and an outside caller's account

Branch `fix/activity-names-keys` from `authsec-staging` `c8453624`. No migration.

- Items of `GET /agent-runtime/tracking/events`, `/explain` and `/tracking/replay` carry `resources`: the ARNs AWS listed on the call. A `kms:Decrypt` names its key only there.
- They also carry `principal.account_id`, the caller's own account: all AWS says of a caller in another account, and "anonymous" for one that wasn't signed in.
- As with `facts`, `target`, sensitivity and the candidate never read them.
- Tests: `TestC5ActivityNamesTheRequestAndTheService` also posts a decrypt and a call from another account (integration).

---

## 2026-12-25 — AS-420: activity names what the request named

Branch `fix/activity-names-targets` from `authsec-staging` `7f35f709`. No migration.

- Items of `GET /agent-runtime/tracking/events`, `/explain` and `/tracking/replay` carry `facts` (the names the request carried, as the evidence record keeps them) and `principal.invoked_by` (the AWS service that made the call).
- A name in `facts` is what the caller wrote, not a resolved resource: `target`, sensitivity and the candidate never read it.
- Tests: `TestC5ActivityNamesTheRequestAndTheService` (integration) posts CloudTrail records to the stream and reads them back.

---

## 2026-12-25 — AS-419: an incident's evidence in one read

Branch `fix/incident-evidence-whole` from `authsec-staging` `54d90af9`. No migration.

- `GET /agent-runtime/cases/:id/timeline?scope=evidence` answers only the calls the case's alerts cite and the ones a person pinned: every one, oldest first, with the timeline's cursor and limits. Without `scope` nothing changes.
- Why: AS-418 made an incident follow every session its evidence names. Those sessions' other calls then filled the timeline's first page, and a reader counting evidence there counted too few.
- The console asks for `scope=evidence` and still filters on `alert_ids`, so it works with a backend that ignores it.
- Tests: `TestC5CaseFollowsEveryCitedKey` compares the pages with the calls stored on the alert (integration).

---

## 2026-12-25 — AS-418: an incident follows every session its evidence names

Branch `fix/incident-sentences` from `authsec-staging` `2dd78fe6`. No migration.

- An alert records one access key, but a rule can cite an identity's calls across its sessions. The incident followed only the recorded key, so its later activity could read as none while the other sessions went on. `readAgentCaseAttribution` adds the keys of the cited calls that the alert's own identity made.
- Four more sentences the console shows say "incident" instead of "case".
- Tests: `TestC5CaseFollowsEveryCitedKey` (integration). `TestAgentGatewayHintsRatesAndRetention` failed at random: `FlushDecisions` starts a purge in the background, which could remove the old row before the test's own purge counted it. It now checks which rows are left.

---

## 2026-12-24 — AS-414..417: what an incident says before anyone contains it

Branch `fix/containment-permission-truth` from `authsec-staging`. No migration.

- `GET /agent-runtime/{cases,alerts}/:id/stop-scopes`: each option carries `missing_permission` for the caller (AS-414). It is what the stop itself would refuse; it grants nothing.
- `GET /cases` and `GET /cases/:id`: `secrets_read` names the secrets the cited calls read (AS-415). Alert titles, exports and notifications still never name one.
- Titles: a Bedrock model or inference profile keeps its whole id, and a workload that went around the model gateway is named (AS-416). Stored titles stay as they were.
- `summary.likely_harmless`: AuthSec's principal opening its own recorded roles, and CloudFormation using a role AuthSec's own stack created (AS-417). Both need every cited call's record to say so. No alert is suppressed.
- Sentences the console shows say "incident", as the console does. Routes, fields, codes and event names are unchanged.
- Tests: `TestC7StopScopesSayWhichPermissionIsMissing`, `TestC5CaseCorrelationTimelineExportThroughTheStream` and `TestW6UsageReconciliationLabelsAndAlerts` extended (integration); `TestCaseSaysWhenAuthSecOpenedItsOwnRole`, `TestCaseSaysWhenAuthSecsStackMadeTheCalls`, `TestShortNameKeepsAModelsVersion` (unit).
- The console reads all of this when present and keeps working without it, so either can be released first.

---

## 2026-12-24 — AS-405..409: honest stop proof for data-plane agents, data-event refusals, held stops on close

Branch `fix/stop-proof-dataplane` from `review/tracking-round4` `52b9ac9f` (Agent X). No migration.

- Live: an older-sessions stop on a Lambda agent's role was applied and confirmed in AWS and AWS refused the agent naming the stop's policy, but the refused call was a DynamoDB GetItem (a data event), the agent crashed before any management call, and the stop stayed "Applied, not verified" until its window ended, then "Inconclusive".
- The C7 rule is unchanged (a refusal from the scope, after the cutoff, of an action that succeeded before, naming the stop's own policy). New: past the cutoff, once events after it were received, an identity or sessions_before stop whose scope last performed no action successfully before the stop is `cannot_verify` with `reason_code` `scope_activity_not_observable`, the actions and what would make it verifiable (`internal/agentcontain/observability.go`, `containScopeObservabilityTx`, the job's `observabilityVerdict`). An observable scope is recorded once (`scope_observability.observable`) and keeps the old path. A later qualifying refusal still proves the stop.
- API for the console: `stop_state.summary` ("Applied and confirmed in AWS. No refusal observable for this scope. Not proven by activity."), `stop_state.effect.confirmed_in_aws`/`confirmed_at`, `stop_state.proof.proof_state`/`reason_code`/`observability`, `scope.reason_code`; `containment.unverifiable` events carry `reason_code`. The scope result stays `inconclusive` (the overview already counts `cannot_verify` as inconclusive).
- Data events: the parser and `ScopedProof` already keep and accept data events; tests now pin that a DynamoDB GetItem data-event refusal naming the policy proves a stop and one not naming it does not.
- Case close: `POST /cases/:id/close` answers `held_stops` and the export bundle carries `held_stops` (each with its `release` step, `release_hold` or `release_stop`); closing still releases nothing (L4-3).
- Tests: `TestScopedProofDataEventRefusal`, `TestJudgeScopeObservability`, `TestAS405StopSummaryKeepsEffectAndProofApart`, `TestAS407HeldStopsNameTheReleaseStep` (unit), `TestC7DataEventRefusalNamingThePolicyProvesTheStop`, `TestC7ScopeWithoutObservableActivityCannotVerify` (integration), `TestL4CaseCloseBlocksOnPendingApprovalsAndFixes` extended (held stop in the close answer and the export).
- Not done: model, chain and source_identity levels are not judged (AS-408); S3 data-event refusals may not name the policy (AS-409, unverified).
## 2026-12-24 — AS-395: a call's explanation claims only what was read

Branch `fix/call-panel-truth` from `authsec-staging`. No migration.

- `coverage` of `GET /agent-runtime/tracking/{replay,events/:event_ref/explain}` and of the case timeline's `tracking` block: a region with an unfinished CloudTrail read (`not_polled`, `read_failed`, `not_read_yet`, `window_start_not_read`, `partial_read`) is `gap` even when events arrived from it. It read `receiving`, so the explanation said "Every monitored region was read for the whole window" beside a recorded gap. A silent or never-seen stream alone is noted in `gaps` and is not a `gap` when CloudTrail was read to the end (`trackingRegionState`).
- `GET /cases/:id/suggestions` and the case's `suggestions`: `reason` is built from the stored indicators on every read, so suggestions stored earlier read in today's words. It no longer says "this case": one suggestion is read on both incidents.
- When only AuthSec's guess exists for a target's sensitivity, the explanation says so ("Going by its service, AuthSec guesses low"); `valid_at_event` stays `unknown`.
- Tests: `TestTrackingRegionState`, `TestTrackingSensitivityGuess`, `TestAgentCaseSuggestionReason`, `TestN3*` (stored text).
- Release before the console that shows a gap from `state` alone.

---

## 2026-12-24 — AS-373: a case's timeline shows every call its alerts cite

Branch `fix/case-timeline-cited-calls` from `authsec-staging`. No migration.

- D5 cites denials from every session of the role; the case timeline selected only the alerts' own keys and sessions, so a "10 denied calls" case showed 1 cited call.
- `agentCaseScope` now reads the citations once (`agentCaseCitations`) and `agentCaseScopeWhere` ORs `event_id = ANY(cited) AND connector_id = ANY(alerts' connectors)` beside the pinned calls (at most 500 ids; DECISION C5-6a). The window widens to the cited refs' times. A case whose alerts name no credential but cite calls shows them (no `reason`). The case's keys and sessions are unchanged, so correlation, impact activity and replay are too (they keep the credential reason, `credReason`). Reach reads the cited records' principals as well.
- Tests: `TestAgentCaseScopeWhereAlwaysSelectsCitedCalls` (unit, ran), `TestCaseTimelineHoldsEveryCitedCall` (DB, skips without `IGA_TEST_DSN`).
## 2026-12-24 — One alert per workload pattern (AS-390..AS-394)

Branch `feat/incident-workload-grouping` from `authsec-staging` `9039e8ee`. Migration 555.

- The flood: a lab with 6 Lambda agents on 15-minute schedules made 30 incidents in about 40 minutes. Every run's execution session is a new credential, so every run's secret read (D1) opened an alert (C5-1) and a case (strong-only joining).
- Now a recognised workload execution session extends the open alert of the same workspace, connector, identity, detection, workload, call and target inside the alert's dedupe window (`services/agent_alert_workload_grouping.go`, called from `upsertAgentAlert`). The alert's `event_count`, `last_seen` and `grouped_runs` grow, the run's key goes into `access_key_ids` (the newest 50 on a grouped alert), and no new case opens.
- Recognised means: the identity has exactly one workload (`Subject.WorkloadIDs`, not `Subject.SharedRole`), its `cloud_workload` row (a Lambda function or an ECS task definition) runs as that identity in the connector, and the event is an assumed-role session of that role named after the function (Lambda) or a 32-hex task id (ECS), not placed outside AWS by the address ranges.
- Only rules that are one call on one object group (D1, D2, D3, D4, D7), and only with a known target; a run reading two secrets has two alerts. Behavioural rules, IAM users, people, console/CLI sessions, other roles and shared roles stay per credential (C5). Historical alerts, suppressions (same class only), the daily cap and declared automations are unchanged; a resolved alert is never extended.
- Migration 555: `agent_alert.grouped_by` ('' | 'workload_pattern'), `grouped_workload_id`, `group_key`, `grouped_runs`, a CHECK and a partial index; in `001_bootstrap.sql`. The alert schema gate needs 555.
- Console: alert reads carry `grouped_by`, `grouped_workload_id`, `grouped_runs` (AS-394, UI open).
- Tests: `TestAS390*` (integration: five runs -> one alert and one case; shared role; two secrets; IAM user and console session; workspace isolation; a resolved alert is not extended) and `TestAgentAlertWorkload*` (unit). C4, C5, L2, N1, F2 and AgentRuntimeAlert suites pass. `TestAgentLiveDiscovery` fails the same way on `9039e8ee` (an R-MODEL-THEN-ACT alert beside the D1 it expects); not caused by this change.
- Not done: a grouped alert open for days keeps only its newest 50 keys in `access_key_ids` (AS-393).

---

## 2026-12-24 — A case from a recorded call no alert cites

Branch `feat/case-from-call` from `authsec-staging`. No migration.

- `POST /api/iga/v1/agent-runtime/cases` takes `event_ref` (an `agent_evidence_event` id) instead of `alert_ids`, with an optional `title`, `severity` (default medium) and opening `note` (`services/agent_case_from_call.go`). The call is pinned as the person's evidence (`agent_case_evidence` with no `alert_id`) in the case's own transaction. No alert is made.
- `GET /cases/:id/timeline` marks that call `pinned: true`.
- Refusals: another workspace's or an unknown call 404; an alert cites it 409 `call_has_alert` (`alert_id`, and `case_id`/`case_number` when that alert is in a case); an open case holds it 409 `call_in_open_case`.
- The case's attribution, timeline scope, activity, stop scopes, next steps and replay read the pinned call's key, session and inventory identity as they read an alert's. An identity the inventory does not hold stays `unresolved`.
- The pinned call's caller is a subject of the case like an alert's (`IsCaseSubject`), `GET /cases?agent=`, the agent inventory's open cases and the call's own explanation find the case, and an ask about it goes to the caller's agent's responder group. An ask now also finds the agent of an alert whose workloads are inventory rows (`cloud_workload`), through the graph's row for them.
- A call has one open case. An alert that turns out to cite it joins that case (`strong`, `matched` `call:<event id>`); reopening a closed case whose call another open case holds is 409 `call_in_open_case`.
- `confidence` is `operator` for a case a person opened without an alert. `severity` and `note` with `alert_ids` are 400, not dropped.
- `GET /{alerts,cases}/:id/stop-scopes` `unresolved[].alert_id` is null, with `event_ref`, for a caller only a pinned call names.
- Removing an integration closes, and purging it deletes, a case whose only evidence is its calls; until then the case leaves the current lists with the account. A case closes itself (`subject_deleted`) only when the pinned calls' callers are deleted too.
- Not covered: a case with a pinned call and no alert never closes itself (the scan hook looks for a case with an alert), and a later alert of the same session that doesn't cite the call opens its own case.
- `GET /agent-runtime/asks/recipient?about_kind=&about_id=` (`governance:enforce`) names whom an ask about it would go to, how many people can answer there, whom it escalates to and when it would be due. It resolves them with the code `POST /asks` uses (`askRecipientOf`) and rolls back.
- `GET /agent-runtime/alerts` rows carry `case` (id, number, title, severity, state), null when the alert is in none, and left out when the case schema isn't ready.
- The tracking explanation (`GET /tracking/events/:event_ref/explain`) says everything in plain sentences; its codes stay in `basis` and `facts` (`services/agent_tracking_explain_words.go`). Burst titles end "most recently `api`".
- `GET /approvals` and `GET /approvals/reviews` items carry `subject` `{name, kind, from, to}`: what the request acts on by name, and the value it changes, read in each kind's own query (`services/governance_approval_subjects.go`). A name that can't be read is "".
- A rule version's and an alert-settings change's `loosening` answers are sentences with the rule's own name; the stored and audited codes are unchanged (`services/agent_runtime_alert_loosening.go`).
- Tests: `TestC5CaseFromCall*`, `TestC5CreateCaseRefusesWhatItWouldIgnore`, `TestC5AlertListNamesItsCase`, `TestAgentAskRecipient`, `TestAgentCaseSubjectsDeletedCountsPinnedCalls`, `TestTrackingExplainWordsHaveNoCodes`, `TestApprovalsInboxNamesWhatEachItemActsOn`, `TestRuleLooseningReadsAsSentences`, and pinned-call cases in `TestIntegrationPurgeDeletesEveryLastBit`.

---

## 2026-12-17 — AS-337 (was AS-300): the event vocabulary scan sees events passed through a helper

Branch `fix/agent-merged-transferred` from `authsec-staging` (`0365c6bb`). Staging's Go CI was red: `TestP3T320EventVocabularyMatchesWriters` reported "vocabulary names no writer uses: [agent.merged agent.transferred]".

- Cause: `endAgentTx` (5149798d) takes the event as a parameter — the ending's action picks it — and `EndAgent` and `agentAskAnswered` pass it. `govEventNamesInSource` resolved literals, constants and locals in the same function, not a parameter's value at the call site, so the two names looked unwritten.
- Fix: a pre-pass finds helpers that hand a parameter into a writer call's 3rd argument (helper -> parameter index); every call site then resolves that argument through the same literal/constant/local rules. Test helper only, no product code.
- Helpers are keyed by name AND argument count: `event` is a method on a dozen receivers with the name at different positions (found by a parallel review); two that disagree fail the test. That surfaced four executor events written since T3.10 and never listed (`deployment.ledger_intended`, `deployment.op_recognised`, `deployment.op_not_needed`, `deployment.readback`; the old scan read only the 3rd argument and `execRun.event` takes the name 2nd); added to the vocabulary.
- The full `tests/integration` package against a migrated Postgres 16 has 8 failures; all 8 fail identically on the staging base (`clearScanRuns` FK leftovers, a stale `/capabilities` allowlist lacking `aws_health`/`aws_unified_onboarding`, two detection-behaviour tests). Not touched here.
- Mutation-checked: dropping the two vocabulary entries still fails the test and now names the call sites (`EndAgent:endAgentTx`, `agentAskAnswered:endAgentTx`).
- Merged with staging (2026-12-21): 4856b5a9 had fixed the two names by listing `endAgentTx` at argument 7 by hand; the merge keeps the general helper discovery (it finds `endAgentTx` itself) and staging's index-per-writer map. Staging had taken AS-300..AS-336, so this is AS-337.
- Also closed PR #125 (superseded: the B9 case for 390 landed on staging as `ca85c0aa`).
- Deploy is still blocked past the template check, at "Set up cluster access"; the cluster API (`37.27.104.185:6443`) refuses connections.

---

## 2026-12-17 — AWS integration health and Test connection (P3 health, AS-290..AS-294)

Branch `feat/aws-health-test` from `secops/p2-merge`. Local only. Contract: `wt/CONTRACT-aws-health.md` Part H (written first).

- **Health** `GET /authsec/discovery/aws/connectors/:id/health` (`discovery:read`, not tiered): seven components with status, reason, impact, action, action_target; `overall`, `next`, `request` (P2's stored capability state), `last_test`, diagnostics. Built only from P1's `SetupAndReadiness` (same cache and refresh limit), P2's request row and the binding views (DECISION P3H-5).
- **Test connection** `POST/GET .../health/test[/:tid]` (migration 455 `aws_connection_test`, RLS, purge rule, B9 case): synthetic destination check + end-to-end `iam:GetAccountSummary` in session `authsec-test-<8 hex>` matched by the stream ingest (session, event name, discovery role); no worker (timeout on read, LookupEvents at most once a minute while read). DECISIONS P3H-1..4 in `services/aws_connection_check.go`.
- **GuardDuty samples** (migration 456): stored with `sample = true`, labelled TEST, no alert/case/delivery/containment/remediation; readiness `last_finding_test`, health `test_findings_only`.
- Ingest: `markConnectionTests` before and after dispatch (only for candidate events, best effort); `RecordIngest` keeps the last answer per connector (diagnostics).
- Checks (scratch Postgres 16 at 127.0.0.1:55250, DBs `p3h_*`, dropped): `go build ./...`; `go vet` services, controllers/platform, internal/agentruntime, routes, cmd, tests/integration, tests/igagraph; unit `internal/agentruntime/...`, `controllers/platform` (the new 202 classified async), `routes`, `services -run TestIntegrationPurge|TestP1|TestGuardDuty`; integration `TestP3AWS*`, `TestP3GuardDutySampleFindingIsATest`, plus `TestP1*`, `TestC4GuardDuty*`, `TestAWSConnect*`, `TestIntegrationPurge*`, `TestAWSUnified*`, `TestAWSOwn*`; `tests/igagraph -run TestB9` (new key `aws_connection_test_connector_fkey`); bootstrap parity `BASE_REF=758f5701` passed (a == b == c == c2); ratchet 72 (baseline 72); IGA isolation passed; migration hygiene passed. No template changed (no publish step).
- Not done: AWS rehearsal (AS-294); residuals AS-293.
## 2026-12-17 — AWS Complete setup, purge leftovers, reconnect guard (P3 upgrade, AS-295..AS-299)

Branch `feat/aws-complete-setup` from `secops/p2-merge`. Local only. Contract: `wt/CONTRACT-aws-health.md` Part U (written first). No migration.

- **Complete setup** (`services/aws_complete_setup.go`, routes `GET`/`POST .../aws/connectors/:id/complete-setup`): a plan of `actions` (needed for what the integration has) and `optional` (capabilities it may add), `nothing_to_do`, `undecided`, the stacks read. Decided from P1 readiness and the stack reads; chargeable stacks need consent on POST (409 `trail_not_needed` / `detector_not_needed` when not offered). Audited (`aws_complete_setup_links`).
- **Templates 2026-12-19**: `authsec-aws-trail.yaml` (the event stream's trail, bucket and bucket policy, same trail name so a duplicate collides) and `authsec-aws-guardduty.yaml` (one detector, every optional feature DISABLED), published at `aws/components/2026-12-19/`; `AuthSecComponent` keeps them out of `isEventStreamMember`; listed in `check-published-templates.sh`.
- **Provenance (DECISION U-1)**: by stack read; `AuthSecGuardDutyDetector` mapped to `guardduty_detector`; component stacks and the customer's reused trails/detectors recorded in connector attrs.
- **Purge leftovers**: parent stack, trail/detector stacks, trail bucket, created vs reused detectors.
- **Reconnect guard**: `old_stacks_present` at the discovery callback (Onboard `BeforeWrite`), fail-safe.
- Checks: build, vet, `go test ./internal/awsdiscovery/` (with cfn-lint 1.63.0 over every template), services/routes/controllers unit tests (only the pre-existing sqlite/cgo failures), ratchet 72, IGA isolation. No schema change (no migration, parity and B9 untouched).
- Next: publish the two templates; P4 AWS rehearsal (AS-299).

## 2026-12-17 — AWS unified onboarding core (P2 core, AS-275..AS-284)

Branch `feat/aws-unified-core` from `secops/p1-merge`. Local only. Contract: `wt/CONTRACT-aws-unified.md` (written first; templates asks T-1..T-5 answered; console addition: `error.detail.connector_id` on `account_already_connected`).

- **Migration 450 `aws_onboarding_request`** (RLS, composite FK to `cloud_connector` with `SET NULL (connector_id)`, purge rule) and **452** (aws_managed_resource: `source='registration'`, kind `guardduty_detector`), both mirrored in `001_bootstrap.sql`.
- **Request API** (`services/aws_onboarding_request.go`): create with Idempotency-Key (replay = view, `secret: null`), get, list open/all, launch (draft -> awaiting; only the creator gets the link), regenerate (only before deploying), cancel. The parent Quick Create link carries every non-secret parameter of contract §B.1. `/capabilities` `aws_unified_onboarding`.
- **Callbacks** (`services/aws_onboarding_callback.go`): request-bound discovery (RequestId or ExternalId hash) -> `Onboard(PreferredID, RefuseExisting, AfterWrite)` -> secret promoted in the connector's transaction -> CloudTrail/GuardDuty read with the new role -> SUCCESS with Data; rollback Delete; event stream and remediation registrations; enforcement matched by request. Unknown types are still refused. Session-flow SUCCESS answers now carry the four Data keys (T-1).
- **Reconcile** (`services/aws_onboarding_reconcile.go`), started in `cmd/main.go` (`AUTHSEC_DISABLE_AWS_ONBOARDING_RECONCILE`).
- Checks: build, vet (+ `-tags integration`), unit tests of awsdiscovery, services, routes; integration `TestAWSUnifiedOnboarding*` (5) and the affected enforcement, onboarding, purge, P1 readiness and provenance tests on scratch Postgres; ratchet 72, IGA isolation, migration hygiene, bootstrap parity.
- Next: merge with the templates branch (delete `integration_core_shim.go`, AS-283); real AWS rehearsal (AS-284); P3 health and Complete setup.
## 2026-12-16 — AWS unified onboarding P2: templates (track p2-templates, AS-285..AS-289)

Branch `feat/aws-unified-templates` from `secops/p1-merge`. Local only. Built to `wt/CONTRACT-aws-unified.md` Part B (Templates asks T-1..T-5, answered by core).

- **Parent `authsec-aws-integration.yaml` 2026-12-18** (`IntegrationTemplateVersion`, embed, `IntegrationQuickCreateURL`, published at `aws/integration/2026-12-18/`): nested Discovery, Monitoring (StackSet launcher), Enforcement (v2), Remediation; every child DependsOn Discovery; consent checked on both sides; EventSecret the only NoEcho value; ParameterGroups and labels for the AWS page; outputs the root ids and the child outputs.
- **Discovery 2026-12-18:** `RequestId`/`RootStackId` on the registration; outputs `TrailAction`, `GuardDutyAction`, `CreateTrail`, `EnableGuardDutyDetector` for a request-bound stack (defaults otherwise). Permissions unchanged.
- **Event stream 2026-12-18:** `EnableGuardDutyDetector` (one detector, every optional feature DISABLED), `Custom::AuthSecEventStreamRegistration`, forwarding whenever the detector is created.
- **Enforcement v2 and remediation 2026-12-18:** protections for `authsec:managed-by=authsec` and `AuthSecStream*`; remediation registration; remediation Description under 1024 bytes; 2026-10-13 stays v2.
- Checks: build; vet (services, awsdiscovery, awsenforce, tests/integration with tags); unit tests awsdiscovery, awsenforce, awsremediate, agentcontain, services (only the known cgo/sqlite failures); cfn-lint 1.63.0 on every template via `TestAllTemplatesCfnLint`; integration `TestP3Enf*`, `TestAWSConnect*`, `TestP3Access*`, `*Contain*` (37 passed) on a scratch DB (dropped); tenant ratchet 72; IGA isolation passed. No migration.
- Next: publish the six objects (report), core merge (delete core's `integration_core_shim.go`; keep one `isEventStreamMember`), P4 AWS rehearsal (AS-289).

## 2026-12-16 — AuthSec's own AWS setup told by provenance (track p1-provenance, AS-260..AS-264)

Branch `fix/aws-own-provenance` from `authsec-staging` @ 758f5701. Local only.

- **Migration 451 `aws_managed_resource`:** one row per resource a connector's own event-stream stack reports (single-region, StackSet members, the launcher; DescribeStacks + DescribeStackResources through the discovery role), with the template's expected trust, inline policy name and actions (read from the embedded templates), stack creation and last-update times. RLS, composite connector key (B9 case), bootstrap mirror, purge rule.
- **`ownProvisioning(e)`** (`services/aws_own_provisioning.go`) quiets D1, D3 (IAM and widened) and D4 only for: a recorded resource of this connector + the kind's expected action + CloudFormation inside the stack's window; or the account's EventBridge API destinations role reading the recorded connection's secret. `ownSetupWrite` (AS-256) is unchanged.
- **Recording:** after each projected scan, and once per connector per 5 min (10 s) from the alert path when an event would alert on something named like AuthSec's setup with no provenance yet (the name only triggers the read).
- **Existing incidents:** `ListAWSOwnSetupAlertsForReview` (read only).
- Checks: build, vet (+integration tags), unit tests of agentruntime, detect, awsdiscovery, services (only the known cgo/sqlite failures), integration `TestAWSOwnProvenanceRecordedAndApplied` + `TestIntegrationPurgeDeletesEveryLastBit`, B9, ratchet 71/72, IGA isolation, migration hygiene, bootstrap parity.
## 2026-12-16 — AWS readiness read from AWS (P1 track B, AS-265..AS-269)

Branch `fix/aws-readiness-honest` from `authsec-staging` @ 758f5701. Local only. Contract for the console: `wt/CONTRACT-aws-readiness.md`.

- **Discovery template 2026-12-17** (AS-267): statement `MonitoringReadiness` (cloudtrail GetEventSelectors/ListTrails/GetTrail, guardduty ListDetectors/GetDetector/GetAdministratorAccount, organizations DescribeOrganization, events DescribeRule/ListTargetsByRule/DescribeApiDestination/DescribeConnection, cloudwatch GetMetricData, cloudformation ListStackResources/DescribeStackResources). PermissionsVersion unchanged (SecurityAudit grants most).
- **Readers** (`internal/awsdiscovery/monitoring_reads.go`): trails with shadow and organization trails, status and selectors once per trail; the connector's rules, targets, destination, connection; 24 h Invocations/FailedInvocations/InvocationsSentToDlq and the DLQ depth; GuardDuty detector, features, administrator. EventBridge, GuardDuty, CloudWatch and Organizations are SigV4 by hand (no new SDK modules). The stack read keeps choice parameters, outputs and the StackSet launcher.
- **Readiness** (AS-265, AS-266): four new setup stages, `reason_code`/`action`, `setup.blocker`, events `blocked` until verified, `data.readiness` with the GuardDuty object. Cache 5 min per connector, `?refresh=` once a minute, refreshed after each projected scan; connect steps carry the cached read. No migration (455 not used).
- **Deploy** (AS-268): opt-in CreateTrail / ForwardGuardDutyFindings links with consent fields and the existing stack to update. **Purge** (AS-269): created trail and retained bucket listed as chargeable.
- Checks: build, vet (incl. tests/integration), awsdiscovery and services unit tests, integration TestP1EventStreamReadinessEndpoint, TestA4EventStreamEnableRotateSetup, the AWS connect and lifecycle purge tests on a scratch DB; ratchet, IGA isolation, migration check.
- Next: publish the discovery template; P3 health endpoint and Complete setup (trail-only stack) reuse these readers.
## 2026-12-17 — Event stream amplification, retries and case noise (P1 track D, AS-270..274)

Branch `fix/event-stream-amplification` from `origin/authsec-staging` @ 758f5701. Local only. No migration.

- **AS-270:** the event stream rule no longer forwards calls whose `userIdentity.invokedBy` is `apidestinations.events.amazonaws.com` (EventBridge reading the connection secret on every delivery, which fed each delivery back into the stream). Paired `$or` branches (exists:false / anything-but); the busy-source branches already required no invokedBy. KMS logs no Decrypt for these reads with the AWS owned key the connection uses; DescribeSecret and role assumption by the service carry the same invokedBy and are covered. Templates 2026-12-17 (region stack and StackSet launcher); the coverage selection parser reads the exclusion. Test: the pattern is evaluated on sample events by an EventBridge-semantics matcher; every branch must guard invokedBy; the pattern fits PutRule's 4096.
- **AS-271/273/274:** the ingest answers within one 4 s budget (EventBridge waits 5 s); after-answer work is bounded; an in-flight retry waits instead of dispatching again; the limiter is per connector and region; per-connector metrics and a summary log line per minute.
- **AS-272:** case correlation: service host name user agents tie weak; one tie per kind (identity + detection), to the most recent case; refused kinds are not suggested again.
- Checks: build, vet; unit tests of awsdiscovery and services (ingest flow, correlation, coverage); integration on scratch DB: `TestAWSConnectStreamDeliveryGuardDutyAndIsolation`, `TestAgentCasesCluster*`, `TestC5Medium*`, `TestN3*`; gates in the track report.
- **Publish (not done here):** `aws/agent-runtime/2026-12-17/authsec-agent-event-stream.yaml` and `authsec-agent-event-stream-stackset.yaml`; then update UberX's stack (3c2f4e87, us-east-1) to the 2026-12-17 region template, keeping EventSecret.

## 2026-12-16 — Purge clean-up in AWS, own-setup alerts

Branch `fix/purge-aws-leftovers` from `origin/authsec-staging` @ 6bddeefa. Local only.

- **AS-255:** the purge answer lists the customer's AWS setup left behind (discovery stack or role, enforcement, remediation and event-stream stacks) beside AuthSec's policies, each with `resource`, `name`, `region`, `console_url` and `how_to_remove`. Nothing is stored: the audit row keeps the count. Quick Create records `attrs.stack_id`. Console (authsec-IGA `fix/purge-aws-cleanup-dialog`): "Finish the clean-up in AWS" dialog.
- **AS-256:** D3 no longer fires on CloudFormation building AuthSec's own roles from its template.
- Checks: build, vet, detection and services unit tests, purge/lifecycle/views/removal integration tests (scratch DB), ratchet 71/72, IGA isolation.

## 2026-12-15 — Integration lifecycle core (track lc-core)

Branch `fix/lifecycle-core` (worktree `wt/lc-core`) from `origin/authsec-staging` @ b6719cb6. Local only. Requirement: `wt/REVIEW-pr124-purge.md` (§13 matrix), `wt/BRIEF-COMMON-2026-12-15.md`. Contract for the console: `wt/CONTRACT-lifecycle.md`.

- **Lifecycle contract (AS-240):** `internal/integrationlifecycle` derives state and capabilities once; on `/connections` (AWS rows, `lifecycle`), `/aws/connectors` and `/aws/connectors/:id` (`lifecycle`; `state` and `purge_available` kept). Guards on scan, verify, regions, schedule, event stream, enforcement and remediation setup, DELETE, purge, connect and Quick Create. A historical row with `purged_at` reads purging and is listed (repository `List` no longer hides it).
- **Durable purge (AS-241):** migration 435 (`purge_started_at`, `purge_last_error`, `purge_last_error_code`), advisory lock, Vault fails closed (`secret_store_unavailable`), resumable after Vault or database failures, resumed by the removal worker (not historical rows), audit row in the purge transaction, discovery ExternalId per write, owed deletions serialised with reconnect, running scans fenced at removal.
- **Reconnect and AWS writes (AS-242):** removed -> reconnected on the same id with the schedule on; removing/purging refused; after purge a new id. Access-policy deployments, grants, revocations and controls live in another managed account refuse the purge with details; the removed account's are in the receipt's `left_in_aws`.
- **Historical purges (AS-243):** `cmd/purge-reconcile` dry run / `-execute`; `services.ListPurgingAWSConnectors`, `PurgeResidueOf`, `ReconcilePurge`.
- **Agent instances (AS-244):** removal ends sole-source instances; purge detaches shared ones; the agent purge plan respects shared workloads.
- **Checks:** `go build ./...`; `go vet` (touched packages, `-tags integration` tests); unit tests of `internal/integrationlifecycle`, `services` (purge/quick-create/schedule/onboard/registry), `controllers/platform`, `internal/igagraph`; integration `TestLifecycle*` (9), `TestIntegrationPurge*`, `TestIntegrationRemoval*`, `TestPurgeViews*`, `TestAWS*` on scratch 55250; ratchet 72/72; IGA isolation ok; migration check ok; bootstrap parity a==b==c==c2 with 435.
- **Not done:** production reconciliation (operator, review §14.5); enforcement/remediation ExternalIds stay account-keyed (reconnect and binding setup are refused while purging, and owed deletions keep them while the connector is live); a `removed` integration still answers a repeat DELETE with 200 (idempotent, matrix says remove "no"); the read side (lc-reads) and the console (lc-console) are other tracks. lc-reads asks that `internal/readscope` history reads also exclude `cloud_connector.purge_started_at IS NOT NULL` (merge step).
## 2026-12-15 — Lifecycle reads: current inventory reads only current integrations (track lc-reads)

Branch `fix/lifecycle-reads` (worktree `wt/lc-reads`) from `origin/authsec-staging` @ b6719cb6. Local only, nothing pushed. REVIEW-pr124 P1 #7, #8, §13, §14 stage 3, §15 (read part). No migration. Issues AS-245..AS-249. Contract: `wt/CONTRACT-lifecycle.md` §7 (lc-core wrote §1-§6).

- **Read categories (AS-245).** `internal/readscope` defines current inventory (connected, access_lost), integration management (all but purged), historical investigation (current + removed, not purged) and purge audit (`audit_events` only), as SQL fragments (`RowSQL`, `RowTextSQL`, `RowAnySQL`, `ConnectorSQL`), a GORM scope (`Connectors`) and Go checks. "Not current" = `status = 'revoked'` (removing, removed and purging are revoked) or the connector row is gone. `services/current_state.go`, `repository/cloud_current_state.go`, the connector repository's List, discovery agents, join settings' flow-log groups and the overview/coverage source list delegate to it.
- **Graph read layer (AS-246).** `SupportedSQL` / `SupportLateral` count only support from a current source (`CurrentSourceSQL`), and so do the unified inventory, detail source lists, identity/workload coverage partitions, Changes' supports, evidence presence and `/lookup`. A removed, purging or purged account's objects are not listed, counted, faceted or traversed and 404 on detail; a shared object stays as the live account's. `LoadAccounts` loads non-purged connectors (labels for history) but notes, facets and freshness use current ones only (`Accounts.Current`, `CurrentConnector`). The `{"*", "revoked"}` note is gone from lists and details; the only account-wide note is `{"*", "access_lost"}` for a current account in status error or under the access-lost rule. `/pipeline` and `/coverage` list current connectors only.
- **Freshness (AS-247).** The current revision is null (`not_published`) while no current AWS connector has a partition watermark, so purging every account answers `not_published`, never "As of 4 days ago". Every graph meta (list, detail, unified inventory, `/pipeline`, `/coverage`) carries `inventory_state` (no_accounts, waiting_first_scan, discovering, ready, incomplete), `as_of` (the oldest current account's newest completed reading), `incomplete_accounts` and `inventory.{aws,azure}` (`internal/igaread/freshness.go`).
- **Tests.** New `tests/integration/lifecycle_reads_test.go`: Connect->Scan->Remove (lists, facets, notes, details 404, shared resource owned by B, `/pipeline`, `/coverage`, unified inventory), purge A while B remains, refresh after purge, purge of the only account (`no_accounts`, `as_of` null, `published_at` null), workspace 2 with the same account untouched; inventory states (no_accounts, waiting_first_scan, discovering, access_lost). Mutation-checked (making `readscope` current inventory `true` fails it in 6 places). Updated D-89 expectations (AS-249) in the P2 lists coverage, pipeline, workload detail, evidence and contract-schema tests.
- **Checks** (scratch Postgres 16 127.0.0.1:55250, database `lcreads_it` from `001_bootstrap.sql`, `GOFLAGS=-p=1`): `go build ./...`; `go vet` on internal/igaread, internal/readscope, services, repository, controllers/platform and `-tags integration ./tests/integration/`; unit `internal/igaread`, `services -run TestIntegrationPurge` pass; integration `TestP2*`, `TestLifecycleReads*`, `TestPurgeViews*`, `TestIntegrationPurge*`, `TestIntegrationRemoval*`, `TestUD*`, `TestAR*`, `TestC3*`, `TestAzure*` pass except `TestP2EgatesE11HardBudgetsThroughTheRoutes` and `TestP2IdetailPermissionsStatementCap` (time budgets), which fail the same way on b6719cb6 on this machine. Ratchet 72 (baseline 72), quarantine 0; IGA isolation passes. No migration, so no parity or B9 run.
- **Open:** AS-248 (history excludes purging once lc-core's 435 is merged; no graph history view; GCP inventory state; strict completeness).
## 2026-12-15 — Multi-user workspace access (track mu-backend, AS-250..AS-254)

Branch `fix/multiuser-login` (worktree `wt/mu-backend`) from `origin/authsec-staging` @ b6719cb6. Local only, nothing pushed. Requirement: `wt/REVIEW-multiuser-login.md` (Aditya, 2026-12-15); console contract: `wt/CONTRACT-members.md` (written first; the console track built `feat/members` from it).

Done:
- Sign-in (AS-250, AS-251): `internal/operatorauth` is the one eligibility rule and the shared password step of `/uflow/login` and `/uflow/auth/admin/login`. The creator-only check is gone; the account is resolved by the verified workspace (domain) + email and every identity in the answer, the login ticket, the fallback sign-in code and the audit is that person's. Eligibility (memberships are the authority; a creator without a membership row is kept) runs at both password steps, every admin-ticket MFA step (`RequireLoginSubject`), session issuance (`/uflow/login/webauthn-callback`) and per request. Refusals after a correct password are 403 with `not_a_console_member` / `membership_suspended` / `membership_removed` / `invitation_pending`.
- Members (AS-252): `/authsec/uflow/admin/members` list/suspend/reactivate/remove on `services/workspace_members.go`; the v2 memberships PATCH/DELETE use the same service (DELETE now removes, no longer deletes the row). Suspend/remove set `workspace_memberships.sessions_revoked_before` (445) and void open login tickets; the per-request check refuses tokens with `iat` at or before it, so reactivation does not revive them. 409 `last_admin`, `workspace_owner`, `cannot_target_self` (suspend only; removing yourself is leaving). Approver checks and `services/iga_membership.go` ignore suspended/removed members.
- Invitations (AS-253): migration 445 `workspace_invitations` (RLS, token hash only, one open invitation per email, delivery columns). Admin routes `/uflow/admin/invitations` (list/create/resend/cancel) and the legacy `/uflow/admin/invite*`; public `/uflow/auth/admin/invitations/validate|accept` (5/min per IP). Acceptance is one transaction (claim invitation, user, admin binding, membership) and answers with a login ticket into the normal MFA enrolment. No temporary passwords any more. `CreateAdminUser` (SCIM, directory sync) is atomic and makes the membership.

Checks: `go build ./...`, `go vet` (changed packages and `-tags integration ./tests/integration/flows`); `go test ./middlewares ./utils ./routes ./internal/operatorauth`; `controllers/admin` unit tests: the non-DB ones pass, the DB-bound group/membership tests need a database at the package's defaults and fail the same way at b6719cb6. Integration (scratch Postgres 55250): the six `Test_MultiUser_*` journeys plus the login-ticket, lockout, session, switch, scoped-admin, isolation (users, invites, memberships), RLS and audit tests that cover the changed code. Gates: tenant ratchet 71 (baseline 72, left at 72), IGA isolation passed, migration hygiene passed, bootstrap parity (see the report).

Next: AS-254 residuals; identity linking (review defect 8) is a separate design.

---

## 2026-12-14 — Purge integration branch (R + V + P)

Branch `secops/purge-integration` (worktree `wt/purge-merge`) from `origin/authsec-staging` @ fef18c51. Local only, nothing pushed. Finishes Aditya's "AuthSec follows the account" (`wt/PURGE-REQUIREMENT.md`). The three track entries below are each track's own.

- **Merges** (one `--no-ff` commit each, in this order):
  - R `secops/purge-removal-workers` @ 5122573e (migration 395, now 420): clean.
  - V `secops/purge-current-state-views` @ 9c40d98e (migration 405, now 430). Conflicts and resolutions:
    - `services/agent_hygiene.go` is now one W7 sweep. R's `retireAgentsOfRemovedIntegrations` runs first (integration_removed, silent, asks withdrawn). The deleted-at-source pass keeps R's selection, where a removed integration's source is never "gone", and adds V's `agentEndedByAWS`: an agent whose every source AWS ended retires as `deleted_in_aws` / `integration_removed` with no ask, and its asks are withdrawn. An agent with a non-AWS source is still asked about.
    - `agent_coverage.go` and `secops_overview.go` use V's shared `notRemovedConnectorSQL`; overview stops keep R's `state NOT IN ('released', 'ended')`.
    - Docs: every entry is kept.
  - P `secops/purge-delete-all` @ 0c3609e1 (migrations 400-401, now 425-426). Conflicts and resolutions:
    - `services/integration_lifecycle.go`: R's archive is THE archive. Its body is now `archiveAWSIntegrationTx`, which `ArchiveAWSIntegration` runs and P's purge re-runs before deleting. P's copy of the old archive body is dropped.
    - P's agent purge plan still needed the per-connector `agentOfConnectorSQL` (R had replaced it with `aliasOfRemovedSQL`), so it moved to `services/agent_identity_purge.go` unchanged.
  - **Bootstrap:** staging's `001_bootstrap.sql` plus the blocks of 420, 425-429 and 430, byte-identical and in number order. No object is defined by two blocks.
- **Fixes after the merges** (one commit each):
  - Integrations use R's one `CloudConnector.RemovalState`: `connection.state` and the AWS connector view read `removing` until the archive commits, then `removed`. Purge is available in both states; a purged connector is hidden (404).
  - `?state=ended` stops are history (R ends a removed integration's stops; V lists history states only).
  - Only an agent whose every alias is an AWS source retires without an ask (V had counted only three source tables). R's removal test fixture gets a gone Agent Kit sighting so its pre-removal ask is still raised.
  - Purge and removal share the owed Vault deletions:
    - the purge destroys the account's ExternalIds plus every deletion the removal still owes (`integration_secret_deletion`) BEFORE its transaction;
    - a Vault failure answers 502 `secret_delete_failed` and records what is still in the vault as owed, so the removal worker retries it;
    - destroying a secret the removal already destroyed is fine;
    - the purge deletes the connector's `integration_secret_deletion` rows, and the table has a registry rule.
    - New test: `TestIntegrationPurgeVaultFailureStaysOwed`.
  - B9 has a case for `integration_secret_deletion_connector_fkey` (420).
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_pm*` databases only, `GOFLAGS=-p=1`, `TESTSUPPORT_PG_PASSWORD=unused`):
  - Static: `go build ./...`, `go vet ./...` and `go vet -tags integration ./tests/...` are clean. Ratchet 72 (baseline 72), quarantine 0. IGA isolation passes.
  - Bootstrap parity (`BASE_REF=fef18c51`, chain through 405): a == b == c == c2, 3836 objects, 0 schema and 0 data differences. Upgrade: staging fef18c51's bootstrap plus 395, 400, 401 and 405 (5 applied, 0 failed) equals a fresh bootstrap: 0 differences.
  - `services` `TestIntegrationPurge*` (registry) pass.
  - Integration (`secops_pm_par_c`, from the merged bootstrap) passes, 67 tests: `TestIntegrationRemoval*`, `TestPurgeViews*`, `TestIntegrationPurge*` (incl. `TestIntegrationPurgeDeletesEveryLastBit`), `TestA1*`, `TestA2*`, `TestAgentAsk*`, `TestCoverage*`, `TestAgentIdentity*`, `TestAgentHygiene*`, `TestAgentAlert*`, `TestAgentCases*`, `TestAgentContain*`, `TestContainW2*`, `TestL3Contain*`, `TestExposure*`, `TestApprovalsInbox*`, `TestL4*`, `TestC5Case*`.
  - `tests/integration/onboarding` passes. `tests/igagraph -run TestB9` passes after the fix above.
  - `tests/integration/flows` passes except `Test_Spire_PKIProvision_IsAdminOnlyAndOwnWorkspace`, which got 429 RATE_LIMITED in the full run (the admin limiter is per IP and shared by the suite). It passes alone. No file under middlewares, routes, internal/spire or flows changed since fef18c51.
- **Staging c77cd08e merged** (Playground, PR #123). Staging took migrations 405, 410 and 415 and issue AS-229, so this branch renumbered its own:
  - migrations 395 → 420, 400 → 425, 401 → 426 and 405 → 430 (`git mv`; contents kept; file headers, bootstrap block headers and code comments updated);
  - the bootstrap is staging c77cd08e's file plus the 420, 425-426 and 430 blocks, byte-identical and in number order;
  - no object is defined by both staging's 405-415 and these. The Playground tables have no `connector_id` and no key to `cloud_connector`, so they need no purge rule;
  - this branch's AS-229 (removal closes everything) is now AS-235; staging's AS-229 is the N4 operations route.
  - Checks after the merge (eee8ddb6; `GOFLAGS=-p=1`, `secops_pm*` databases):
    - static: `go build ./...`, `go vet ./...` and `go vet -tags integration ./tests/...` clean; migration hygiene passes (version prefixes unique); ratchet 72 (baseline 72), quarantine 0; IGA isolation passes;
    - bootstrap parity (`BASE_REF=c77cd08e`): a == b == c == c2, 3871 objects, 0 schema and 0 data differences;
    - upgrade: staging c77cd08e's bootstrap plus 420, 425, 426 and 430 (5 applied, 0 failed) equals a fresh bootstrap, 0 differences;
    - tests: `services` `TestIntegrationPurge*` pass; integration `TestIntegrationRemoval*` (2), `TestPurgeViews*` (4) and `TestIntegrationPurge*` (2, incl. `TestIntegrationPurgeDeletesEveryLastBit`) pass on `secops_pm_par3_c`; `tests/igagraph -run TestB9` passes.
- **Open:** AS-230, AS-232, AS-234 residuals. Not rehearsed against a production dump; not run against live AWS.

---

## 2026-12-14 — Integration removal closes everything (finishing f717864d)

Branch `secops/purge-removal-workers` from `origin/authsec-staging` @ fef18c51. Local only, nothing pushed. Migration 395, now 420 (block "purge-removal (420-424)" at the end of `001_bootstrap.sql`). AS-235 fixed (numbered AS-229 on its branch; staging took AS-229), AS-230 open.

- **Atomic, idempotent removal.** `ArchiveAWSIntegration` closes everything in one workspace transaction and ends by stamping `cloud_connector.archived_at`; until then `CloudConnector.RemovalState` reads `removing` (`removed`, `purged` after). A repeat DELETE (revoke is a no-op) finishes it; `RunIntegrationRemovalWorker` (every 15 min, `AUTHSEC_DISABLE_INTEGRATION_REMOVAL_WORKER`) finishes any revoked connector with `archived_at` NULL, so existing databases get the one-time cleanup automatically.
- **What a removal closes (as the system, person or automation client alike).** Agents whose sources went away with removed integrations retire silently (`retireAgentsOfRemovedIntegrations`, every removed connector, support-based); the account's Agents-list mirror rows read gone; findings and hygiene findings resolve; every open alert resolves `integration_removed` (excluded from metrics); cases close (DECISION PR-3: removal wins over pending) or, when another live integration's alerts are in them, lose this account's alerts; every live ask about its agents, alerts, closed cases, stops, fixes, keys and its agents' gateway holds is withdrawn (DECISION PR-4: withdrawal notices only to those the ask reached); stops end (`state ended`), release requests withdraw, holds release, fixes cancel (steps skipped), leaked-key responses close, `pending_change` expires (PR-5), `agent_pending_change` withdraws, reserved/needs-reconciliation operations abandon, backfills and queued scan runs drop, heartbeats go, SIEM deliveries fail, ingest secrets revoke, the schedule turns off.
- **Vault.** Discovery, enforcement and remediation ExternalIds are destroyed after the commit; a failure stays in `integration_secret_deletion` and the worker retries (never a path a live row uses again). The `aev_` stream secret is only a hash in `agent_event_stream` (revoked).
- **Workers.** Containment due scan, scan-run claim, trail backfills, remediation sweep, case clustering, SIEM delivery, COV-01/coverage heartbeats, overview, history snapshots, usage reconcile, provider-key attribution and drift/IaC/activity jobs filter revoked connectors (SQL, no switch).
- **W7.** The sweep never counts a removed integration's source as gone (no ask), resolves ended agents' findings, withdraws a reappeared agent's ask; `EndAgent` withdraws every ask; answering an agent ask now acts (retire, transferred, keep with `agent.gone_kept_at`, expected deployer). `cascadeRetired` revokes the access keys of retired identities.
- **Tests.** `tests/integration/purge_removal_test.go` (person + automation removal, repeat, sweep, clustering skip, fake Vault, other workspace untouched; half-done removal + secret retry). Touched suites (agent identity, asks, L4 cases, contain, cases) pass on `secops_pr_purge_work`.
- **Next.** AS-230.

---

## 2026-12-14 — The console shows only the current state (finishing f717864d)

Branch `secops/purge-current-state-views` from `origin/authsec-staging` @ fef18c51. Local only, nothing pushed. Track V of PURGE-REQUIREMENT (removal, purge, current state); decisions PV-1..PV-8 under D-89 in `.claude/specs/P2-DECISIONS.md`.

- **Integrations (PV-1).** `GET /authsec/discovery/connections`: a removed cloud connector is listed only as `connection.state = removed` with `removed_at`, `purge_available` (AWS) and `capabilities.purge` only; scan `never_run`, coverage `unknown`, graph `not_applicable`, no access state, scope summary or monitoring. A purged one is never listed. `repository.List` leaves purged rows out; `GET /aws/connectors` carries `state` and `purge_available` and no coverage for a removed one; `GET /aws/connectors/:id` is 404 for a purged one.
- **Current-state reads (PV-2..PV-4)**, shared predicates in `services/current_state.go` and `repository/cloud_current_state.go`:
  - agents: `/agent-identities` defaults to active (`state=all` for every state); `/authsec/discovery/agents` defaults to live (`live=false` or `runtime_status=gone` for gone ones) and never lists a removed integration's mirror; `/agent-hygiene/findings` defaults to open findings not about an ended agent or a removed integration's key;
  - actions: `/asks` defaults to open and step-up asks about current subjects (`state=all`); stops, fixes, leaked keys, suppressions and the approvals inbox leave out a removed integration's items (history states keep them);
  - SecOps history: alerts (default and open states) and cases (open) leave out a removed account's; resolved alerts / closed cases / evidence keep them until the purge, never after; an alert of a purged integration is 404;
  - exposures default to open and accepted (`status=all` for history); Cognito inventory, exposure scans, GuardDuty findings, backfills, join settings' flow-log groups, coverage heartbeats and rule evidence, the overview (cases, stops, exposures, heartbeats) and SOC metrics leave the removed account out;
  - legacy `/authsec/discovery/aws/{identities,secrets,assume-edges,permissions,resources,workloads,usage,usage-summary,observations}` leave it out;
  - AS-233: `/agent-runtime/findings` lists connector-less (model provider) findings again.
- **Deleted in AWS (PV-5..PV-8).** A complete scan already deletes `cloud_*` rows not seen (`ReconcileGeneration`, gated on complete coverage) and the graph retires them (lifecycle events = Changes); partial scans retire nothing (D-89). Added:
  - migration 430 (`cloud_resource.deleted_at`, `deleted_by_event`, partial index; block "purge-views (430-434)" at the end of `001_bootstrap.sql`): a successful Delete* on the stream marks the row and records `resource.deleted_in_aws`; a Create* clears it; inventory resources and the legacy list hide marked rows (`lifecycle=all` shows them);
  - the event rescan follows EC2, ECS task definitions, instance profiles, OIDC/SAML providers, Cognito pools, KMS key deletion, SSM, SQS, SNS; a restart re-derives pending rescans from 24 h of stream evidence;
  - an exposure whose bucket, pool or key is gone closes as `closed` / `subject_deleted`, not `fixed`;
  - the W7 sweep retires an AWS agent whose every source AWS ended (`deleted_in_aws`, or `integration_removed`) with an `agent.retired` entry and no ask.
- **Checks** (scratch Postgres 16 at 127.0.0.1:55250, database `secops_pv_it` from `001_bootstrap.sql`): `go build ./...`; `go vet` on services, repository, internal/igaread, controllers/platform, tests/integration; ratchet 70 (baseline 72); IGA isolation and migration hygiene pass. New `tests/integration/purge_views_test.go` (4 tests) pass; the touched suites pass (asks, identity, hygiene, alerts, cases, containment isolation, coverage, exposures incl. N3/B3, approvals inbox, A1/A2, L4, P2 connections/inventory/discovery contract, AWS onboarding/revoke, history). `TestExposures*` now read history with `status=all`. `services` unit tests: only the sqlite/cgo resource-server tests fail (environment, pre-existing).
- **Open:** AS-234 residuals. Not rehearsed against a production dump; not run against live AWS.

---
## 2026-12-14 — Purge deletes every last bit (finishing f717864d)

Branch `secops/purge-delete-all` from `origin/authsec-staging` @ fef18c51 (local, not pushed). Requirement 3 of `wt/PURGE-REQUIREMENT.md` (AS-231).

- **What changed.** `POST /authsec/discovery/aws/connectors/:id/purge` (`services/integration_purge.go`) used to keep cases with notes, stops, fixes, leaked keys, label overrides, asks, pending changes, governance rows, the whole graph (retired, never deleted), history snapshots, the schedule and the `cloud_connector` row. It now re-runs the full archive (`archiveAWSIntegrationTx`, extracted from `ArchiveAWSIntegration`) and then, in ONE workspace transaction with `SET LOCAL authsec.connector_purge = 'on'`, deletes everything collected from or derived from the account, the connector row last. The answer lists `deleted` and `redacted` counts per table; `kept` is empty (`kept_why` names `audit_events`).
- **IGA side** (`internal/igagraph/purge_connector.go`; SecOps code names no `iga_*` table): `PurgeConnector` hard-deletes graph objects no other live source supports (and what cascades: credentials, targets, classifications, owners, findings), support, relationships / assignments / access edges with evidence, lifecycle events, statement revisions, projection job/state, agent instances, IGA agents linked only to the account's discovered agents, the account's estate scope, history snapshots of its objects (days marked purged), and governance: controls with plans, deployments, artifacts, targets, postures, migrations, revalidations, acceptances, recovery approvals, temp grants, session revocations, IaC sources and changes, broker roles and sessions, routing proofs, findings and results, action/activity evidence, unreferenced documents and bundles, access policies whose resource was its object. Revisions stay: `iga_publication.scan_run_id` becomes NULL and manifests lose the account's partitions. `PurgeRecordsMentioning` deletes operations, idempotency answers, jobs, notices and history approvals that name the purged rows, and redacts `iga_gov_event` payloads to `{"purged": true, "connector_id": ...}`.
- **SecOps side**: cases wholly the account's (with notes), evidence pins of its alerts and events in any case, asks (with events and externals), stops (steps, holds, release requests), fixes (steps), leaked keys (stops), alerts, detection state (identity, ARN, key), suppressions and automation identities naming the account, capability state of the connector or account scope, responder scopes (account; deleted agents), hygiene findings, pending changes and agent pending changes naming its rows, reviews overdue, W7 agents whose only source it was (`services/agent_identity_purge.go`; mixed agents lose only the account's aliases), discovered agents and their events, the collected model, schedule, bindings, stream, unreferenced policy documents; `agent_join_setting.flow_log_groups` loses its entries.
- **Vault**: the discovery, enforcement and remediation ExternalIds are destroyed BEFORE the transaction (DECISION PD-2); a Vault failure answers 502 `secret_delete_failed` with nothing deleted.
- **Migrations** 425 (formerly 400; `authsec.connector_purge` exceptions on the case-note, ask-event, activity and snapshot guards; a one-time redaction of an `iga_gov_event` payload) and 426 (formerly 401; `iga_publication.scan_run_id` nullable), appended to `001_bootstrap.sql` under `-- purge-delete (400-404)`.
- **Registry**: `services.IntegrationPurgeRules` gives every table with a `connector_id` or a key chain to `cloud_connector` (and every other table that names the account) a rule. `TestIntegrationPurgeRegistryCoversConnectorTables` parses the migrations and fails on a new connector table without one; `TestIntegrationPurgeRulesAreImplemented` checks each delete/redact rule has a statement.
- **Decisions** (header of `services/integration_purge.go`): PD-1 one transaction; PD-2 Vault first; PD-3 only `audit_events` keeps the record, the purge's governance entry carries the connector id and counts only; PD-4 revisions stay; PD-5 a mixed case, agent or graph object keeps the other source's part (and a mixed case its notes); PD-6 workspace aggregates (`iga_gov_metrics_hourly`, metric snapshots, produced exports, operator activity) stay.
- **Tests**: `TestIntegrationPurgeDeletesEveryLastBit` (tests/integration; seeded directly, archive and purge through the production handler): no row of A in any `connector_id` table, every connector table in the registry, every non-connector row of A gone or redacted, B and the other workspace (same account) unchanged row for row, audit row written, ExternalIds destroyed, second purge 404, re-onboarding creates a fresh connector. Mutation-checked (dropping the detect-state and suppression steps fails it). Also closed the B9 guard's missing case for `agent_label_override_connector_fkey` (390).
- **Commands**: `go build ./...`; `go vet ./services/ ./internal/igagraph/ ./controllers/... ./tests/integration/`; `GOFLAGS=-p=1 go test ./services/ -run TestIntegrationPurge`; `IGA_TEST_DSN=<secops_pd_it> go test ./tests/integration/ -run TestIntegrationPurgeDeletesEveryLastBit`; `TEST_DATABASE_URL=<secops_pd_it> go test ./tests/igagraph/ -run TestB9`; `scripts/check-tenant-exempt.sh` (70, baseline 72); `scripts/ci-iga-isolation-check.sh` (passed); parity: `pg_dump -s` of a fresh bootstrap equals the old bootstrap + 400 + 401; 400/401 re-apply on a fresh bootstrap cleanly.
- **Next**: AS-232 residuals; merge with `secops/purge-removal-workers` (both touch `integration_lifecycle.go`: this branch only extracted `archiveAWSIntegrationTx` and moved the purge out).

---

## 2026-12-10 — AS-229: staging's Go CI red on the N4 reservation route

- `TestA4WriteRecoveryCoversEveryIGAWrite` (routes) failed on every authsec-staging push since N4 (`ecaa8a9a`): `POST /api/iga/v1/operations` is neither tiered nor a declared exception.
- Fix: `/api/iga/v1/operations` added to `services.OperationsNotCovered` (published in `/capabilities` `write_recovery.not_covered`), with the reason: the reservation is idempotent by its own key (N4-1) and writes no governed object. Tiering it was rejected (write recovery around a key reservation would key a key).
- Production was never affected: the operations group runs without `TierGuard`, so the route was served, not refused 403 `tier_unmapped`.
- Checks: `go test ./routes ./services ./controllers/platform` pass; ratchet 70 (baseline 72).

## 2026-12-09 — k8s_node discovery source (iga-agent node-process DaemonSet)

Branch `feat/k8s-node-source` from `authsec-staging` @ 8dfcb9c0. Local only, nothing pushed. Companion: iga-agent `feat/node-process` (0.7.0, `nodeProcess.enabled`).

- **Why a new kind.** The iga-agent's DaemonSet reports agent PROCESSES that agent-detector sees running on a node. Under `k8s_webhook` its rows would collide with the webhook's on `(workspace_id, source, fingerprint)` (metadata replaced whole) and the webhook's complete resync manifest would retire every node sighting in the namespaces it swept (`MarkAbsent` scopes by cluster and namespace, not by node).
- **Migration 380** (`380_discovery_source_k8s_node.sql`, block "k8s node-process source (380-384)" at the end of `001_bootstrap.sql`): widens `discovery_sources_kind_chk` and `discovered_agents_source_chk`. No table, column or data change. First written as 370; renumbered when `origin/authsec-staging` (f717864d) took 370 (`integration_lifecycle`) and 375. Staging is merged in (no rebase); the bootstrap keeps staging's 370 and 375 blocks, then 380.
- **Code:**
  - `models.DiscoverySourceK8sNode`;
  - `ReconcileManifest` refuses k8s_node (a node cannot vouch for absence);
  - a sighting naming a connector must match its kind whenever either side is k8s_node (`checkNodeSourceKind`);
  - `RegisterAgent` under an actuation credential also checks the kind;
  - the RBAC snapshot's cluster-name fallback (`resolveSource`) takes the webhook's connector only;
  - actuation is refused on a k8s_node connector (`ErrNodeSourceNoActuation`, both enable paths), and `EnforceQuarantine` explains that a node-seen agent is enforced through the webhook connector;
  - Connections lists each k8s_node source as provider `k8s`, scope cluster, built like a machine (heartbeat = scan; no sweep, coverage or graph). Revoke removes it.
- **Checks** (scratch Postgres 16 `authsec-pg` 127.0.0.1:55432):
  - `go build ./...`, `go vet` on the touched packages; ratchet 70 (baseline 72); IGA isolation passes.
  - Schema parity: fresh bootstrap == a 365-era database upgraded by this branch (re-run after the staging merge and the renumbering, below).
  - New tests: `TestK8sNodeSource` (integration: two channels, no overwrite, kind mismatch 400, manifest refusal, the webhook manifest leaves node rows, no actuation, cross-workspace), `TestConnK8sNode`, `TestCheckNodeSourceKind`.
  - Bootstrap parity (`scripts/bootstrap-parity-check.sh`, `BASE_REF=8dfcb9c0`): a == b == c == c2, schema and data.
  - After merging `origin/authsec-staging` @ f717864d and renumbering to 380: schema parity (a 375-era database upgraded applies 1, == fresh bootstrap), bootstrap parity (`BASE_REF=origin/authsec-staging`), `TestK8sNodeSource`, `TestP2IngestAuthMatrix`, `TestP2ContractDiscoveryRoutes`, unit tests of the touched packages and the IGA isolation check pass. The ratchet reads 87 (baseline 72) on `origin/authsec-staging` itself (f717864d); this branch adds none.
  - Full `tests/integration` package on the fresh database (before the staging merge) (`-p 1`, 553 s): all pass except `TestAgentLiveDiscovery` (an extra R-MODEL-THEN-ACT alert beside D1) and `TestAgentRuntimePossibleAIWorkloadFromConfigHints` (a possible AI workload raised "Read a secret"). Both fail identically on `authsec-staging` against a staging-migrated database (pre-existing).
  - `routes` (`TestA4WriteRecoveryCoversEveryIGAWrite`, `POST /api/iga/v1/operations`), `controllers/admin` and `controllers/shared` fail identically on `authsec-staging` (pre-existing).
- **Open:** AS-228.

---

## 2026-12-01 — PR #114 review fixes, next-PR branch (F1-F4)

Branch `secops/next-pr114-fixes` (worktree `wt/next-merge`) from `origin/authsec-staging` @ e85212bc (PR #114 merged as 4acd98f8, then #115/#116; highest staging migration 301). Local only, nothing pushed. The land-first branch (`secops/land-pr114-fixes`, L1-L4) is merged in later, so the next PR sits on top of it.

- **Merges** (one `--no-ff` commit each, in this order; the entries below are each track's own):
  - F3 `secops/fix-remediation-role` @ b4f7eeea: clean.
  - F1 `secops/fix-leaked-key` @ b0a27c63 (migration 310; bootstrap block "secops fix-leaked-key (310-314)" byte-identical). Conflict in `internal/awsremediate/live.go`: both tracks refused UpdateAccessKey Active. **One implementation kept:** F1's `awsremediate.ErrKeyReactivation` (`StepError`, code `key_reactivation_refused`) plus `RefuseReactivation`; F3's `ErrReactivateKey` is gone and its users (live writer, fake writer, `TestRoleCannotEscalate`) use `ErrKeyReactivation`. (`agentcontain.ErrKeyReactivation` stays the containment engine's own.) `rotate_iam_key` planning merged without a text conflict and was checked: F3's prepared-only for a user without `authsec:key-rotation=true` (`key_rotation_not_enabled`) and F1's held deactivate/delete steps, no timer.
  - F2 `secops/fix-proofs-detect` @ 1636e392. Conflict in the proof step loop: kept F2's change-event window (strictly after the request, DECISION F2-3) and F1's held-step skip (DECISION F1-6).
  - F4 `secops/fix-console-address` @ 86fbf978: docs only. Template versions stay distinct and consistent: discovery 2026-12-01 (F4), remediation 2026-12-01 (F3).
- **Added at the merge (F1's suggested rule):** a rotation's old-key delete is not offered for a user not tagged `authsec:key-rotation=true`. `oldKeyStatusTx` adds the refusal `key_rotation_not_enabled` with a sentence naming the tag, so `POST .../old-key/delete` and `/leaked-keys/:id/delete-old-key` answer 409 and the pending-change applier re-checks it. The reason: F3's role holds `DeleteAccessKey` only on opted-in users. Deactivation stays offered for every user. `docs/remediation-role.md` and DECISION F3-4 now name the old-key delete.
- **Tests adjusted for the combination:**
  - F1's test user is tagged, because the role creates keys only for opted-in users.
  - `TestF1PlannedRotationNeverDeactivatesByTime` also checks the untagged refusal: the delete is not offered, the request gets 409, and no request or delete is recorded.
  - `TestRemediationRotateIAMKeyNoSecretAnywhere`: F2's key-deactivation check assumed the timed deactivation. The test now checks that the rotation is proven with two offered steps, runs the held deactivation explicitly, then keeps F2's cutoff and late-event checks.
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_next*` databases only, `GOFLAGS=-p=1`, `TESTSUPPORT_PG_PASSWORD=unused`; reduced set on the lead's instruction):
  - `go build ./...` after each merge; `go vet ./...` and `go vet -tags integration ./tests/...` clean.
  - Unit tests pass: `internal/awsremediate/...`, `internal/agentcontain`, `internal/awsdiscovery`, `internal/agentruntime/...`, `internal/awsenforce/...`, `config`, `middlewares`, `routes`. In `services`, only the 7 known cgo/sqlite resource-server failures.
  - Integration (`secops_next` from the merged `001_bootstrap.sql`) passes: `TestF1*` (5), `TestF2*` (4), `TestF3*` (1), `TestRemediation*` (10), `TestExposure*` (3), `TestP2ContractEveryRouteFieldByField`, `TestP3T302CapabilitiesPolicyBlock`, and `TestC7|TestAgentContain|TestContainW2` (29).
  - `tests/igagraph` (B9) ok. IGA isolation check passes. Ratchet 70 (baseline 72).
  - Bootstrap parity passes (`scripts/bootstrap-parity-check.sh`, `BASE_REF=e85212bc`, `DB_PREFIX=secops_next_par`). It compares e85212bc's 001 plus the chain through 310, the merged 001 alone, a full runner pass, and the chain re-applied: 0 schema and 0 data differences.
  - Not run yet: `flows`, onboarding (F4's reserved-name test), other neighbouring suites, and the full integration package. These run once, after the land-first merge.
- **N1-N3 merged on top** (one `--no-ff` commit each). These tracks branched from e85212bc.
  - **Bootstrap:** each branch's block is appended byte-identical, in migration-number order: 310, then 350, 355, 360. Git's text merge interleaved the 310 and 350 blocks (F1's RLS/COMMENT tail landed after N1's block), so the file was rewritten as staging's bootstrap plus each branch's own tail.
  - N1 `secops/next-detection` @ bff8281e (migration 350). `second_person_answers` is a union of F1's three routes and N1's `/indicators/:id/expire`. N1's `Window.Bound` (the 15 KB bound, N1-2) also trims F2's R-KEY-NEW-PLACE attempt map `Window.Tried`. F2's refused-call rule is unchanged; N1 keeps that rule's 24 h key learning period (AS-206 still open).
  - N2 `secops/next-coverage-evidence` @ e8028c06 (migration 355): docs and bootstrap only. `docs/pr114-traced-paths.md` cites lines at N2's own tip, as it says; they are not re-anchored to this tree.
  - N3 `secops/next-correlation-exposures` @ cb05c483 (migration 360): docs and bootstrap only.
- **Checks after N1-N3** (fresh `secops_next3` from the merged bootstrap):
  - `go build`, `go vet ./...` and `go vet -tags integration` on tests/integration and tests/igagraph: clean.
  - Unit tests pass: `internal/agentruntime/...`, `internal/awsdiscovery`, services `N1|N2|N3|C4|Alert|Coverage|Correlation|Exposure|Case`, `controllers/platform`, `routes`.
  - Integration passes: `TestN1*`, `TestN2*`, `TestN3*` (3), `TestF1*`/`TestF2*`/`TestF3*`, `TestC4*`, `TestC5*`, `TestA2*`, `TestExposure*`, contract field-by-field, capabilities policy block.
  - B9 ok. Isolation passes. Ratchet 70 (baseline 72).
  - Parity vs e85212bc (chain through 360): 0 differences.
- **Staging merged in (2026-12-02)** after PR #117 (land-first, L1-L4) merged into `authsec-staging` @ 01d8ab34. The lead started the merge; the conflicts were resolved like this:
  - **Remediation (L3 x F1/F3): one in-flight machine.**
    - `RunHeldStep` now uses L3's intent columns (`intent`, `in_flight_at`, `attempts`) and `Engine.Reconcile`. Applied → applied. Not applied → written under a new intent. Unknown → the step goes to `needs_attention` (409 `remediation_needs_attention`); the rotation itself stays applied.
    - `Reconcile` gains `delete_access_key` (F1's op).
    - The executor and the sweep leave the held old-key steps to `RunHeldStep`. They claim any `waiting` step only to refuse it (F1-2: no timers), and L3's in-flight reconcile covers every other step.
    - The worker also reconciles held steps left `in_flight`.
    - L3's grace scheduling is dropped; F1 removed the timers.
    - F3's prepared-only guard moved into `ApplyIntent`, so every write path has it.
    - L3's tests were adapted to F3: prepared-only ops are refused before AWS, the attach targets the stack's deny-all policy, and the rotation users are tagged.
  - **Step state CHECK.** 341 (L3) rebuilt the CHECK without `held`. New migration **343** (`343_remediation_step_state_union.sql`, inside L3's 340-344 block; no branch uses 343) restores the union: pending, waiting, applied, skipped, failed, asked, held, in_flight, needs_attention. 310's CHECK also admits `needs_attention`, so 310 applies over a staging database that already has 341. The key-workflow gate now needs `310, 343` and checks that the CHECK admits `held` and `needs_attention`.
  - **Bootstrap.** Staging's 001 plus, in number order: 310, staging's 335-336 and 340-342 blocks, 343, staging's 345-346, then 350, 355, 360. Each block is verbatim; 310's block carries the widened CHECK.
  - **Detection.**
    - R-SECRET-SWEEP keeps N1's event-time body and citations, with L2's `NewAt` (set on a read of a never-read secret) and the declared secrets-sync quiet check, now done by event time: `NewAt` before the cited listing.
    - `Window` carries both L2's `NewAt` and F2's `Tried`.
    - The detect config carries N2's `ProfileRoles` and L2's `OwnAccounts`/`Automations`.
  - **Alerts.**
    - N2's instance-profile load sits before L2's orphan chain targets.
    - The alert update keeps L2's `over_cap_count` and F2's refused-to-succeeded title fix.
    - The cases gate head is `186, 193, 271, 285, 286, 345, 360`, with the columns `agent_case.revision` and `agent_case_alert.outcome_class`.
  - **Record.** L1's shared redactor (RedactFact/RedactResource/RedactEvent) runs first; N2's canonical JSON is then hashed. The log-query class is computed on the raw query before the parser redacts it.
  - **second_person_answers.** Staging's entries with their sentences, plus F1's three routes and N1's `/indicators/:id/expire`, each with a sentence.
- **N4 merged (2026-12-02)** (`secops/next-operations` @ b03f5bfe, migration 365).
  - The bootstrap ends with 365's block.
  - N4's copy of the console-client check (`controllers/platform/console_client.go`) is deleted. Both callers now use L1's `middlewares.GetAuthSecClient`.
  - The content of efca120e is applied: `agent_alert.unsuppressed` is dropped from the event vocabulary.
- **Final check (2026-12-02, tip after the fixes below).** Scratch Postgres 127.0.0.1:55250, `secops_next*` databases only, `GOFLAGS=-p=1`, `TESTSUPPORT_PG_PASSWORD=unused`.
  - `go build ./...`, `go vet ./...` and `go vet -tags integration ./tests/...`: clean.
  - Integration on `secops_next_final` (fresh from the merged bootstrap): 128 pass, 0 fail, 0 skip. The run covered every `TestL*`, `TestF*` and `TestN*` test; contract and capabilities (`TestP2Contract*`, `TestP3T302*`, `*Capabilit*`); `TestP3T320EventVocabularyMatchesWriters`; and the alerts, cases, containment, remediation and exposure suites (`*Alert*`, `*Case*`, `TestC4/C5/C7`, `TestA2/A4`, `TestAgentContain*`, `TestContainW2*`, `TestRemediation*`, `TestExposure*`).
  - `tests/integration/flows` passes, using database prefix `secops_next_flows`. `tests/integration/onboarding` passes, using `secops_next_onb`.
  - B9 (`tests/igagraph`) ok. IGA isolation passes. Ratchet 70 (baseline 72).
  - Bootstrap parity against `origin/authsec-staging` @ 01d8ab34, over the chain through 365: 0 schema and 0 data differences.
  - Unit tests pass: `internal/awsremediate/...`, `internal/agentcontain`, `internal/agentruntime/...`, `internal/awsdiscovery`, `config`, `middlewares`, `routes`, `controllers/platform`. In `services`, only the 7 known cgo/sqlite resource-server failures.
- **Fixed during the final check** (each a small commit):
  - The staging-merge resolution of `Execute`'s lease claim left one parenthesis open. Every remediation run failed with `syntax error at or near "RETURNING"`.
  - L2 x N1-5: D1 now runs for every principal, so External Secrets (a declared `secrets_sync` identity) opened a high D1 for every hourly read. A declared `secrets_sync` identity's read of a secret it has read before is now quiet and counted on the declaration. A secret it never read still alerts (`TestL2SecretsSyncQuietsRepeatD1`).
  - Tests aligned to the merged behaviour:
    - The p2 contract has N4's `write_recovery` fields.
    - Today's console without a preview revision gets 409 `second_person_required` (L1), never `preview_revision_required`.
    - The F1 test API sends the new console's header.
    - The L3 rotation tests opt their user in (F3) and deactivate the old key explicitly (F1).
    - The alert-isolation and C4 normal-day tests account for D1 on every principal (N1-5).
  - N1's indicator-expiry answer wrote `withPending` directly, so today's console got a 202 it cannot read. It now goes through L1's `answerPending`, like every other second-person route. The L1 unit test counts 24 routes and 14 call sites.
- **Open for the PR:** the C4 normal-day test now accepts exactly one D1 a day for an undeclared CI role that reads its deploy secret daily. N1-5 raises D1 on every secret read by design, and only a `secrets_sync` declaration quiets repeat reads. Whether a `ci_oidc` declaration, or a scoped suppression, should also quiet D1 is a product call.
- `docs/pr114-traced-paths.md` is re-anchored to this tree. Every `file:line` was mapped from N2's tip by diff and checked by text; two changed anchors were checked by hand: `record.go:133-141` and `detect.go:763`.

## 2026-12-01 — SecOps review fix F3, least-privilege remediation role (branch `secops/fix-remediation-role`)

From `secops/b3-integration` @ 885c167d (PR #114 head). Review of PR #114 §3: "the remediation role is admin-equivalent" (PutRolePolicy/PutUserPolicy on every role and user, policy-version writes on every customer policy, CreateAccessKey on every user). AS-208 (fixed), AS-209 (residual, open). No migration (block 320-324 unused). Local commits only, nothing pushed.

- **Template 2026-12-01** (`internal/awsdiscovery/authsec-aws-remediation-role.yaml`; table, before/after and residual risk in `docs/remediation-role.md`). The role only removes access: detach (never `/authsec/`), delete an inline policy, deactivate a key, attach the stack's OWN deny-all policy `AuthSecRetireDenyAll-<suffix>` (CloudFormation writes its document; `ArnEquals` exact ARN), RotateSecret without a `RotationLambdaARN`, the three exposure closes; CreateAccessKey/DeleteAccessKey only on users tagged `authsec:key-rotation=true`. Removed: Put{Role,User}Policy, CreatePolicy/TagPolicy/DeletePolicy, CreatePolicyVersion/SetDefaultPolicyVersion/DeletePolicyVersion, TagRole/TagUser, ListAccessKeys, DescribeSecret (unused), SetIdentityPoolRoles and iam:PassRole. New explicit denies: `NeverGrantPermissions` (every permission-granting IAM action, tags, sts:AssumeRole), `NeverAttachOtherPolicies`, `DenyDetachingAuthSecPolicies`, `ProtectAuthSecRolesByName` (`iam:*` on `AuthSecRemediation-*` incl. itself, `AuthSecCloudDiscovery*`, `AuthSecEnforcement*`, `AuthSecStream*`); `ProtectServiceRoles` is `iam:*`; the ManagedBy and `authsec:protected` denies cover every remaining write.
- **Writers** (`services/agent_remediation_least_privilege.go`, `internal/awsremediate/least_privilege.go`): detach, single-statement inline delete, rotate_secret, retire (new stack), rotate_iam_key (opted-in user), Cognito sign-up off, guests off, S3 BPA stay writes. Prepared on every stack: inline rewrite of a multi-statement policy, managed-policy rewrite, revert_snapshot, cognito_set_identity_pool_roles (reason `granting_write_prepared_only`), rotate_iam_key of an untagged user (`key_rotation_not_enabled`); retire on a pre-2026-12-01 stack (`remediation_template_outdated`). IaC-managed targets still get a PR. The engine refuses a prepared-only step (`prepared_only`) before AWS; every writer refuses to set a key Active (`ErrReactivateKey`, review §2 "no explicit refusal"); a write planned before F3 is refused at apply (`remediation_replan_required`).
- **Decisions** F3-1 (no document writes on any stack), F3-2 (retire = stack's deny-all; role cannot detach it), F3-3 (SetIdentityPoolRoles prepared: PassRole cannot be limited to the pool's roles), F3-4 (key-rotation opt-in tag, read from stored identity tags), F3-5 (pre-F3 writes refused at apply and by the engine). No permissions boundary: the explicit denies in the role's own policy already win over any later Allow and the role cannot change itself (`docs/remediation-role.md`).
- **Simulator** (`enforcetest`): `Null`, `ArnNotEquals`, `RolePolicyWith` (template parameters). The fake (`remediatetest`) resolves `NameSuffix=abcd1234` and creates the stack's deny policy, so a removed op fails a test as AccessDenied.
- **Tests.** `internal/awsdiscovery` TestRemediationTemplatePermissionsExact (every statement), TestRemediationTemplateSimulated (49 cases), TestRemediationTemplateCannotEscalate (AdministratorAccess on itself, inline Allow * on a user/group, a version of an arbitrary policy, SetDefaultPolicyVersion, boundary removal, CreateRole/PassRole, a key for itself or an untagged user, tag/untag, AssumeRole; self/discovery/enforcement/stream roles explicitly denied by name; no Allow names a granting action or an unconditioned attach/key write). `internal/awsremediate` TestRoleCannotEscalate (same attempts through the fake session), updated engine/C6 tests. Integration: TestF3RemediationRoleOnlyRemoves (new, with workspace-B 404s), and TestRemediation*/TestExposure* updated (retire on old vs new stack, revert prepared, key rotation opt-in, identity pool roles prepared).
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_f3` from `001_bootstrap.sql`, `GOFLAGS=-p=1`, `TESTSUPPORT_PG_PASSWORD=unused`): `go build ./...`, `go vet ./...` clean; unit `internal/awsdiscovery`, `internal/awsremediate/...`, `internal/awsenforce/...`, `internal/agentcontain`, `routes`, `controllers/platform`, `services -run "Remediation|TestC6|TestB3|TestA4|Capabilit"` pass; integration `-run "TestF3|TestRemediation|TestExposure"` 14/14 pass; neighbours `TestC7|TestAgentContain|TestContainW2|TestP2Contract*|TestP3T302|TestA4|TestB3|TestGovernanceTier|TestW5|TestPendingChange|TestApproval|TestA2|TestC5|TestAWSConnect` 62 pass. Ratchet 70 (baseline 72); IGA isolation check passes. No schema change, so no parity run. Nothing tried on real AWS (AS-209).
- **Open.** AS-209: UpdateUserPool / UpdateIdentityPool / PutBucketPublicAccessBlock / UpdateAccessKey cannot be limited by IAM to the direction AuthSec uses; the binding's `template_version` is recorded at setup, not read from the stack; lab check of the template. Customers on 2026-11-27 must update the stack to let AuthSec retire (their old role keeps its wide grants until they do; AuthSec no longer uses them).

## 2026-12-01 — SecOps review fix F1, leaked-key workflow (branch `secops/fix-leaked-key`)

From `secops/b3-integration` @ 885c167d (= merged PR #114, staging 4acd98f8). Review `REVIEW-pr114-full.md` §2 "Key workflows" (AS-204). Local commits only, nothing pushed. Migration block 310-314 (310 used; bootstrap tail `-- secops fix-leaked-key (310-314)`).

- **No key deactivation by time (DECISION F1-1).** `rotate_iam_key` now plans rotate + deactivate-old + delete-old; the last two are `held` steps that run only on an explicit request. `grace_hours` is still validated (today's console sends it) and schedules nothing. `awsremediate.DeactivateKeyStep` takes no due time.
- **Scheduled rows are refused (F1-2).** A step a lab database still holds `waiting` (the pre-F1 24 h deactivation) is never run: the executor/worker sets it `held`, writes why into the step's error and records `remediation.timer_refused` (with the old `due_at`). The sweep and Execute claim such remediations only to refuse them.
- **Planned rotation** (`GET /api/iga/v1/remediations/:id/old-key`, `POST .../old-key/deactivate`, `POST .../old-key/delete`): rotate → switch confirmed by CloudTrail (the new key's newest success is after the old key's newest, with CloudTrail received past it; F1-5) → deactivate (tier 4, `governance:remediate` now, no second person; F1-3) → delete (tier 4, pending change `remediation.delete_old_key`, a second person, no break-glass: 409 `second_person_required`; F1-4). Delete is offered only when the key is Inactive (the step or a C7 key stop), the new key is in use and no success signed by the old key after the deactivation's cutoff (earliest of step + grace and the stops' C7 cutoffs; CloudTrail received past it; F1-7); the applier re-checks all of it in the approving transaction. Held steps record `in_flight` (+ `after.attempt_started_at`) before AWS; a run that finds `in_flight` reads AWS first and writes only if the read shows nothing was done (compatible with L3's in_flight/reconcile). An approved deletion the process did not run is run by the worker. Held steps do not block the rotation's proof; they are listed as `offered` (F1-6).
- **Compromise recovery** (`/api/iga/v1/agent-runtime/leaked-keys`): `POST` {from: alert|case|key, access_key_id?, identity_id?, reason, stop?, revoke_sessions?} flags the key `suspected_compromised` and by default starts the C7 key stop and a sessions_before on the owner (F1-8; outcome per action); a second start returns the open workflow; a live key stop made earlier is taken over. `GET /:id` shows scope, stop (C7 scope/stop_state/evidence ids; sessions issued by the key: GetSessionToken → owner, AssumeRole → each role, with event ids), blast radius (C3 `AccessKeyReach`, C4 key summary, alerts and call event ids), fix (W8 rotation and the old-key status) and close (offer, refusals, pending change, evidence). Steps: `/stop`, `/sessions-stop` {identity_id?}, `/rotate` {handover_secret_arn} (W8 create), `/rotate/apply` (W8 apply), `/delete-old-key`. The workflow closes when the old key is deleted. Owner resolution: the alert's/case's cited identity (C7 stop source) or, from a key, the key's own calls / alerts in this workspace only (409 `key_owner_unresolved` otherwise). `GET /access-keys/:key` gains `compromise`.
- **Reactivation refused explicitly.** `awsremediate.RefuseReactivation` (every account the executor and the held-step runner write through), the live remediation writer, `agentcontain.RefuseReactivation` (every containment run) and the live containment adapter return `key_reactivation_refused` before AWS for any UpdateAccessKey Active.
- **Migration 310** (expand only): `agent_remediation_step` state CHECK = union + `held`, `in_flight`; `agent_leaked_key` (composite FKs to cloud_connector, cloud_identity (B20, SET NULL), agent_alert, agent_case, agent_remediation; one open per key) and `agent_leaked_key_stop` (→ agent_leaked_key, agent_containment); forced RLS on both; gate `KeyWorkflowStatus` (rotate_iam_key planning fails closed with 503 `key_workflow_unavailable` before 310).
- **Wiring.** Tier map (`remediation.old_key.deactivate`/`.delete` tier 4, `agent_leaked_key.start` tier 1; the step routes reuse `agent_containment.create`, `remediation.prepare`, `remediation.apply`), so A4 write recovery covers them; `SecondPersonAnswers` gains the three routes that can leave a change waiting; `/capabilities` `leaked_keys` and `remediation.old_key`; audit rows on every write; gov events `leaked_key.flagged`, `leaked_key.step`, `remediation.old_key_delete_requested`, `remediation.timer_refused`. B9 cases for `agent_leaked_key_connector_fkey` and `agent_leaked_key_identity_fkey` (integration-qualified).
- **Tests.** `internal/awsremediate` (delete op, refusal wrapper), `internal/agentcontain` (refusal wrapper), integration `TestF1*` (5: planned rotation never by time + switch + deactivate + second-person delete; scheduled row refused; leaked key from an alert end to end; delete refused without a second person and after an old-key success; every new route 404 for another workspace) with evidence through the stream endpoint and AWS through the remediation fake bridged into the containment engine; `TestRemediationRotateIAMKeyNoSecretAnywhere` updated (no timer).
- **Fixed on the way.** `RefuseReactivation` first hid C6's exposure reader/writer from the engine (its type assertions); the wrapper now keeps them (`TestExposureFixesCognitoS3AndPreparedUserDeletion` caught it).
- **Not done / open.** AS-205 (evidence is CloudTrail only; no GetAccessKeyLastUsed). Nothing tried against real AWS.

## 2026-12-01 — SecOps review fix F2, proof windows and detectors (branch `secops/fix-proofs-detect`)

From `secops/b3-integration` @ 885c167d (PR #114 merged into staging). Review of PR #114 (`wt/REVIEW-pr114-full.md` §2 "Stops and fixes", and the R-KEY-NEW-PLACE and classifier bullets of §2 "Detection"). Local commits only, nothing pushed. No migration.

- **Rule applied to every proof** (§7.1 "Rules for every stop"): only events whose EVENT time (never received_at) is after the applied time plus the measured skew count, so an event dated before the change but delivered after it never proves or fails anything; a refusal counts only for an action that succeeded before (C7-4).
- **Audit of every proof path** (before -> after):
  - C7 `internal/agentcontain/scope.go` `ScopedProof`, `verify.go` `Late`, `services/agent_runtime_contain_verify.go`, `agent_runtime_contain_scope.go` `containKeyReadbackTx` / `containKeyCallsTx`: already event_time `>` cutoff (contained_at, set after Apply's read-back, + C7-1 skew) and prior strictly before T. Unchanged.
  - Probe (`agent_runtime_contain_probe.go`): before: any allowed call set `effective=false` with no cutoff (l.164/192), so a probe before IAM propagation marked the stop not in effect for good; a refusal naming the policy proved an identity stop with no earlier success. After (DECISION F2-1): refused (409 `probe_not_possible`, `reason: before_cutoff`, `not_before`) until the cutoff, no AWS call (l.147); a refusal naming the policy proves only when the role's latest ListBuckets before T succeeded (l.192), and the proof cites that event; otherwise `inconclusive`.
  - Rollback (`agent_runtime_contain_job.go` `release`, `agent_runtime_contain_scope.go` `containRollbackTx`): before: `released_at` = the run's start, taken BEFORE the restore calls, and the cutoff used the skew measured at contain time. After (DECISION F2-5): `released_at` taken after the last restore (job l.1224); the cutoff = released_at + the skew measured at release, fixed in `verification.rollback_scope` (`containRollbackScopeTx` l.472, `containRollbackCutoff` l.488; releases before F2 fall back to the old rule).
  - Key stop re-apply (`agent_runtime_contain_job.go` `reapply`): before: the window restarted at the read-back that found the key Active plus the skew. After: at the re-application plus the skew (l.938).
  - W2 proof states and holds (`ProofStateOf`, `refreshContainProofTx`, narrowing) and A4 `stop_state.proof` (`services/agent_contain_stop_state.go`): derived from verified/effective/unverifiable only, no time window of their own; they follow the fixes above. Unchanged.
  - W8 change event (`services/agent_remediation_proof.go` `findChangeEvent`): before: `event_time >= since`, since = applied_at (or created_at) MINUS 5 minutes (l.127-130), and in prepared / PR mode any event of that name in the account (l.243-256). After: strictly after the request (l.148) and naming the step's target in the record's typed facts (`remStepFacts` l.322, `remFactsMatch`; DECISION F2-3).
  - W8 AuthSec-side records (`authSecProof`): `agent.retired` and `model_provider.rotate` were counted from 5 minutes before; now strictly after the request (l.498, l.526).
  - W8 key deactivation (`deactivate_access_key`): before: read-back only. After: §7.1 key row, `verifyKeyDeactivated` (l.426): no success signed by the key after applied + skew (`remediationCutoffTx` l.409), CloudTrail received up to the read (`containEvidenceCovers`), else inconclusive; a success after the cutoff = failed.
  - C6 Cognito sign-up off (`services/agent_remediation_exposure.go` `verifySignUpOff` l.548): before: window from 5 minutes BEFORE the change (proof l.127-130), any non-success counted as refused (l.559-571), pool matched on `body->'request_facts'` (the v2 record's key is `facts`). After: after max(applied_at, change event time) + measured skew; refused only when sign-up being off refuses it (DECISION F2-2), other failures set aside; failing before = the latest SignUp before the change was already refused; pool by `body->'facts'->>'user_pool_id'`.
- **R-KEY-NEW-PLACE** (`internal/agentruntime/detect/rules.go` `keyNewPlace` l.879): before: successes only (l.862). After: any outcome; "attempted and refused" vs "succeeded" in the detail, `evidence_result`, and the title (`agent_runtime_alerts.go` `agentKeyNewPlaceAttempted`, removed when a call from the place succeeds). DECISION F2-4: refused calls never teach a key's places; attempts are remembered in the key's rule window (`Window.Tried`, 24 h) so a sweep alerts once. Learning period and rate cap unchanged (residual AS-206).
- **Log-search classifier** (`internal/agentruntime/query_class.go`, moved out of `parse_facts.go` l.283-320): DECISION F2-6, whole tokens and phrases, a few suffix terms, prefixes at a token boundary, AWS key id shapes, Luhn-valid card numbers. Ordinary words alone (token, card, payment, bank, authorization) are not enough; `passwordless`, `*-free`, `*-less` are not the term. The pattern is still never stored.
- **Tests.** Unit `TestF2ClassifyLogQueryTokensNotSubstrings` (true and false positives), `TestF2LogSearchRecordKeepsClassNeverPattern`, `TestF2KeyNewPlaceFiresOnRefusedCalls`. Integration (real stream endpoint): `TestF2KeyNewPlaceFiresWhenEveryCallIsRefused` (all-AccessDenied ARTEX-like sweep, baseline not learned, then succeeded, workspace B empty), `TestF2ProbeCountsOnlyAfterTheCutoffAndForAnEarlierSuccess`, `TestF2LateEventsNeverDecideAStopOrItsRollback`, `TestF2KeyStopIgnoresASuccessDatedBeforeTheChange`; updated `TestExposureFixesCognitoS3AndPreparedUserDeletion` (late refusal, allowance, other reason, failing before), `TestRemediationPreparedWithoutRole` (another target, before the request), `TestRemediationRotateIAMKeyNoSecretAnywhere` (late success, cutoff, coverage, failure after), `TestRemediationRetireAgent`, `TestContainW2ProbeUsesOnlyAuthSecCredentials`, the PR-mode remediation test (typed facts).
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_f2` from `001_bootstrap.sql`, `GOFLAGS=-p=1`, `TESTSUPPORT_PG_PASSWORD=unused`): `go build ./...`, `go vet ./services/ ./internal/... ./tests/...` clean; `internal/agentruntime/...` pass; unit `internal/... routes controllers/... services` pass except the known environment failures (cgo sqlite: `internal/tenancy`, `internal/tokens`, `controllers/enduser`, the 7 resource-server tests in `services`; `controllers/admin` and `controllers/shared` need a `localhost:5432` database); integration TestF2*, TestC4*, TestC5*, TestC6*, TestC7*, TestContainW2*, TestAgentContain*, TestAgentRuntimeAlert*, TestB3*, TestExposure*, TestRemediation*, TestA2*, TestA4*, TestP2Contract*, TestGovernanceTier*, TestP3T302*, TestP3T320* pass at 717abad2; ratchet 70 (baseline 72, unchanged by F2); IGA isolation passes. No migration, so no B9 or parity run.
- **Open.** AS-206 (first-seen key silent 24 h; /24 network), AS-207 (a proven fix is not demoted; SignUp error code and `create_policy` matching unverified on AWS).

## 2026-12-01 — SecOps review fix F4, console address, passkeys, reserved names (branch `secops/fix-console-address` from `secops/b3-integration` @ 885c167d)

Review findings (SPEC-authsec-iga-backend §5.4; REVIEW-pr114-full.md §2 "One console variable", "Links", "Stream setup"). Local commits only, nothing pushed. No migration.

- **One console setting** (`config/console_address.go`): `IGA_UI_ORIGIN`, an origin (DECISION F4-1, F4-2). Validated at boot: production refuses http, an IP, a path/query/fragment/credentials (F4-3); elsewhere an invalid value is ignored. The effective setting and passkey mode are logged. It drives console links, CORS (added), the request-host allowlist (so an admin social login started on the console returns there), connector `redirect_after`, the Azure return and the GCP return (the GCP state now records a console origin), and the reserved console label. Unset: behaviour as before, except that BASE_URL's compiled default never makes a link (F4-9).
- **Console-relative links** (F4-10): on the console's address the `/iga` prefix is dropped (`/iga/policy` -> `/policy`); on the BASE_URL fallback paths are kept. Release requests get `links.console` = the containment page with `release=<request id>` (approvals inbox and the `containment.release_approval_requested` event).
- **Passkeys** (`config/passkey_domains.go`, F4-4): the hard-coded hosted domains are in one table (content unchanged: existing passkeys' RP IDs). Console ceremonies (admin and legacy WebAuthn handlers, SMS/WebAuthn status) use the app's RP ID: native under it, Related Origin Requests beside it (`GET /.well-known/webauthn`, startup WARNING with the URL), unavailable for IP/localhost RP IDs. AS-210.
- **Reserved workspace names** (`config/reserved_names.go`, `reserved_workspace_names.txt`, F4-5..F4-8): data file + `RESERVED_WORKSPACE_NAMES` + the console's label; look-alike fold (UTS 46, punycode, Cyrillic/Greek, 0/o, 1/i/l, rn/m, vv/w). 409 `workspace_name_reserved` at admin register, bootstrap and completion, uflow verify, the OIDC register paths, `CreateTenant`, `UpdateTenant` (rename) and custom domain registration (also the platform's own hosts). Existing ones are logged at boot (AS-211).
- **Stream setup**: the old `POST .../event-stream` no longer rotates (F4-11: enable semantics, deprecation headers kept). `stack_launched` is read with `cloudformation:DescribeStacks` per expected region (F4-12; SigV4 Query API, the SDK module is not a dependency); discovery role template 2026-12-01 adds `StackStatusRead`; `PermissionsVersion` does not move. AS-201 fixed.
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_f4*` databases, `GOFLAGS=-p=1`, `TESTSUPPORT_PG_PASSWORD=unused`): `go build ./...`, `go vet` (touched packages) clean; unit `config`, `middlewares`, `internal/awsdiscovery`, services `F4|A4|ConsoleLinks|EventStream|Azure|GCP` ok; `go vet ./...` clean; `tests/integration/onboarding` ok (incl. `Test_F4_ReservedWorkspaceNamesRefusedAtSignup`); `tests/integration/flows` ok (the event stream isolation test now rotates through `.../rotate`); `tests/integration` subset `A4|A1|Approval|Contain|EventStream|AWSConnect|Exposure|Governance` ok on a fresh `secops_f4_iga` (001_bootstrap.sql); `scripts/check-tenant-exempt.sh` 70 (baseline 72; base 885c167d is also 70, F4 adds none); `scripts/ci-iga-isolation-check.sh` passed. `controllers/admin` and `controllers/shared` unit packages fail at their TestMain/fallback DB (localhost:5432 with a password), as on the base.
- **Open questions for the reviewer**: see the F4 report (console route table, RP ID for custom-domain passkeys, ingress for `/.well-known/webauthn`, 409 vs 422, display-name check, old POST shape for today's console, template publication).

## 2026-12-01 — PR #114 review §2, N1 detection (branch `secops/next-detection`)

From `origin/authsec-staging` @ `e85212bc` (PR #114 merged). Migration 350. Local commits only, nothing pushed. Review: `REVIEW-pr114-full.md` §2 "Detection"; spec §3, §6.4, §6.5. Built to merge with F2 (`secops/fix-proofs-detect`: R-KEY-NEW-PLACE on refusals, log-search classifier) and L2 (`secops/land-alert-noise`: suppression, cap, automation, R-COGNITO-CHAIN, R-XACCOUNT); the one expected overlap is `secretSweep` (L2's `NewAt`/secrets-sync quiet check goes into the new body; `ListAt` is still kept).

- **Arrival order (N1-1).** R-REFUSED-SWEEP, R-SECRET-SWEEP, R-WRITE-DELETE, R-RHYTHM and D5 keep their events by event time (`detect.Window` entry lists, `windows.go`) and fire when any window of the rule's length that holds the event completes and did not before; idempotency by event id and the per-identity lock unchanged. A late, earlier poll event completes the stream's window.
- **Window size (N1-2).** Lists capped at 128 entries, pruned at 24 h, then `Window.Bound` drops the oldest entries across lists to fit 15 000 bytes; the scalar state is never dropped (was: wiped past 15 KB). Windows stored before N1 are upgraded on load.
- **Evidence cited (N1-3).** `Finding.Cites` (at most 50): the sweep cites its refusals, the secret sweep its listing and reads, write-delete PutObject and DeleteObject, R-RHYTHM its cycles' calls, R-MODEL-THEN-ACT the model call and the action, D5 its denials, R-FAST-PIVOT the issuing call. The alert stores a reference per cited id, read back from `agent_evidence_event` (`services/agent_alert_citations.go`); evidence keeps 25 + 25 references (was 5 + 20).
- **Learning period (N1-4).** D6-D8 only: the widened D3 (a new user's CreateFunction with a passed admin role fires on its first call), R-XACCOUNT and R-MODEL-THEN-ACT have none.
- **D1 (N1-5)** runs for every principal.
- **Titles (N1-6).** Refused anonymous S3 read / log search: "... attempted and refused" (failed otherwise: "... attempted"), back to the plain name when a successful call extends the alert; D5 "Attempted outside its grant and refused"; an identity without an AI label is "no agent label", never "not an agent".
- **R-RHYTHM (N1-7).** One call is a burst; n consecutive 20-60 s pauses within 10 s of each other fire (ARTEX's 48 s polling and its 1-14-call bursts); exponential, jittered and linear backoff do not.
- **R-INDICATOR (N1-8).** `agent_indicator_entry` (350, RLS): a workspace's IPs/CIDRs and user-agent patterns with source and expiry (at most 365 days). `POST /agent-runtime/indicators` tier 1; `POST /indicators/:id/expire` tier 3 through a pending change (`agent_indicator.expire`). `GET /indicators` lists the platform feed and the workspace's entries. The platform feed stays migration-only (no platform realm, AS-220); no ARTEX user agents are published, none seeded.
- **R-OFF-AWS-ROLE-CREDS (N1-9).** A failed ranges load is recorded and retried after 1 min, doubling, at most 1 h; coverage reads unavailable with the failure and next try, or degraded when a loaded copy goes 48 h unrefreshed while refreshes fail.
- **Checks.** `go build ./...`, `go vet` (services, controllers/platform, internal/agentruntime/..., tests/integration) clean. Unit: `internal/agentruntime/detect` (TestN1* 6 + existing), `internal/agentruntime/awsranges`, `services` TestN1* (titles, indicators, ranges worker) + TestC4*/TestA4*/TestAgentAlert*, `controllers/platform` TestA4*/tier. Integration (scratch Postgres 16 :55250, `secops_n1` from `001_bootstrap.sql`): TestN1LateArrivalSweepAndCitedEvidence and TestC4ARTEXFixturesThroughStreamAndPoll pass. Ratchet 70 (baseline 72); IGA isolation passes. Not run (lead: code first, focused tests only): C5/A2 suites, flows, bootstrap/schema parity, an integration isolation test of the indicator routes (the table is under forced RLS and every statement runs in `tenancy.InWorkspace`).

---

## 2026-12-01 — PR #114 review §2, N2 coverage and evidence (branch `secops/next-coverage-evidence`)

From `origin/authsec-staging` @ e85212bc (includes PR #114). Migration 355. Local commits only, nothing pushed. Scope: REVIEW-pr114-full.md §2 "Coverage and evidence"; SPEC-authsec-iga-backend §5.1, §5.2, §7.4, §8.

- **R-SECRET-SWEEP coverage (§5.2).** The rule now has its own need, `secret_reads`: a ListSecrets, GetSecretValue, BatchGetSecretValue, DescribeParameters or GetParameter(s) call recorded in the last 30 days. Without one the rule reads **unavailable** with the reason. It never reads degraded, and an unrelated List*/Describe*/Get* call does not count (DECISION N2-1). `read_only` now reads the record's `readOnly` flag (the name prefix only when the flag is absent). Only R-REFUSED-SWEEP uses it, and its absence degrades that rule.
- **Exact sources per rule (§5.2).** Each `detect.TelemetryContract` row names the management events it reads (`Events`). D3 and D5 now have their own rows. A connection covers a rule only when a receiving feeder delivers those events:
  - the scan's CloudTrail read within 8 days (the event history holds every management event, read-only included, and no data events); or
  - the event stream, when it forwards every management event or its selection names the events.
  An event group missing from every fed connection takes the row's missing state unless it only degrades the rule; missing from some connections is degraded, naming the accounts.
- **ForwardAllManagementEvents=false (§5.2).** The selection is parsed from the embedded template at runtime (`awsdiscovery.StreamSelection`, `AuthSecEventRule` `$or` branches without the `!If`), so it cannot drift from what customers deploy. DECISION N2-2: this base cannot read the stack parameter (no DescribeStacks, and no stored template parameters), so "forwards everything" is observed. It holds when the stream delivered, within 8 days, an event that no selection branch could have forwarded (`streamSelectionSQL`; an unstated readOnly or invokedBy counts as possibly selected). Otherwise the stream is selection-only, which fails closed. With the selection only and no scan read, these read degraded with the reason:
  - D3: PassRole through EC2, ECS and CloudFormation;
  - D5 and R-REFUSED-SWEEP: refusals outside the selection;
  - R-XACCOUNT: the EC2, RDS, SNS, SQS, RAM, ECR and Backup sharing calls;
  - R-RHYTHM, R-FAST-PIVOT, R-KEY-NEW-PLACE, R-OFF-AWS-ROLE-CREDS, R-MODEL-THEN-ACT, R-INDICATOR and R-COGNITO-CHAIN: calls outside the selection.
  D1/D2/D4/D6-D8, R-SECRET-SWEEP and R-LOG-SECRET-SEARCH stay available, because their calls are in the selection. AS-222 tracks reading the parameter.
- **EC2 PassRole (§5.1.3, §6.5).**
  - The EC2 PassRole calls are RunInstances, RequestSpotInstances (the profile nested in launchSpecification), AssociateIamInstanceProfile and ReplaceIamInstanceProfileAssociation (`agentruntime.EC2PassRoleCalls`). Other EC2 calls no longer keep a profile fact.
  - The record keeps the profile. Detection resolves it to its role(s) from the IAM scan's inventory (`cloud_identity.attrs.instance_profiles`; one RLS read per batch that attaches a profile; a bare name resolves only in the call's account; `loadInstanceProfileRoles`). D3 learns and names the role ("passed role R through instance profile P").
  - An unresolved profile is learned as `profile:<ref>`, and the alert says its role is not in the inventory. ECS's two passed roles are learned one by one.
- **raw_hash over canonical JSON (§5.1.2, §8 "Redacted export").**
  - `agentruntime.CanonicalJSON` defines the form: keys sorted by UTF-8 bytes, compact, `"` `\` and the controls escaped (short forms for \b \t \n \f \r, else `\u00xx`), everything else literal UTF-8 (`<>&`, U+2028 included), numbers as written, invalid UTF-8 and duplicate keys refused.
  - The record is hashed, stored and exported in this form.
  - The case export's `AgentCaseCanonicalJSON` is now the same function, so a record's body inside a bundle hashes to its `raw_hash` as it stands, and a body read from jsonb re-hashes after canonicalisation.
  - New rows are `record_version` 3. Version 2 rows keep their Go-encoding hash and still verify (`VerifyRecordHashVersion`).
  - Timeline and export entries carry `hash_algorithm` (`sha256/canonical-json`, `sha256/go-struct-json-v2`, `sha256/raw-record-v1`).
  - Migration 355 (bootstrap mirrored under `-- secops next-coverage (355-359)`) widens `agent_evidence_event_typed_len_chk` to admit 3. The evidence gate checks the constraint (head `170, 270, 355`), so a server without 355 fails closed instead of failing every insert.
- **Traced lines (§5.1.5, §9).** `docs/pr114-traced-paths.md`: for each producer (stream, poll, backfill, Azure, Kubernetes), the chain route → handler → parser → `Dispatch` → writer → allowlist/redact → canonicalise → hash → insert, with file:line; and for each §5.2 rule, its producer, exact events, consumer and missing state.
- **Tests (one focused test per item, as the lead asked):**
  - `services` TestN2RuleCoverageExactSources (items 1 and 2: R-SECRET-SWEEP unavailable without its reads; the selection-only stream degrades the listed rules with reasons that name the account and the services; forward-all observed or a scan read makes every rule available; two connections; the parsed selection; the selection SQL).
  - `internal/agentruntime/detect` TestN2PassRoleThroughInstanceProfileAssociation (item 3, through the real parser).
  - Integration TestN2EvidenceCanonicalHashRoundTripsThroughJSONB (item 4: through the evidence writer and Postgres jsonb, the export form, and a version 2 row still verifying).
  - Existing tests adjusted: TestC4RuleCoverageStates (facts type), c4_detect_test (version 3), and the a2_overview_test stream fixture now states `readOnly: true` (a real ListBuckets does; without it the record cannot prove forward-all).
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_n2*` databases, `GOFLAGS=-p=1`):
  - `go build ./...` and `go vet ./...`: ok.
  - `go test ./internal/agentruntime/...` and the three TestN2 tests: ok.
  - Ratchet: 70 (baseline 72), with no hit in a changed file. IGA isolation check: passed.
  - B9: `tests/igagraph -run TestB9` on `secops_n2_b9`, ok.
  - Bootstrap parity (`ORIG_REF=e85212bc`): b == c, c == c2, and a0 == a byte for byte (only 355 added). a != b only on `oauth_consent_grants.time_limited`'s column position: 301 at the base adds the column last on the numbered path while the bootstrap declares it mid-table. This predates N2, and N2 does not touch it.
  - Not run, by the lead's instruction: the neighbouring C4/A2/coverage/export integration suites.
  - Nothing was tried against real AWS.

## 2026-12-01 — PR #114 review §2, N3 correlation and exposures

Branch `secops/next-correlation-exposures` (from `origin/authsec-staging` @ e85212bc, which includes PR #114), migration 360 (block 360-364; bootstrap tail `-- secops next-correlation (360-364)`). Review `wt/REVIEW-pr114-full.md` §2 "Correlation and exposures"; spec §6.3, §6.6, §8. Local commits only, nothing pushed. The close path (L4 `secops/land-case-close`) is not touched; `touchAgentCase`/`linkAgentCases`/`agentCaseSelect` are unchanged here.

- **Medium for AWS (N3-1, `services/agent_case_correlation.go` matchAgentCaseSignals).** C5-2 dropped every medium tie between two alerts that each named a credential, so the same role re-assumed from the same IP only got a weak link. Now two different credentials of one identity tie MEDIUM (a suggested link, never a join, §6.6.2) on a shared literal IP or user-agent family, with `other_credential` in the matched indicators and the reason ("from a different credential"). AWS service host names (`lambda.amazonaws.com`) and the `aws internal` family tie nothing between credentials. The CI session vs the attacker's (another session, IP and tool) stays weak; C5's test keeps it out of the attacker's case.
- **Split by outcome (N3-2, `services/agent_runtime_cases.go` AgentAlertOutcome, agentCaseMemberOutcomeSQL, clusterAgentAlert; migration 360).** The new alert's class is its `evidence_result` (succeeded = success, attempted = attempt; none or `reported` = its rule's class). Each case member counts by its outcome WHEN IT JOINED (`agent_case_alert.outcome_class`, 360; NULL = before 360, read from evidence_result then rule): an R-INDICATOR alert raised on the refusals is extended by the very success that opens the next case, and must not make the refusals' case a success case (found by C5's stream test). A success joins the most recently active strong case that already got through before splitting from an attempts-only one (otherwise the attacker's later writes split again from the refusals' case). C5's phase-1 log search fixture is now refused (a succeeded search makes phase 1 more than attempts); refused records 8 -> 9. Cases gate head `186, 193, 271, 285, 286, 360`.
- **Operator confidence (N3-3).** Case confidence is `operator` when an alert is in it by a person's plain move (move, case from alerts, split: join_strength `manual`), then medium (accepted suggestion), unrecorded, strong. A moved alert records what it shares with the case (`matched`, computed in addAlertToAgentCase). The why per alert (`AgentCaseMemberWhy`, case view and alert attribution) names the operator's decision and who made it. The overview counts `operator`; `/capabilities` `case_correlation` adds `confidences`, `medium_across_credentials`, `split_by` (contract updated).
- **Public S3 (N3-4, `internal/awsdiscovery/s3_public.go` readAccountBlock, EvaluateBucketPublic; `services/exposure.go` evaluatePublicS3, RefreshExposures).** A refused or failed Block Public Access read (account or bucket) is unknown with its failed call (`read_error`), never "off". A door opens only on settings that were read; the verdict is public / not_public / unknown with `unknown_reasons`. The exposure evaluation re-evaluates every stored posture with the same function (rows stored before N3 with a refused account read are corrected without a rescan): unknown buckets are never public, never fixed on a guess (an existing exposure keeps its status, status reason "could not read on the last scan: ..."), and the refresh notes say "could not read whether N bucket(s) are public: <bucket> (<reason>)". No migration (account_block jsonb carries `known`/`read_error`).
- **Old keys (N3-5, evaluateOldKeys).** Old = the key's own create date (`cloud_secret.created_at`) more than 90 days ago; unused = last use more than 90 days ago. The W7 overdue_key finding is evidence only, and stands in for the age only when the create date was not collected (`age_source`).
- **Reach fallback (N3-6, `services/exposure_reach_fallback.go`, `services/exposure_reach.go`).** C3's reach is the source wherever it answers (installed at boot: InstallSecOpsWiring -> SetExposureReachSource(NewC3ExposureReachSource), B3-2). The fallback now applies unconditional explicit denies (own, group and boundary documents; a deny removes a grant only when it covers both the whole action pattern and the resource; on a crown jewel a `*` grant reads as the jewel's service) and the permissions boundary (attachment `boundary`: only what a boundary Allow covers survives, the narrower pattern kept). A boundary whose document was not collected or does not parse makes the reach unknown rather than over-approximated. Conditions and SCPs are still not evaluated, said in the notes.
- **Decisions** (in code): N3-1 medium across credentials (literal IP / UA family; service hosts and `aws internal` excluded); N3-2 split by outcome, case members by outcome at join (360); N3-3 `operator` confidence and the operator in the why; N3-4 unread BPA = unknown, re-evaluated from stored postures, never fixed on a guess; N3-5 key age from its create date; N3-6 fallback applies unconditional denies and boundaries, unknown when the boundary is missing.
- **Tests.** Unit: `services` TestAgentCaseMatchStrengths (re-assumed role from the same IP = medium; CI vs attacker = weak; service host = weak), TestBestAgentCaseMatches, TestAgentAlertOutcomeByEvidenceResult, TestAgentCaseMemberWhyNamesTheOperator, TestN3FallbackReachAppliesDeniesAndBoundary; `internal/awsdiscovery` TestN3RefusedBlockPublicAccessReadIsUnknownNotPublic. Integration (`tests/integration/n3_correlation_test.go`, `n3_exposures_test.go`): TestN3MediumSuggestionForReassumedRoleAndCIStaysWeak (suggestion, weak CI link, accept -> medium, move -> operator, whys, another workspace 404), TestN3SuccessAfterAttemptsByOutcome, TestN3OldKeyWithoutTheSweepAndUnreadBucket (workspace B sees nothing).
- **Checks** (scratch Postgres 16 at 127.0.0.1:55250, `secops_n3` from `001_bootstrap.sql` + 360): `go build ./...`; `go vet` services, internal/awsdiscovery, tests/integration clean; unit tests above pass; integration TestN3* (3), TestC5CaseCorrelationTimelineExportThroughTheStream, TestC5MediumIsASuggestedLinkAcceptRejectIsolation, TestAgentCasesClusteringRules, TestP3T302CapabilitiesPolicyBlock pass; ratchet 70 (baseline 72; `services/agent_case_correlation.go` is now an RLS file); IGA isolation check passes; schema parity: the committed bootstrap == the e85212bc bootstrap + 360 applied twice (pg_dump -s, 0 differences). B9 not run: 360 adds one nullable column, no table or foreign key. Not run (per the lead: focused tests only): the full integration package, flows, neighbouring suites. Nothing tried against real AWS (AS-190).

## 2026-12-01 — PR #114 review fixes, land-first branch (L1, L2, L4, L3)

Branch `secops/land-pr114-fixes` from `origin/authsec-staging` @ e85212bc (#114, plus #115 merged then reverted by #116; same tree as 6419e12e). Local commits only, nothing pushed. Migrations 335-336 (L2), 340-342 (L3), 345-346 (L4); `001_bootstrap.sql` = the 6419e12e bootstrap + L2's, L3's, L4's appended blocks, each byte-identical to its branch, in migration order.

- **Merges** (one `--no-ff` commit each, conflicts and resolutions in the messages): `secops/land-case-close` (L4, 36e3b100; no conflict), `secops/land-console-compat-redaction` (L1, f2efc1db; PROGRESS), `secops/land-alert-noise` (L2, 308c7141; bootstrap, `second_person_answers.go`, CLAUDE.md, ISSUES, PROGRESS), `secops/land-write-safety` (L3, 4e9201ae; bootstrap, CLAUDE.md, ISSUES, PROGRESS).
- **Joins between the tracks.** L2's `POST /agent-runtime/automation-identities` is a 20th second-person route: it gets an L1 `NotApplied` sentence and answers through `answerPending` (today's console gets 409 `second_person_required`); L1's unit test now expects 20 routes and 13 `answerPending` call sites. No CHECK is replaced by two tracks; each replaced CHECK (L2 `agent_detect_state_kind_check`, L3 `iga_operation_state_check`, `agent_remediation_step_state_check`, `agent_remediation_state_check`, L4 `iga_gov_notification_subject_kind_check`) keeps every earlier value. L2's, L3's and L4's new tests reach second-person routes only through helpers that send `X-AuthSec-Client` (`arCall`, `remAPI.do`).
- **Fixed on the merged tree.** `services/agent_automation_identity.go` (L2) is an RLS file (every statement in `tenancy.InWorkspace`/`InWorkspaceRead` or a caller's RLS transaction) but was not listed in `scripts/tenant-rls-files.txt`, so the ratchet counted 75 (baseline 72); listed, 70. L3 added `outcome_unknown`, `rerun_after`, `never_rerun` to `/capabilities` `console.write_recovery` without the contract: `TestA2CapabilitiesBatch3Blocks`, `TestP2ContractErrorEnvelopes`, `TestP2ContractEveryRouteFieldByField` and `TestP3T302CapabilitiesPolicyBlock` failed on "unexpected field"; the contract (`p2_contract_schemas_test.go`) now requires the three fields.
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_land*` only, `GOFLAGS=-p=1`, `TESTSUPPORT_PG_PASSWORD=unused`; reduced set as the lead asked, the full ~960-test package and the unit sweep were not run): `go build ./...`, `go vet ./...` clean. Integration on a fresh `secops_land` from `001_bootstrap.sql`, `-run 'TestL1|TestL2|TestL3|TestL4|Alert|Case|Contain|Remediation|TestA1|TestA2|TestA4|Contract|Capabilit|TestC4|TestB3|TestAgentAsk|TestPendingChange|TestApproval|TestAuditGovernance|TestW2|TestW5|TestAgentGateway|TestAgentIdentit'`: 110 top-level tests pass, 0 fail, 0 skipped (87 s); before the contract fix 4 failed as above. `tests/integration/flows`, `onboarding`, `flagsoff` (`-tags integration`, `TESTSUPPORT_PG_HOST=127.0.0.1`, prefix `secops_land_flows`): ok. `tests/igagraph -run TestB9` (`secops_land_b9`): both pass. `tests/igaisolation` ok; `scripts/ci-iga-isolation-check.sh` passes. Unit `controllers/platform`, `middlewares` ok. Ratchet 70 (baseline 72). Schema parity (`scripts/schema-parity.sh` logic on `secops_land_parity_*`): a database from staging's bootstrap @ e85212bc with staging's migration log (through 301) upgraded by this branch's runner (7 applied, 0 failed) == a fresh runner install (169 applied): 0 differences; the bootstrap alone == the fresh runner install: 0 differences. Forced RLS: every public table with `workspace_id` has RLS enabled and forced (332 tables), including `agent_automation_identity`.

## 2026-12-01 — PR #114 review fixes, L4 (case close rule)

Branch `secops/land-case-close` from `origin/authsec-staging` @ 6419e12e (PR #114 merged). The reviewer's §1.6 / land-first item 6: close was a single `UPDATE agent_case`. Migrations 345-346 (block 345-349; staging's highest was 301), appended to `001_bootstrap.sql` under `-- secops l4-case-close (345-349)`. Local commits only, nothing pushed.

- **The close rule** (`services/agent_case_close.go`). `POST /cases/:id/close` is one transaction under the workspace's case lock: 409 `case_changed` {revision, expected} when the caller's revision is stale; 409 `case_has_pending` {pending: [{kind release_request | pending_change | fix, id, subkind, state, target, containment_id, remediation_id, requested_at}]} while a release request of a stop the case holds or started (or names) is pending, a pending change targets one of its fixes (`agent_remediation:<id>`), or a fix is unfinished; otherwise it resolves every alert of the case still open/acknowledged/reopened with the case's outcome (through the alert transition, now `transitionAgentAlertTx` on the caller's transaction; the event payload names `case_id` and `via: case_close`), withdraws every live ask of the case (its own, about the case, or about one of its alerts), pins the evidence, closes the row and logs `case.closed` with `alert_ids`, `alert_outcome`, `ask_ids`. Answer: `data` = the case (as before) with sibling `changed` {alert_ids, alert_outcome, ask_ids} and `impact`; ETag = revision. The audit row carries the changed ids and the expected revision. Idempotency-Key is TierGuard's (tier map entry `agent_case.close` unchanged).
- **Case revision** (345). `agent_case.revision` (bigint, existing rows 1) is bumped by a BEFORE UPDATE trigger on every update of the row, so the rollback backend keeps it moving. Links (both cases) and suggestions (recorded, decided) now touch their cases. GET /cases/:id returns `revision` and `ETag`. Every case write (assign, notes, split, alerts, severity, close, reopen, suggestion accept/reject) takes If-Match (`"n"`, `W/"n"`, `n`; `*` = none) or body `revision`; malformed or disagreeing: 400. The case gate now needs 345 (`AgentCasesSchemaHead`).
- **Ask withdrawal notices** (346). A withdrawal (the close rule or `POST /asks/:id/withdraw`) queues an `agent_ask_withdrawn` notice to every channel/recipient the ask's notice was sent to (`SentGovNotificationsTx`); unsent notices still die at render. Plain notice (no buttons), webhook type `authsec.agent_runtime.ask_withdrawn`.
- **Impact** (`services/agent_case_impact.go`, the reviewer's "reach, controls, activity"): on the case detail and the close answer. reach: C3 reach per case identity/long-term key, summarised (state, reason, graph identity, `ReachSummary`, active stops; full walk stays at `/cases/:id/reach`); controls: active stops, every fix with `unfinished`, the pending list; activity: calls by the case's keys and complete sessions after its last alert's last event (counts succeeded/refused/failed, capped at 1000, newest 20 §5.1 records). Each part fails on its own (`available:false`, reason); the read never fails over it; the export bundle is unchanged.
- **Emptied cases** (`closeEmptiedAgentCase`, C5-9) close through the same rule as a duplicate; with something pending they stay open (the accept succeeds; logged).
- **DECISIONS** (in `agent_case_close.go`): L4-1 the revision rises on every update of the case row; alert, ask, stop and fix state are not case changes (the rule checks them itself); a write without a revision is unconditional (today's console, §5.0). L4-2 close still needs an outcome (400 since W3; today's console has no case screens, verified in Authsec-ui `origin/authsec-staging` `igaAgentRuntimeApi.ts`), so a close never writes `not_recorded`; case outcome -> the alert outcome of the same name. L4-3 active stops/holds do not block (a stop outlives its case; listed in impact); a pending release request does. L4-4 unfinished fixes = awaiting_approval, applying, pr_open (draft, prepared, pr_closed do not block). L4-5 reopen leaves alerts resolved and asks withdrawn. L4-6 an emptied case with something pending stays open. L4-7 withdrawal notices go where the ask was sent.
- **Tests.** Integration `tests/integration/l4_case_close_test.go`: resolve + withdraw + changed ids + notice + case.closed + audit + Idempotency-Key replay + case_closed on repeat + reopen + no-outcome 400 + stale If-Match/body 409 + malformed 400 + workspace B 404 (with and without If-Match) and untouched; case_has_pending for a release request, a pending change on a draft fix, an applying fix (each changing nothing), the active stop not blocking and shown in impact; 4 concurrent closes (one wins, one resolution per alert); an emptied case with a pending release stays open, stale accept 409. Unit: `services` TestL4* (outcome map, revision check, unfinished states, reason clipping), `controllers/platform` TestL4CaseRevisionFromIfMatchOrBody.
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_l4*`, `GOFLAGS=-p=1`): `go build ./...` and `go vet ./services/ ./controllers/platform/ ./tests/integration/` clean; unit `routes`, `middlewares`, `controllers/platform` pass, `services -run 'TestA1|TestA4|TestL4|Case|Ask|Alert|Tier|Vocabulary|Console|SecondPerson'` pass; integration (`secops_l4` from the new bootstrap) `-run 'TestL4|TestAgentCases|TestC5|TestC7|TestAgentRuntimeAlert|TestAgentAsk|TestA1|TestA2|TestA4|TestP2Contract|TestP3T302|TestAgentContain|TestRemediation|TestApproval|TestPendingChange|TestW5|TestW2|TestAuditGovernance|TestExposure'`: 79 tests pass, none skipped or failed (284 s); `tests/igaisolation` and `scripts/ci-iga-isolation-check.sh` pass; B9 (`tests/igagraph -run TestB9`, `secops_l4_b9`) passes; ratchet 70 (baseline 72). Parity: the 6419e12e bootstrap + 345 + 346 (each applied twice) == the new bootstrap (`pg_dump -s`, 0 differences). Not run: the full integration package, `tests/integration/flows`.

## 2026-12-01 — PR #114 review fixes, L1 (console compat, CORS, redaction)

Branch `secops/land-console-compat-redaction` from `origin/authsec-staging` @ 6419e12e (includes merged PR #114). Aditya's review of #114 (items 1, 2, 4 of "fix before it deploys"; SPEC-authsec-iga-backend.md §5.0, §5.1, §5.4 item 3). Local commits only, nothing pushed. No migration (highest on staging is 301; block 330-334 unused).

- **Item 1, today's console is never told a waiting change succeeded** (`ea16c772`, `9178d4d2`, `b8458fb9`; AS-212). `middlewares.GetAuthSecClient(c)` parses `X-AuthSec-Client` once per request and keeps it on the gin context. DECISION L1-2: accepted values are `iga-console/<version>` (product case-insensitive, version 1-32 of `[0-9A-Za-z._+-]`); anything else (no header, unknown product, malformed, repeated) is no client; the header changes an answer's shape, never what the caller may do. `answerPending` (`controllers/platform/console_contracts.go`) is now the only writer of the 19 second-person routes' answers (12 call sites; a source test pins that no handler calls `withPending` directly). DECISION L1-1 (overrides A1-2/A1-3 for clients without the header): a change that waits answers `409 second_person_required`, message = a per-route sentence (`SecondPersonAnswer.NotApplied`: what did not change) + "Your request is recorded and waits for another person to approve it in the approvals inbox.", `error.detail` = `pending_change_id`, `pending_kind`, `inbox`. The waiting request IS still created (it is real, listed in the inbox, approvable or withdrawable; not creating it would need a dry run in 19 services and leave today's console no way to ask); a repeat is bounded by each service's own rule (release: `409 release_request_pending`). `iga-console/<version>` keeps A4's 202/200 + `pending_change_id`/`pending_kind`; applied and break-glass answers are the same for both. The audit row keeps the domain status (202/200: the request was created). `/capabilities` `console.pending_answers` gains `client_header`, `client_values`, `without_header`. All 19 routes today answer 2xx without applying when they wait, so the rule applies to all 19. The integration helpers that assert A4's shapes (`arCall`, `pcCall`, `agwAdmin`, `agEnv.call`, `a4Call`, `histCall`, `askAPI.do`, `remAPI.do`, `aiAPI.do`) now send `iga-console/test`.
- **Item 2, CORS** (`ea16c772`): `X-AuthSec-Client` is in `CORSAllowedHeaders`; `TestL1CORSPreflightAllowsAuthSecClient` preflights GET, PUT and POST.
- **Item 4, redaction** (`98dd26f2`; AS-213). `agentruntime.RedactFact`, `RedactResource`, `RedactEvent` are the evidence record's redactor, shared: `NewEvidenceRecord` uses them, `agentactivity.FromCloudTrail` runs `RedactEvent` before copying anything (copies facts/resources, never changes the caller's event), `ParseCloudTrailRecord` redacts every fact and resource ARN it extracts. DECISION L1-3: SSM parameter names and secret ids/names are free text (`RedactFree`): the path, prefix and separators stay, credential markers, `key=value` pairs and 40-character secret-key shapes become `[redacted]` (`/app/token=ghp_...` -> `/app/token=[redacted]`); no hash of a redacted part is kept (a hash of a credential verifies it); in a Secrets Manager secret or SSM parameter ARN the name is redacted the same way, the rest of any ARN by `RedactMarkers` only, so ordinary ARNs are unchanged and still join to the inventory; names that differ only inside a redacted part count as one (resource baseline, R-SECRET-SWEEP). The planted-marker test also found evidence keeping a 40-character key inside a secret ARN (resources got `RedactMarkers` only); fixed by `RedactResource`.
- **Tests.** Unit: `middlewares` TestL1* (parse, context helper, CORS), `controllers/platform` TestL1EverySecondPersonRouteAnswersBothClients (19 routes x 4 header values x waiting/applied), TestL1SecondPersonAnswersGoThroughAnswerPending, TestL1ReleaseAnswerPerClient; `internal/agentruntime` TestL1* (parser, record agreement, ordinary names unchanged, copies); `internal/agentactivity` TestL1FromCloudTrailRedactsLikeTheEvidenceRecord. Integration (`tests/integration/l1_console_compat_test.go`, `l1_redaction_test.go`): alert settings, release (repeat, break-glass), suppression and audit retention through the real handlers for both clients, each with a workspace B (404, empty inbox); `TestL1PlantedMarkerNeverStored` sends markers in an SSM parameter name, secret ids, a role name and resource ARNs through the stream endpoint and the poll parser and checks `agent_activity_event`, `agent_evidence_event`, `agent_alert`, GET /evidence, /activity, /alerts and a case export (it fails on the old code: activity, evidence and both reads kept markers).
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_l1` and `secops_l1_full` from `001_bootstrap.sql`, `GOFLAGS=-p=1`, `TESTSUPPORT_PG_PASSWORD=unused`): `go build ./...`, `go vet ./...` clean; unit `middlewares`, `routes`, `controllers/platform`, `internal/agentruntime/...`, `internal/agentactivity`, `internal/agentcontain`, `internal/awsdiscovery` pass; ratchet 70 (baseline 72); `scripts/ci-iga-isolation-check.sh` passes. Unit `services` (TestA4|TestA1|TestA2|TestB3|TestC4|console links|tiers|redaction|evidence) passes. Integration on a fresh `secops_l1_nb`: TestL1* plus the neighbouring suites (A1, A2, A4, alerts and alert rules, containment, audit governance, history, gateway, asks, agent identity, activity, exposures, remediation, C3, C4, C5, C7, W2, W5, tiers, approvals, pending changes, P2 contract, P3 capabilities, B3, coverage, evidence): 114 top-level tests pass, 0 fail. The first neighbour run (before the asks/identity/remediation helpers sent the header) failed 6 tests, all on the expected 409; fixed in `b8458fb9`. `TestL1PlantedMarkerNeverStored` was run against the pre-fix code and fails there. Not run: the full `tests/integration` package (stopped for the usage limit), `tests/integration/flows`; no migration, so no schema parity run.
- **Next.** The review's items 3 (alert noise), 5 (write safety) and 6 (case close) are L2-L4. UI: the new console must send `X-AuthSec-Client: iga-console/<version>` on every call; today's console shows the 409's message as is.

## 2026-12-01 — PR #114 review fixes, L2 (alert noise)

Branch `secops/land-alert-noise` (from `origin/authsec-staging` @ 6419e12e), migrations 335-336, local commits only. Scope: Aditya's review of PR #114, item 3 / full review §1.3 ("allow suppression with a scope; keep the cap for every rule") and §5 (D2 on Cognito logins). AS-214 (fixed), AS-215 (open).

- **Scoped suppressions for every rule** (`services/agent_runtime_alert_suppression.go`, 336). A suppression names an identity (as before) or a scope: `principal_pattern` (glob over the role/user ARN) narrowed by `session_name_pattern`, `user_agent_product`, `oidc_provider` (`detect.Scope`). The forms are exclusive (CHECK), so a previous backend, matching by identity only, never widens a scoped row. DECISION L2-1: HarmfulOnSuccess rules may be suppressed only with a scope whose pattern names a literal account plus one narrowing, for at most 30 days, always by a second person (break-glass refused even for the only approver); an identity suppression of them is `400 suppression_scope_required`. Suppressed hits are stored, extended and counted (`hit_count`, `last_hit_at`); a hit only extends an alert of its own suppression and declaration (`agentAlertSameClassSQL`), so the role used from another client is never swallowed by a suppressed alert. The old "unsuppress on a harmful success" path is gone (it cannot happen). GuardDuty findings match suppressions too.
- **The cap for every rule** (DECISION L2-2, `agent_runtime_alerts.go` `agentAlertDailyCap`). Harmful rules no longer skip it; past the cap a hit is counted on the newest alert (`over_cap_count`, "N more"), within its class. One alert per credential below the cap (C5-1) stays for every rule: it is not a harmful-rule exemption but what keeps an attacker's key out of an automation's alert for case correlation.
- **Known automation** (`detect/automation.go`). Recognised as context (`agent_alert.automation`): Terraform/OpenTofu, CDK, CloudFormation (service role, `invokedBy`), GitHub Actions OIDC (`webIdFederationData`), External Secrets. DECISION L2-3: recognition never lowers a severity (a user agent is caller-chosen). Declarations (`agent_automation_identity`, 335; `services/agent_automation_identity.go`; `GET/POST /agent-runtime/automation-identities`, `POST .../:id/end`): `iac` lowers D3 to low or makes it quiet; `secrets_sync` makes R-SECRET-SWEEP quiet at its normal cadence (only secrets the identity read before); `ci_oidc` ignores hosted-runner network changes for R-FAST-PIVOT. DECISION L2-4: declaring is tier 3 through `pending_change` (kind `agent_automation.declare`, approved at `/pending-changes/:id/approve`), no break-glass; ending is tier 1. Quiet hits are counted on the declaration. DECISION L2-5: R-FAST-PIVOT for a GitHub Actions OIDC session fires only on a user-agent family new for the role, or a network new for it (unless declared), after the role's learning period.
- **R-COGNITO-CHAIN** (DECISION L2-6, replaces C4-10). The chain keys sign-ups by user pool (`resources[]` userpool ARN or `additionalEventData.userPoolId`), records each Cognito identity's first sighting with the pools its logins name (`agent_detect_state` kind `cognito_id`, 30 days), and fires only for credentials GetCredentialsForIdentity issued to a NEW identity of the signed-up pool. Unlinked: no alert. Principal-less Cognito calls now feed the chain.
- **R-XACCOUNT** (`internal/agentruntime/parse_sharing.go`). Shared accounts come from account fields only (EC2/RDS permission lists, SNS/SQS/RAM account lists, Lambda/KMS principals, AWS principals of Allow statements in resource and trust policies), never any 12-digit number; the workspace's connected AWS accounts are its own.
- **D2 Cognito** (review §5): `cognito_logins` is "false" only when the record states an empty logins map; a record without it states nothing, so D2 cannot fire on every app login. Every rule, D2 included, is suppressible with a scope.
- **Found**: `TestC4NormalDayRaisesNoNewHighAlert` passed vacuously: `agentruntime.ResetSinks` also clears the resolver, and the test re-registered sinks without it. Fixed (it now evaluates and still passes).
- **Tests**: detect `TestL2*` (recognition, scopes, D3 declared low/quiet, sweep cadence, GitHub OIDC pivot, own accounts), `TestC4CognitoChain` (new link), contract `TestC4TypedFactsPerService` (sharing fields, logins, pools); services `TestHarmfulDetectionSuppressionNeedsScope`, `TestAgentSuppressionSetMatch`; integration through the real stream endpoint `TestL2NormalAutomationDayRaisesNoNewHighAlert`, `TestL2HarmfulSuppressionScopedSecondPersonCapCountsHits`, `TestL2CognitoChainLinksByPoolAndNewIdentity`; `TestB3SuppressionAdmitsEveryDetection` and `TestAgentAlertSuppressions` updated to `suppression_scope_required`.
- **Not verified**: the CloudTrail fields L2 reads (AS-215); nothing against real AWS.

## 2026-12-01 — PR #114 review §2, N4 operations reservation, previews, retry time (branch `secops/next-operations`)

From `secops/land-write-safety` 4e9201ae (staging 6419e12e + L3). Review of PR #114 §2 "Write recovery and console contracts" (plan §5.4 items 1-2) and "Release". Local commits only, nothing pushed. Migration 365 (appended to `001_bootstrap.sql` under `-- secops next-operations (365-369)`). ISSUES AS-226 (fixed), AS-227 (residuals, open).

- **Reservation model** (`ecaa8a9a`, 365). `POST /api/iga/v1/operations {key?, method, path, body?, deadline_seconds?}` reserves an Idempotency-Key for the caller with a deadline (default 300 s, 10..3600) and the intended request's hash (computed as a write's); the write then runs under it. States: reserved -> in_progress -> completed / failed / outcome_unknown (L3), abandoned (deadline passed before the write started, or a reconcile read "not applied"), needs_reconciliation (in flight past the deadline AND its 5-minute stale window, DECISION N4-3), reconcile_failed. `GET /operations?mine=1` (cursor, limit 1..100) lists the caller's own; `GET /operations/:key` adds `reserved`, `deadline_at`, `rerun`, reconcile fields. DECISION N4-2: another person's key (same workspace) is `403 operation_not_yours` on read, write and reserve (A4's read test now expects it); another workspace's stays 404 and a write there is that workspace's own operation; a per-(workspace, key) advisory lock serialises the check and the insert. DECISION N4-4: per-route reconcilers (built in: containment release, fix apply; `services/operation_reconcilers.go`); errors retried 3 times then reconcile_failed. DECISION N4-5: `RunOperationReservationWorker` every 30 s (`AUTHSEC_DISABLE_OPERATION_WORKER`); reads and repeats also settle lazily. Header-only clients keep A4/L3 behaviour except the 403. Never re-run: in_progress, outcome_unknown, needs_reconciliation, reconcile_failed (409 `operation_outcome_unknown`, `operation.state` now the real state), abandoned (409 `operation_abandoned`).
- **Previews** (`fc59ed65`). DECISION N4-7: a request with `X-AuthSec-Client: iga-console/<v>` must send `preview_revision` on containment create (AWS levels) and fix apply (write-mode draft or failed fix), else `400 preview_revision_required`; today's console (no header) keeps A4-15. `controllers/platform/console_client.go` reads the header with L1's rules (DECISION L1-2) until L1's `middlewares.GetAuthSecClient` and CORS entry merge (AS-227).
- **Retry time** (`485c3cbd`). DECISION N4-8: containment detail (and every answer built from it, release included) and fix detail give each unfinished step `retry` {will_retry, next_retry_at, attempts, last_error, reason} and a containment its job's; never retried (will_retry false, next_retry_at null, reason `outcome_unknown`) for a fix step in needs_attention or a containment step in flight while the containment needs attention (L3), nor for a refused step or a failed fix (`needs_person`).
- **Tests** (`tests/integration/n4_operations_test.go`): `TestN4OperationReservationLifecycle` (reserve/again/conflict, write once + replay, deadline -> abandoned, in flight past deadline -> needs_reconciliation, reconciler error x3 -> reconcile_failed, unknown -> reconcile_failed, applied -> completed/reconciled, not applied -> abandoned; another person 403 on read/write/reserve incl. a header-only key; `?mine=1` paginated and own-only; workspace B 404, empty list, own operation), `TestN4PreviewRevisionRequiredForNewConsole`, `TestN4RetryTimeOnStopAndFixReads`.
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_n4` from the new bootstrap, `GOFLAGS=-p=1`, `TESTSUPPORT_PG_PASSWORD=unused`): build and vet clean; the 3 N4 tests pass, and the two write-recovery tests touching the rewritten `Begin` (`TestA4Idempotency*`, `TestL3WriteRecoveryNeverRerunsAnUnknownOutcome`) pass; ratchet 70 (baseline 72); `scripts/ci-iga-isolation-check.sh` passed; parity: base bootstrap (4e9201ae) + 365 twice == fresh bootstrap (pg_dump -s, CR-normalised, 0 differences). Neighbouring suites and B9 not run (per the lead; 365 adds no foreign key).
- **Next.** AS-227.

## 2026-12-01 — PR #114 review fixes, L3 (no repeat on unknown outcome) (branch `secops/land-write-safety`)

From `origin/authsec-staging` 6419e12e (PR #114 merged). Review of PR #114 §1.5 (plan §5.4.1, §7.1, §7.2) and §5 "the containment job's own re-apply after a crash". Local commits only, nothing pushed. Migrations 340-342 (appended to `001_bootstrap.sql`). ISSUES AS-216 (fixed), AS-217 (residuals, open).

- **Write recovery** (`2915f224`, 340). `iga_operation` gains `outcome_unknown` and `outcome_reason`. DECISION L3-1: only a 401/403/425/429 written before any external write is re-runnable ("failed"); a 5xx, a panic, 408, the server's deadline, a refusal after an external write, an operation in_progress past 5 min, and an answer whose record failed (retried, then marked) are `outcome_unknown`, never run again: a repeat is `409 operation_outcome_unknown` with the operation id, the reason and a reconcile hint. DECISION L3-2 (`internal/opsafety`, `middlewares.TimeoutMiddleware`): at the 120 s deadline the request is fenced (no new external write may start; its context is cancelled once no external write is in flight, never under one) and the handler's own answer stands; 408 only after a 60 s grace and never over an answer already written.
- **Fix runner** (`1177b578`, `d8240952`, 341). Every AWS step is recorded `in_flight` with its intent (op, target, expected end state, attempt, start; `rotate_secret`'s ClientRequestToken and versions before; `rotate_access_key`'s keys before, handover token, the new key id checkpointed before delivery) BEFORE the call. A step found in flight is reconciled by reading AWS (`awsremediate.Reconcile`, every op): applied -> readback, go on; not_applied -> written again (L3-4); unknown -> `needs_attention` + an ask (W4); undelivered key -> `needs_attention` with the proposed removal (deactivate + delete the new key, old key kept), run only when a person applies the fix again (tier 4, second person or break-glass); never a third key. DECISION L3-3: only a client-fault AWS answer is a definitive "not applied". DECISION L3-5: the executor's lease is renewed while it runs; its lapse means "reconcile", not "run again". `rotate_secret` reconciles by the version its token created and by rotation since the intent, never "rotation is enabled". RotateSecret and PutSecretValue send ClientRequestToken (a lost handover answer is retried with the same token).
- **Containment job** (`7e087f42`, 342). Each AWS/Entra step write is preceded by `in_flight_at` + intent; a step found in flight is reconciled first (`agentcontain.Reconcile`: Lambda concurrency, ECS desired and scaling, deny-all / model / source-identity / sessions_before / chain policies, access key; Entra by readback). DECISION L3-6: unknown sets `needs_attention_at` + an ask and the job writes nothing more; release (restore to the recorded before-state) or a new containment is the way out. Kubernetes steps are agent instructions taken once (not marked). The drift re-apply reads back right before writing; restores are set-to-recorded-value.
- **Tests** (fault injection: `remediatetest.Faults` Drop/Lose/Crash; a faulty containment fake): `internal/awsremediate` every op under lost answer / crash / dropped call / changed outside, and the reviewer's two examples verbatim (`TestL3RotateSecretCrashAfterRotateSecretRotatesOnce`, `TestL3RotateKeyCrashBeforeHandoverIsUndelivered`); `internal/agentcontain` every step kind; integration `TestL3WriteRecoveryNeverRerunsAnUnknownOutcome` (500, panic, deadline, refusal after a write, finish failure; workspace B 404), `TestA4IdempotencyInProgressAbandonedAndFailed` (abandoned is now 409, attempts 1), `TestL3Fix*` (crash with the lease held then lapsed; "a crash ends in key_limit" verbatim; lost, dropped, unknown; workspace B 404), `TestL3Contain*` (crash/lose: one write; unknown: needs attention, no write, release restores; workspace B 404).
- **Checks** (scratch Postgres 16 127.0.0.1:55250, `secops_l3*`, `GOFLAGS=-p=1`, `TESTSUPPORT_PG_PASSWORD=unused`): build and vet clean; parity base bootstrap + 340-342 (twice) == fresh bootstrap (pg_dump -s, CR-normalised, 0 differences); ratchet 70 (baseline 72); IGA isolation passed; unit and integration results are in the final report.
- **Next.** AS-217: verify ClientRequestToken semantics in the sandbox account; a person-resolved state for needs_attention; the review §2 reservation model.

## 2026-11-30 — SecOps batch 3, integration (branch `secops/b3-integration`; started 2026-11-27)

From `secops/c5-attacker-cases-b3` (PR #110 head 84bb1774 + C4 + C3 + C5). Local commits only, nothing pushed.

- **Merged** (one `--no-ff` commit each, conflicts and resolutions in the messages): `secops/c1-connect` (250-251), `secops/c2-agents`, `secops/c6-cognito-exposures` (265-267), `secops/a1-compat-inbox` (280). `001_bootstrap.sql` is rebuilt at every merge as the 84bb1774 bootstrap plus each track's block, byte-identical and in migration order (250, 260, 265, 270, 280, 285).
- **GuardDuty (C1 + C4).** Both tracks built a GuardDuty ingest path; C1's is kept (connect-gated, per-region heartbeats, `SetGuardDutyFindingSink`) and classifies with C4's parser; the seen mark is C4's finding key `guardduty:<id>:<updatedAt>`; C4's own consumer field is gone; `NewGuardDutyFindingSink` (C4's `ProcessGuardDutyFindings`) is the only consumer, installed by `InstallSecOpsWiring`.
- **Templates.** One discovery role 2026-11-27 with C3's ResourceTags, C2's Bedrock configuration reads and C6's ExposureReads (+ the DescribeUserPoolClient deny); `TemplateVersion` 2026-11-27 and `PermissionsVersion` = the shared 2026-11-27 (`ResourceTagsTemplateVersion`, `AgentConfigTemplateVersion`, `ExposureReadsTemplateVersion` all kept). Event stream 2026-11-27 carries C4's forwarded calls and C1's GuardDuty rule and StackSet launcher; the template test now lists C4's Cognito sources (it failed on the base). Remediation template is C6's alone.
- **Renames.** C6's fallback `ClassifyAction` -> `classifyActionFallback` (collided with C3's). C6's AS-185 -> AS-190.
- **Wiring** (`services/secops_b3_wiring.go`, `secops_b3_logsearch.go`): C3's classifier in C4's detections (DECISION B3-1: C3 wins where it knows the action, else C4's minimal class); C3's reach as C6's exposure reach (B3-2: only configured rows count; 404 = unknown; no graph row or graph unavailable = C6's fallback); C4's R-LOG-SECRET-SEARCH alerts as C6's log-search source, reading the log group from the cited evidence records (C4's alert evidence names none, so C6's default found nothing); C1's GuardDuty sink. Tests `services` TestB3*, integration TestB3ExposureReachUsesC3DeniesAndBoundaries and TestB3LogSearchExposureFromC4Alerts.
- **CHECK unions.** 271 now keeps `possible_ai_workload` in `agent_alert.subject_label` (152 admitted it; A3's 244 repairs 170/243). Every other CHECK replaced whole in 163-289 verified as a union (list in the commit).
- **Checks so far.** `go build ./...`, `go vet ./...` clean; `internal/awsdiscovery`, `internal/awsremediate`, `internal/agentruntime/...`, `controllers/platform`, `routes`, services TestB3*/C2/C6/A1/GuardDuty pass; integration (scratch Postgres 16 :55250, `secops_int` from `001_bootstrap.sql`) TestB3*, TestAWSConnect*, TestC4GuardDutyThroughStream, TestC4ARTEX*, TestC3IdentityReach, TestExposure* pass. Ratchet 69 (baseline 72): C1's `aws_connect.go` and the wiring files are RLS files. IGA isolation check fails on the base already (74 FAIL lines at 6cb9a5ac); the merged tree has 82 (+7 C2 `agent_inventory_aws.go`, +1 A1 `governance_approvals.go` naming `agent_containment_release_request`); A3 restructures the check.
- **Found, then fixed (295).** `agent_alert_suppression.detection` (166) admitted D1-D8 only while `detect.Valid` accepts C4's R-* rules: suppressing an R-* rule passed validation and failed the INSERT (500).
- **More merges** (2026-11-27/29): `secops/c7-stops-proof` (290); `secops/a3-ci-session` (staging merge: staging owns 163, the gateway `pending_change` is 171; AS-198 170/243 keep `possible_ai_workload`, 244; AS-199 245 + B9 cases + shrink-only `tests/igagraph/b9_staging_exemptions.txt`; Go CI workflow; `TESTSUPPORT_PG_HOST` harness; isolation restructuring via `services/workspace_registry.go`); `secops/c5-attacker-cases-b3` (medium indicators become suggested links, 286). Bootstrap: every track's appended block is byte-identical, in migration order (245, 250, 260, 265, 270, 280, 285, 286, 290, 295-296); A3's own edits (native_tokens `auth_code`, 171 comment, 170/243 labels, 244 note, 245) applied. Conflicts were CLAUDE.md, PROGRESS, `tenant-rls-files.txt`, `governance_approvals.go` (A3's `historyApprovalKind` + A1's `containment_release`) and the bootstrap; resolutions are in the merge messages.
- **IGA isolation on the merged tree.** C2's `agent_inventory_aws.go` and C5's `agent_case_investigate.go` named `iga_workload` / `iga_identity_accounts` in SQL; the three statements now go through `models.IGAWorkload` / `models.IGAIdentityAccount` (as A3 did), same filters and transaction (`fc02a3a9`).
- **B9 on the merged tree.** C6's four `cloud_*` tables were unclassified, eleven keys had no case and `cloud_cognito_identity_pool_role.identity_id` was a bare uuid. 296 keys it `(workspace_id, connector_id, identity_id) -> cloud_identity` ON DELETE SET NULL (identity_id) (the scan links only its own connector's identity; readers re-resolve by ARN); the tables are classified and every key has a case with builders. Nothing added to the staging exemption list.
- **295** replaces the suppression CHECK with exactly `detect.All`; `TestB3SuppressionAdmitsEveryDetection` suppresses every detection through the route (R-* rules 202, harmful-on-success 400, workspace B 404) and fails (500 per R-* rule) against 166's CHECK.
- **Full verification at `3d07876f`** (scratch Postgres 16 127.0.0.1:55250, `secops_int2*` databases, `GOFLAGS=-p=1`):
  - `go build ./...`, `go vet ./...`: clean.
  - `go test ./internal/... ./routes/ ./controllers/... ./services/`: 37 packages ok, 6 fail with 18 tests, all environment: sqlite needs cgo on this Windows build (`internal/tenancy`, `internal/tokens`, `controllers/enduser`, the 7 resource-server tests in `services`) or a `localhost:5432` database with a password (`controllers/admin`, `controllers/shared` AD sync). Base `84bb1774` fails the same 18 tests in the same 6 packages.
  - `tests/integration` (fresh `secops_int2` from `001_bootstrap.sql`): 950 pass, 2 skip, 1 fail: `TestP2EgatesE11HardBudgetsThroughTheRoutes` (the graph's time budget binds before the 500-node budget on this machine; fails on the base, as in batch 2). A first run was spoiled by a second copy of the script loading the same database at the same time (leftover-row errors); the rerun on a fresh database is the result.
  - `tests/integration/flows`, `onboarding`, `flagsoff` (`-tags integration`, `TESTSUPPORT_PG_HOST`): ok (195 pass, 1 skip). Found on 2026-11-30: with no password set the harness connected to the server's `postgres` database, not its own (AS-203); this run was in a fresh `postgres` database, so the result stands, but it was not where it claimed.
  - `tests/igagraph` (B9 guard and every B9/B20 case included): ok; 3 skips are the staged-schema gate tests that need `S0_DSN`/`S1_DSN`.
  - Schema parity (`scripts/schema-parity.sh` with `secops_int2_*` databases): source `secops_a3_prod`, the staging-built production-shaped database (115 migrations to 163, seeded). Fresh boot 160 applied / 0 failed; upgrade 45 applied / 0 failed; fresh == upgraded (12601 lines, 0 differences).
  - `scripts/check-tenant-exempt.sh`: 69 (baseline 72), quarantine 0. `scripts/ci-iga-isolation-check.sh`: passed.
  - Forced RLS: 330/330 workspace tables in the fresh database, 331/331 in the upgraded one.
- **A2 and A4 merged (2026-11-30).** `105709ef` A2 (`secops/a2-coverage-overview`, no migration): conflicts `tenant-rls-files.txt` (union), `agent_runtime_cases.go` (A2's `agentCaseConfidenceSelect` + C5's `pending_suggestions`), PROGRESS. `fec0c074`: the overview's inconclusive stops now leave out failed stops (`effective IS NOT FALSE`), which is C7's scope result and A4's `stop_state.proof` (DECISION A2-6 updated; `TestA2OverviewPartsAndIsolation` seeds a failed stop; `2715cf00` `TestB3OverviewInconclusiveAgreesWithStopProof` checks every level x proof state x effective). `e7ec76a1` A4 (`secops/a4-console-contracts`, migration 300, which had already merged this branch at `3d07876f`): unions in `/capabilities` (A2 `coverage`/`overview`/`approvals` + A4 `console`), the contract test, `tenant-rls-files.txt`, ISSUES (AS-191..195, AS-200..202 by id) and PROGRESS; the bootstrap auto-merged as this branch's file plus A4's 300 block (identical to A4's). `27efa510` A4's last docs commit.
- **Harness fix** (`bd17bad9`): `internal/testsupport` quoted no DSN value, so with `TESTSUPPORT_PG_PASSWORD` unset lib/pq read `password= dbname=x` as the password and every connection went to `postgres`; the 2026-11-30 flows run failed on the 2026-11-29 run's rows there. `pgDSN` quotes every value (`TestPgDSNReachesTheNamedDatabase`). The backend's own DSNs in `config/` have the same pattern (AS-203, open), so the suites still need a non-empty `TESTSUPPORT_PG_PASSWORD` (any value under trust auth). The scratch server's `postgres` database still holds those runs' schema and rows; it was left as is.
- **Final verification at `e7ec76a1`** (A2 + A4 in; scratch Postgres 16 127.0.0.1:55250, `secops_int2*` databases, `GOFLAGS=-p=1`):
  - `go build ./...`, `go vet ./...`: clean.
  - Unit (`./internal/... ./routes/ ./controllers/... ./services/`): 37 packages ok; the same 6 packages and 18 tests fail as on base `84bb1774` (sqlite without cgo; `localhost:5432` with a password).
  - `tests/integration` (fresh `secops_int2` from `001_bootstrap.sql`): 961 pass, 2 skip, 2 fail: `TestP2EgatesE11HardBudgetsThroughTheRoutes` (fails on the base too) and `TestP2IdetailPermissionsStatementCap` (504 `query_timeout` on the shared database after the full run; passes alone on a fresh `secops_int2_idetail`, as A1 found).
  - `tests/integration/flows`, `onboarding`, `flagsoff` (`-tags integration`, `TESTSUPPORT_PG_HOST`, `TESTSUPPORT_PG_PASSWORD=unused`, prefix `secops_int2_flowse`, at `bd17bad9`): ok, 195 pass, 1 skip.
  - `tests/igagraph`: ok (`TestB9ForeignKeyCatalogGuard` and `TestB9B20ForeignKeysRejectForeignRows` pass, A4's `iga_operation` key included); 3 skips are the staged-schema gate tests (`S0_DSN`/`S1_DSN`).
  - Schema parity vs `secops_a3_prod` (staging-built, production-shaped): fresh boot 161 applied / 0 failed, upgrade 46 applied / 0 failed, fresh == upgraded (12644 lines, 0 differences).
  - `scripts/check-tenant-exempt.sh`: 70 (baseline 72), quarantine 0. `scripts/ci-iga-isolation-check.sh`: passed.
  - Forced RLS: 331/331 workspace tables fresh, 332/332 upgraded.
- **Next.** Review of the integrated branch; AS-203; the staging FK follow-up (AS-199 list).

## 2026-11-27 — SecOps batch 3, a4-console (branch `secops/a4-console-contracts`; first pass)

From `secops/b3-integration` @ fa4c2484 (PR #110 head + C1-C6 + A1). SPEC-authsec-iga-backend.md §5.4, the contracts the new IGA console relies on. Local commits only, nothing pushed. Migration 300 (block 300-304; bootstrap tail `-- secops a4-console (300-304)`).

- **Item 1, write recovery** (`d3fea8e2`; CORS `8ea4f4dd`): `iga_operation` (300, RLS, PK workspace + actor + key). `TierGuard` runs every tiered write that carries `Idempotency-Key` once; the same key and request (method, path with query, canonical-JSON body hash) replays the kept answer (`Idempotency-Replayed: true`); another request under the key is `409 idempotency_conflict`; `GET /api/iga/v1/operations/:key` returns the caller's own operation (another workspace's or person's: 404). DECISIONS: A4-1 scope is (workspace, actor); A4-2 taken after auth, workspace and tier, before the route's permission; A4-3 a concurrent duplicate is `409 idempotency_in_progress` with `Retry-After`, an operation still running after 5 min is abandoned and re-run; A4-4 401/403/408/425/429/5xx are not kept (failed, re-runnable), every other answer is; A4-5 retention 24 h from the last change, purged lazily by the workspace's next operation; A4-7 an answer carrying a credential shown once (no-store, or a listed action) is never stored (`result_withheld 'secret'`, replay 409 `idempotency_result_not_kept`); A4-12 coverage is the tier map: the Policy product, GitHub integrations and review-queue decisions are declared not covered (AS-200). Fails closed (503 `idempotency_unavailable`) until 300 verifies.
- **Item 3, explicit second-person answers** (`918d903b`): DECISION A4-9: the 19 routes that can leave a change waiting (`services.SecondPersonAnswers`; 11 answer 202, 8 answer 200 as today's console expects) add top-level `pending_change_id` and `pending_kind` (the approvals-inbox id and kind; both null when nothing waits). Statuses and the legacy places of the id are unchanged. Contract tests: the enumeration against the tier map, and every `http.StatusAccepted` in controllers/platform classified (second person or async) with its count.
- **Item 4, links carry their workspace** (`8bfb9a90`): `services.ConsoleLink(ws, path)` builds every absolute console link (Slack, e-mail and webhook notices, tickets and paging, the SIEM payload, the Slack account link and install redirect) as origin + path + `ws=<workspace_id>`. DECISION A4-8: origin = `IGA_UI_ORIGIN` (an absolute http(s) URL), else `BASE_URL` as before; neither: no link. Exposures gain `fix_href` (`/iga/exposures/<id>?ws=`).
- **Item 5, stream setup never rotates by accident** (`7da4c087`): `POST .../event-stream/enable` (idempotent: a secret only when this call turned the stream on; one upsert, so concurrent or retried enables never rotate) and `POST .../event-stream/rotate` (active stream only, else 409 `event_stream_not_enabled`), both tier 1 and under write recovery. DECISION A4-6: the old `POST .../event-stream` keeps today's enable-or-rotate behaviour and shape and adds `Deprecation: true`, a successor `Link` and `meta.deprecated` (AS-202). `GET` gains `setup`: role_verified, first_scan, graph_published (account scope), stack_launched (seen by first delivery; AS-201) and events_received (per region), and `next`.
- **Item 6, attributed alert detail** (`2656d883`): `GET /alerts/:id` gains `attribution`: subject (C4 session key: access_key, session or principal), correlation (C5 case, join strength, matched indicators, reason, the case's links with their reason), window, the window's coverage (rule coverage at open, overlapping COV-01 silences, refilling gap backfills; available, degraded or unavailable) and calls succeeded / refused / failed plus `after_window`. DECISION A4-10: distinct event ids of exactly the subject on the alert's connector; falls back to the cited references (`complete: false`).
- **Item 8, partial fix results** (`9a5ad410`): remediation steps gain `status` (applied_confirmed, applied_not_confirmed, failed, or the stored state), `readback_error` and `recovery` {rollback, rotate, recreate or none; by; description}; the remediation gains `progress` (outcome and counts). DECISION A4-11: recovery is static per operation; a deactivated key is recovered by rotation, never reactivated.
- **/capabilities** `console` block: write_recovery, pending_answers, links, event_stream_setup, alert_attribution, fix_progress, pending_contracts (shape pinned in `p2_contract_schemas_test.go`).
- **Second pass (2026-11-29).** Merged `secops/b3-integration` @ 3d07876f (C7 stops and proof, A3 CI/staging merge, C5 suggested links, 295/296; `50db667b`): bootstrap = the tip's bootstrap byte for byte + the a4 block; B9 gains `iga_operation_workspace_id_fkey` (workspace anchor; the actor is text); the event stream's enable/rotate moved to `services/agent_event_stream_enable.go` so the file that reads `iga_publication` writes no shared table (IGA isolation check passes). Issue ids renumbered: a4's AS-192/193/194 are AS-200/201/202 (A2 owns 192-195, A3 198/199).
- **Item 2, previews carry a revision** (`12e1dd4a`): `POST /containments/preview` and `GET`/`POST /remediations` (write-mode drafts) answer `preview_revision` + `preview_expires_at`; `POST /containments {preview_revision}` and `POST /remediations/:id/apply {preview_revision}` answer `409 preview_stale` (detail.reason changed | expired, detail.preview = the new preview and its revision). DECISIONS A4-13 (stateless `pr1.<exp>.<HMAC>`, key derived from JWT_DEF_SECRET for this purpose, TTL 15 min; another workspace's, subject's or kind's revision never verifies), A4-14 (a stop's impact digest: subject, selection, target, workloads, capability, per level offered/refusals/stops/side-effect codes/step kinds, checked against a preview of the request as sent; a fix's impact: its stored plan while a write-mode draft), A4-15 (optional: today's console sends none; malformed: 400 `preview_revision_invalid`).
- **Item 7, stop state in three parts** (`12e1dd4a`): every containment (list, detail, create, release answers) gains `stop_state` {effect, proof, approval}, each with its own status; proof from C7's scope block for key / sessions_before / identity (operation, §7.1 rule, evidence ids, window, basis), the level's own proof state otherwise (`scoped: false`); approval from the newest release request. DECISION A4-16: no part is derived from another.
- **Second-pass checks** (secops_a4 rebuilt from the merged bootstrap; secops_a4_b9 for B9): `go build ./...` and vet clean; unit `routes`, `controllers/platform`, `services` (TestA4*, A1, console links, tiers, CORS, containment; only the known cgo sqlite test fails) pass; `tests/igaisolation` and `scripts/ci-iga-isolation-check.sh` pass; B9 (`tests/igagraph -run TestB9`) passes; integration: 65 tests (TestA4* incl. the 3 second-pass ones, A1, P2 contract, P3 capabilities, AgentContain, Remediation, C7, Exposure, AuditGovernance, History, Approval, PendingChange, AgentRuntimeAlert, AWSConnect, AgentIdentity, C5) pass; ratchet 70 (baseline 72). Parity: the tip's bootstrap + 300 (twice) == the merged bootstrap (pg_dump -s, 0 differences).
- **Checks** (scratch Postgres 16 at 127.0.0.1:55250, `secops_a4` from `001_bootstrap.sql`): unit `routes`, `controllers/platform`, `services` (TestA4*, TestA1*, TestConsoleLinks*, TestEveryTieredWriteRouteHasATier, CORS, event stream) pass; integration TestA4* (6 tests, a cross-workspace case in each), TestA1*, TestP2ContractEveryRouteFieldByField, TestP2ContractErrorEnvelopes, TestP3T302CapabilitiesPolicyBlock pass, and 56 neighbouring tests (remediation, exposures, audit governance, history, approvals, pending changes, alerts, tiers, gateway stop, Slack, asks, coverage, AWS connect, agent identity, containment, cases, C3-C5) pass. Schema: base bootstrap (fa4c2484) + 300 (applied twice) == fresh bootstrap (pg_dump -s, 0 differences). Ratchet 69 (baseline 72); the new SQL files are RLS files. Not run: `tests/integration/flows` (AS-182), the full integration package.

---

## 2026-11-27 — SecOps batch 3, a2-overview (branch `secops/a2-coverage-overview`)

From `secops/b3-integration` @ fa4c2484 (PR #110 head + C1-C6, A1; C7 and A3 not in this base). SPEC-authsec-iga-backend.md §7.4, §5.2, §8 "Source coverage", §9. No migration (block 305-309 unused). Local commits only, nothing pushed.

- **Coverage (`GET /api/iga/v1/coverage/sources`, `services/secops_coverage.go`).** DECISION A2-1: the unified read extends W1's route: `data` stays the heartbeat list unchanged; `aws` adds, per AWS connection, its stream setup and connect step, what feeds its CloudTrail rules (`trail`: stream | poll | none), each source (event stream, the scan's CloudTrail read, GuardDuty) with state receiving / silent / never_seen and measured skew p50/p95 (7 days), and the same per region; `rules` is every detection rule's state with its reason (null when available). The graph's `/coverage` (frozen §5 scan surfaces) and C4's `/coverage/rules` are unchanged. A state, never a percentage.
  - DECISION A2-2: a connection's CloudTrail reaches the rules through its stream while active and receiving within `silent_after`, else through a scan read within 8 days; all connections fed = available, some = degraded (naming the accounts), none = unavailable. A revoked stream is silent from its revocation (W1's own list keeps its rule). A quiet region never degrades a rule.
  - DECISION A2-3: GuardDuty is its own source, silent after 7 days without a finding; R-GUARDDUTY reads that (C4 used 30 days). AS-193: "off" and "nothing found" read the same.
  - DECISION A2-8: findings arrive only through the stream, so a stream that is off makes GuardDuty silent too (connection and region), and R-GUARDDUTY counts only connections whose stream is on.
- **Overview (`GET /api/iga/v1/overview`, `services/secops_overview.go`, `controllers/platform/secops_overview_controller.go`).** governance:read or discovery:read; read-only, no tier entry; no parameters (400); one `tenancy.InWorkspaceRead` transaction for the token's workspace. Parts: `cases` (open by severity, by C5 confidence and the matrix; the case list's own confidence expression, shared; capped at 10 000), `stops`, `approvals` (per inbox kind incl. `containment_release`, oldest, overdue break-glass reviews), `exposures`, `sources`, `rules`; lists capped at 20.
  - DECISION A2-4: each part fails closed on its own: exactly `{available:false, reason, code}`, no counts. Schema per part: cases = cases gate (150, 186, 285 columns); stops = 151 + 193 (`proof_state`, `target`); approvals = every inbox table (163-280); exposures = 265-267; sources = 170; rules = 170 + the alert schema. 503 `overview_unavailable` (every part's reason) only when no part is available.
  - DECISION A2-5: "new" exposures are open ones first seen in the last 7 days; open ones by severity beside them.
  - DECISION A2-6: an inconclusive stop is one not released with `proof_state` unproven or cannot_verify; only `proof_state` is read, so C7's richer stop state keeps working.
  - DECISION A2-7: silent sources are connection-level (a quiet region is not one); never_seen is counted apart.
- **/capabilities.** New blocks `coverage`, `overview` (each part's state), `approvals` (the inbox and its kinds). `reach` follows the graph gate its route serves behind (was always available). `detection_rules` reads unavailable with the evidence schema's reason, or when the rule read fails (was available with no rules). The contract (`p2_contract_schemas_test.go`) has shapes for every block; a rule's reason is null exactly when available. Existing keys unchanged.
- **Audit (167-168).** The chain covers every `audit_events` row; every batch-3 route a person calls writes one (exposure scan/accept/reopen, crown-jewel tag, event stream enable/rotate/revoke, containments, cases, approvals reviews, pending-change approve/reject). Fixed: the crown-jewel route's row is `crown_jewel_tag_change_requested` (it only requests; no row when unchanged); `exposure.accept` carries the pending change id. Gaps: system transitions are not chained (AS-192); the tag route answers 200 for a pending change (AS-195).
- **Tests.** Unit: `services` TestA2* (6), `controllers/platform` TestA2OverviewRouteGuards. Integration (`tests/integration/a2_overview_test.go`): coverage through the real stream endpoint, then the stream off (stream and GuardDuty silent, rules unavailable, same on /coverage/rules and /capabilities, counted on the overview), the overview's parts with workspace B reading nothing of A's, /capabilities' batch-3 blocks in the contract. On scratch Postgres 16 (127.0.0.1:55250, `secops_a2` from `001_bootstrap.sql`): TestA2* 3/3 pass; with `-run "TestA2|TestC4|TestAWSConnect|TestA1|TestExposure|TestP2ContractErrorEnvelopes|TestP3T302CapabilitiesPolicyBlock|TestW5|TestC5|TestC3IdentityReach"` ok; unit `services` (TestA2|TestB3|TestC6|TestA1), `controllers/platform`, `routes` ok. The run found `/coverage/sources` times in the session's zone (+05:30); all are UTC now. Ratchet 69 (baseline 72): `secops_coverage.go` and `secops_overview.go` are RLS files (`scripts/tenant-rls-files.txt`). Full integration package, flows and schema parity not run (no migration).
- Open: AS-192 (system transitions outside the chain), AS-193, AS-194 (skew measured on fixtures only), AS-195.

## 2026-11-27 — SecOps batch 3, a1-compat-inbox (branch `secops/a1-compat-inbox`)

Scope as narrowed by SPEC-authsec-iga-backend.md §5.0 and §7.3 (AWS only; the agent gateway out of scope). Migration 280 (block 280-284). Local commits only, nothing pushed.

- **Release compatibility (§5.0).** Checked against today's console, `Authsec-ui` `origin/authsec-staging` `src/app/api/igaAgentRuntimeApi.ts:603` (`transitionAgentAlert` sends `{reason}`), `:612` (`putAgentAlertSettings`, any 2xx is saved), `:646` (`releaseContainment` reads `data` as a `Containment`); `useArAction` unwraps and shows the backend's error message.
  - DECISION A1-1: `POST /alerts/:id/resolve` without an outcome resolves with `outcome = 'not_recorded'` (migration 280 widens `agent_alert_outcome_check` and `agent_alert_transition_outcome_check`; expand only). Never inferred; a client cannot name it (400); the outcome mix leaves it out (`socOutcomeMix`'s alert path). The fallback goes in a later contract release.
  - DECISION A1-2: `PUT /alert-settings` that loosens: 202, `data` = the still-active settings, `pending_version` (the proposed version) beside it; `change` kept.
  - DECISION A1-3: `POST /containments/:id/release` answers `{data: <containment>, release_request, applied, meta}`. Still never released without a second person (or the sole approver's break-glass). Only this route changed shape; hold release and the decision routes keep `{data: {release_request, containment, applied}}`.
- **Approvals inbox (§5.0 merge-gate).** Traced: producer `AgentContain.RequestRelease` (`services/agent_runtime_contain_holds.go`, called by `Release` and `ReleaseHold`, inserts `agent_containment_release_request`), authorization `requireApproverTx`, inbox query. The trace found gaps, fixed first:
  - DECISION A1-4: release requests follow the shared rule (`second_person.go`). Before, a release applied alone whenever no OTHER user held `governance:approve`, so a requester without it (or an automation identity, `/release` being tier 1) released alone; approvers were not checked for case subjects or automation. Now break-glass only for the workspace's only approver (`BreakGlassAllowed`, never automation; otherwise the request waits); approve and review use `CheckApprover` (`ConcerningIdentities` of the contained identity, `ConcerningCases` of the held case); reject uses `CheckRejecter`. Error codes are the shared ones (`self_approval` replaces `second_person_required`).
  - DECISION A1-5: the inbox lists kind `containment_release` (subkind `containment_release` | `hold_release`, `containment_id`, `case_id`, links under the containment); break-glass releases are listed for review, raised by the overdue worker, and reviewed through `POST /approvals/reviews/containment_release/:id` (delegates to W2's review). Gateway holds are not a kind (out of scope). Case holds are not a kind: adding one is a one-person tier-1 action; releasing one is a release request.
  - DECISION A1-6: no new `/capabilities` key: the compat behaviour is a contract, the closed capabilities schema is A2's, and `GET /approvals` already answers `meta.kinds`.
- **Responder routing of alerts, cases and containments: not built** (§7.3: owners off; only asks go to responder groups, which exists). Nothing to revert.
- Tests (private Postgres 16 cluster on 127.0.0.1:56741, database `secops_a1`, loaded from `001_bootstrap.sql` + 280; Docker hung, the shared :5432 server's credentials not found): unit `services` TestA1* (inbox kind and links, outcome mix excludes `not_recorded` on a shadow temp table), `controllers/platform` TestA1ReleaseAnswerKeepsDataAsTheContainment; integration TestA1* (5, each with a workspace B: 404 and empty inbox), W5 inbox/review/automation/case-subject tests, the W2 and containment suites (the lab's author is now the sole approver so break-glass still applies), alert rules tests. Full `tests/integration` package: 809 pass, 3 fail: `TestP2EgatesE11HardBudgetsThroughTheRoutes` (graph time budget binds first on this machine; fails on the base too, as in batch 2), `TestP2IdetailPermissionsStatementCap` and `TestP2RDetailOptionalWork` (a connection timeout under load; both pass alone on a clean database). Schema parity: fresh bootstrap == old bootstrap + 280 (pg_dump, 0 differences). Ratchet 69 (baseline 72). `tests/igaisolation` fails on the base already (69 lines); this branch adds one (`governance_approvals.go` names `agent_containment_release_request`); A3's script (`secops/a3-ci-session`) passes on this tree.
- Open: the §5.0 rehearsals (console against the new backend, rollbacks) need a scratch stack; the old console still toasts "Release started" on a pending request (UI text, backend cannot change it).
## 2026-11-27 — SecOps batch 3, c6-cognito-exposures (branch `secops/c6-cognito-exposures`)

Scope per `SPEC-authsec-iga-backend.md` §6.3 (exposures), §7.1 (Cognito row), §7.2 (fixes). The CloudWatch log-content scanner of the first brief was dropped by the spec change: no AuthSec role reads log content.

- Migrations 265 (Cognito inventory: user pools, identity pools, pool -> role links with audience `anonymous_internet` / `self_signup_users` / `authenticated_users` and the role's `cloud_identity`), 266 (`cloud_s3_public_access`, `exposure_scan_state`, `exposure`), 267 (remediation kinds for the fixes). All under RLS; mirrored at the end of `001_bootstrap.sql`.
- Discovery template 2026-11-27 (`ExposureReads`): exactly `cognito-idp:ListUserPools`, `DescribeUserPool`, `cognito-identity:ListIdentityPools`, `DescribeIdentityPool`, `GetIdentityPoolRoles`, plus `s3:GetAccountPublicAccessBlock`, `GetBucketPublicAccessBlock`, `GetBucketPolicyStatus`, `GetBucketAcl`, `GetBucketLocation`; `cognito-idp:DescribeUserPoolClient` hard-denied (it returns a client secret). Older stacks: exposure surfaces `not_collected`, nothing called.
- Remediation template 2026-11-27 gains only `cognito-idp:UpdateUserPool`, `cognito-identity:UpdateIdentityPool`, `SetIdentityPoolRoles`, `iam:PassRole` to `cognito-identity.amazonaws.com` only, `s3:PutBucketPublicAccessBlock`; all of them denied on `authsec:protected=true`.
- Exposure scan worker (own lease, every 6 h or `POST /exposures/scan`), evaluation of five kinds with what each reaches and the fix: `cognito_unauthenticated_role`, `cognito_self_signup`, `public_s3_bucket`, `old_access_key` (W7 overdue_key or 90 days unused, only on identities reaching a crown jewel), `log_group_searched_for_secrets` (from `R-LOG-SECRET-SEARCH` alerts, labelled observed attacker interest).
- Routes `/api/iga/v1/exposures` (list with kind/account/severity/status, `/:id`, `/cognito`, `/scans`), `POST /exposures/scan` (tier 1), `/:id/accept` (tier 3, pending change `exposure.accept`), `/:id/reopen` (tier 1). `/capabilities` block `exposures`.
- W8 kinds `cognito_disable_self_signup`, `cognito_disable_unauthenticated`, `cognito_set_identity_pool_roles`, `s3_block_public_access`, `iam_delete_user` (prepared only; its apply asks a second person, pending change `remediation.approve_prepared`). Each step keeps before-state, readback and a prepared rollback. Sign-up off is proven only by a refused `SignUp` after the change; otherwise applied and inconclusive.
- Decisions C6-1..C6-10 are in code comments: separate worker (1); partial reads never remove rows (2); per-scan caps, partial beyond (3); BPA semantics (4); UpdateUserPool sends every setting back (5); never delete a user (6); reach fallback over-approximates (7); accepting is tier 3 (8); guests-off is the default identity-pool fix (9); creation evidence shown, not required (10).
- Checks: `go build` of all non-script packages, `go vet` on touched packages, unit tests (`internal/awsdiscovery`, `internal/awsremediate`, `services -run TestC6`, `routes`) pass; ratchet 69 (baseline 72). On a scratch Postgres 16 (127.0.0.1:55250, database `secops_c6` loaded from `001_bootstrap.sql`): `go test -p 1 ./tests/integration/ -run TestExposure` passes (3 tests, cross-workspace cases included), as do `-run "TestRemediation|Tier|Capabilit|PendingChange|Approval"`, `TestP2ContractErrorEnvelopes` and `TestP3T302CapabilitiesPolicyBlock`. The run found three bugs, fixed in `1a9f806e` (an id scanned into a `uuid.UUID`; `target_kind` and step `op` values with a digit, which 230's `[a-z_]` CHECKs refuse). Schema parity (a copy of `scripts/schema-parity.sh` with `secops_c6_*` databases; source = the `84bb1774` bootstrap with its migration log): the upgrade applies 265-267 only, and fresh == upgraded. Nothing tried on real AWS (AS-190).
- Depends on: C3 (reach service, `SetExposureReachSource`), C4 (`R-LOG-SECRET-SEARCH` alerts, `SetLogSecretSearchSource`), §5.1 typed Cognito request facts (the SignUp match).
## 2026-11-27 — SecOps batch 3, c2-agents (branch `secops/c2-agents`)

- C2 "See" (SPEC-authsec-iga-backend.md §6.2, AWS only), local commits only, nothing pushed. No migration (block 255-259 unused): collection lands in `cloud_workload.attrs`.
- Trace (spec §10 item 1): Bedrock agents and AgentCore runtimes are aliased to a W7 agent with no activity needed. `internal/igagraph/project.go:552-559` classifies both `provider_native_agent` on insert; `agent_identity_link` rule 1 (`migrations/master/177_agent_identity.sql:217-232`) gives every such `iga_workload` an agent; it is called after every projection (`services/iga_projection_service.go:400` -> `mirrorAWSAgents` -> `services/agent_instances.go:174`) and by the 15-minute sweep (`services/agent_hygiene.go:65`). Gaps: no alias while the graph is off or for an agent whose first GetAgent failed (not projected); the list below still shows those rows, keyed by their cloud_workload id.
- Collection (`internal/awsdiscovery/bedrock_config.go`): Bedrock action groups (executor Lambda ARN, schema source kind, function names; never schema bodies or instructions), knowledge bases with storage type and data source kinds, guardrail, idle session TTL, orchestration; AgentCore runtime network mode, protocol, inbound authorizer, workload identity and the gateway ids its environment names. Discovery template 2026-11-27 grants ListAgentActionGroups, GetAgentActionGroup, ListAgentKnowledgeBases, GetKnowledgeBase, ListDataSources, GetDataSource (`PermissionsVersion` follows, so older stacks read outdated).
- One AWS agent list from W7: `GET /api/iga/v1/agent-identities?provider=aws` (filters label, kind, account, region, connector_id, identity_id, has_activity; cursor/limit) and `GET /agent-identities/:id?provider=aws` (full configuration, by agent, cloud_workload, iga_workload or identity id; another workspace's id 404). The plain W7 detail gains an additive `aws` block; the plain list is unchanged. Rows: kind, label, account, region, execution role and its access keys (with last used), configured and observed models, providers contacted, tools (action groups, built-ins, gateway targets), knowledge bases, guardrail, DNS/flow destinations, last activity, open alerts and cases. Gated on 147-149/160/161/177 (503 `agent_inventory_unavailable`), declared as `/capabilities` `agent_inventory`.
- Decisions: C2-1 the view lives on `/agent-identities` (spec), not a new route; C2-2 a failed configuration read is the agent's (`agent_config_errors`, list flagged incomplete, previous list kept by `workloadAttrsMerge`), never the surface's; C2-3 runtime environment values are scanned in memory for an AgentCore gateway endpoint or ARN and only gateway ids are kept; C2-4 configuration is read for the version GetAgent returns (DRAFT), not per alias; C2-5 rows are de-duplicated by W7 agent id, led by a Bedrock agent, then a runtime, then a classified workload.
- Checks: `go build ./...`, `go vet` on touched packages; unit tests `internal/awsdiscovery`, `controllers/platform`, `routes`, services `TestC2*` pass (services package: only the known sqlite/cgo `TestCreateResourceServer_*`/`TestValidateResourceServer*` fail, unrelated). Integration `TestC2*` (list, filters, paging, detail, W7 aws block, merge, attrs merge, two-workspace isolation) pass; full `tests/integration` run: only the known `TestP2EgatesE11HardBudgetsThroughTheRoutes` and `TestP2IdetailPermissionsStatementCap` failed besides a merge-lead ordering flake in `TestC2AWSAgentRowsMergeByAgentID`, fixed after. Ratchet 69 (baseline 72). IGA isolation check: only the pre-existing `services/agent_coverage.go` failures.
- Not verified: anything against real AWS (all clients are fakes); gateway linking assumes the runtime names its gateway by endpoint or ARN in its environment; per-alias agent versions are not read; identity rows themselves (every role, user and key with last used) are the existing `/authsec/discovery/aws/identities` and `/aws/secrets`, linked from agents by `execution_role.id` and the `identity_id` filter, not changed here.
## 2026-11-27 — SecOps batch 3, c1-connect

Branch `secops/c1-connect` (from `secops/batch1` @ 84bb1774), migrations 250-251, SPEC-authsec-iga-backend.md §6.1. Local commits only.

- Event stream across every region: per-region template 2026-11-27 (optional separate GuardDuty Finding rule, `ForwardGuardDutyFindings`; no delivery-time promise; "CreateTrail in EXACTLY ONE region") and a new launcher `authsec-agent-event-stream-stackset.yaml` (self-managed StackSet in the same account: scoped admin/exec roles, a Lambda planning the enabled regions with `ec2:DescribeRegions`, the one trail created in the launch region, every instance CreateTrail=false, failure tolerance 100%). The existing per-region template keeps working (new parameter defaults off).
- Existing stream API extended: `GET/POST .../event-stream` return `deploy` (Quick Create links, `?launch_region=`, secret never in a link), `GET` returns `delivery` per region (receiving / silent / never_seen, p50/p95 skew of stream and poll from `agent_evidence_event.skew_ms`, step pending/partial/complete); `.../template?variant=region|stackset`.
- Ingest: per-region `source_heartbeat` rows (kinds `aws_stream`, `aws_guardduty`), GuardDuty findings accepted for the connector's account only, deduped with the stream's ids, handed to `SetGuardDutyFindingSink` (C4 installs the parser; without it findings are recorded as delivered and go no further).
- Scheduled scans: `Onboard` enables a daily schedule for a NEW connector only; `POST /aws/connectors` and the connected onboarding session return `meta.connect_steps` (schedule, `scans_scheduled`, how to turn on, stream step).
- Backfill progress (251): units per (region, day), percent, `GET /agent-runtime/backfill?connector_id=` with `meta.by_connector`.
- `/capabilities` `aws_connect` (gate 170/250/251, Quick Create availability, GuardDuty availability); contract updated.
- Decisions C1-1..C1-7 (in `services/aws_connect.go`): the launcher plans regions itself; the trail only in the launcher; per-region heartbeats carry no silence threshold (no COV-01 per region; the connector-level heartbeat keeps it); delivery region = EventBridge envelope region; expected regions = scan regions + us-east-1; GuardDuty silent after 7 days and never required for "complete"; existing connectors' schedules are never changed (turn on with `PUT .../schedule {"enabled":true,"interval_minutes":1440}`).
- Checks (private Postgres 16 cluster in the session scratchpad, port 55250; Docker hung, native 5432 credentials not found): `go build ./...`, `go vet` (services, controllers/platform, internal/awsdiscovery, tests/integration) clean; unit tests pass (`internal/awsdiscovery`, `routes`, `controllers/platform`; `services` only the 7 known cgo/sqlite failures); `TestAWSConnect*` (3, cross-workspace cases) plus evidence, coverage, backfill, onboarding, agent runtime and `TestP2Contract*` integration tests pass; ratchet 69 (baseline 72); `scripts/schema-parity.sh`: fresh == upgraded, the upgrade applies 250 and 251 only.
- Not verified: anything against real AWS (StackSet roles and policy, the planner Lambda, IAM propagation, NoEcho through StackSet parameters, GuardDuty event shape in production); templates 2026-11-27 must be published to the template bucket before the links work; `tests/integration/flows` not run (AS-182); cfn-lint not available (structural Go tests instead).
## 2026-11-27 — SecOps batch 3, c5-cases

Branch `secops/c5-attacker-cases-b3` (from `secops/b3-base`: PR #110 head + C4 + C3), migrations 285-286, local commits only. Spec: SPEC-authsec-iga-backend.md §6.6, §8 (Case correlation, Redacted export), AWS only.

- **Indicator strength (§6.6.1, `services/agent_case_correlation.go`).** Strong: the same access key id (any key either alert cites, C4 `access_key_ids`) or the same complete session (`sess:<issuer>/<name>@<issue time>`). Medium: the same identity with the same source IP or user-agent family (`detect.UAFamily`). Weak: the same identity or workload only. Route: sink `upsertAgentAlert` -> `clusterNewAgentAlert` -> `clusterAgentAlert` (and the cluster worker `ClusterPending`) -> candidates by indicator GIN / `access_key_ids` / `session_key` / identity -> `bestAgentCaseMatches` -> `chooseAgentCaseMatch`.
- **Joining (§6.6.2-3).** Only strong auto-joins. Medium never joins by itself (spec §6.6 revised by the reviewer, follow-up below); weak opens a new case linked `related` (`agent_case_link.reason = 'weak_indicator'`, `indicators`). Every membership records `join_strength` (opened/strong/medium/manual; NULL before 285 reads `unrecorded`) and `matched`; case detail and list show `confidence` (C5-5) and each alert's `why`. The success-after-attempts split stays (link reason `success_after_attempts`). Migration 285 is expand-only (two nullable/defaulted columns per table, CHECKs admit NULL); bootstrap carries it at its end. Cases schema gate now `186, 193, 271, 285, 286`.
- **Suggested links (follow-up, §6.6 revised; migration 286, `services/agent_case_suggestions.go`).** A medium tie opens the alert's own case and records `agent_case_suggestion` (case, alert, matched indicators, reason in words, state pending/accepted/rejected, decided_by/decided_at/decision_reason; UNIQUE (workspace, case, alert); composite FKs; forced RLS). `GET /cases/:id/suggestions?state=` (into this case or from its alerts), `POST /cases/:id/suggestions/:sid/accept|reject` {reason?} (tier 1 in `governance_tiers.go`, `governance:enforce`, verified member; decided through the suggested case only; 409 once decided). Accept moves the alert in with `join_strength 'medium'`, `added_by` the operator, `matched` the suggestion's indicators; a case the move leaves empty is closed `duplicate` of the accepting case (C5-9); the case's `confidence` becomes medium and the alert's `why` says an operator accepted it. Reject leaves the alert out; the pair is never suggested again (the unique key; re-placing the alert finds the tie and adds nothing). Case list/detail carry `pending_suggestions`; detail and export carry `suggestions`; events `case.link_suggested`, `case.suggestion_decided`. `/capabilities` `case_correlation` declares `suggested_link`, `suggestion_states`, `suggestions_route` (contract updated). No backfill: the earlier auto-medium memberships (285 code) only ever ran on scratch databases. Found while testing: the case view read `matched`/`indicators` back empty (untagged `pq.StringArray` scan); fixed with column tags and asserted.
- **One alert per credential (C5-1).** `upsertAgentAlert` extends an open (identity, rule) alert only with events of the same strong session; another session of the same role opens its own alert. Without this a role's two sessions firing the same rule shared one alert, and through its `access_key_ids`, a case. Backfill batches key by detection and session. Over the rate cap another session's event is counted on the newest alert without adding its key/address (AS-188 for the evidence reference).
- **Timeline (§6.6.4).** `GET /api/iga/v1/agent-runtime/cases/:id/timeline?cursor=&limit=` (read rights; GET so no tier entry): the `agent_evidence_event` records (redacted §5.1 record + `raw_hash`) whose `access_key_id` is a case key or whose session (issuer, name, `session_created_at`) is a case session, over the case window ±1 h (C5-6), oldest first, keyset-paginated; each with `result` succeeded/refused/failed and the `rules`/`alert_ids` of the case's alerts citing it (alert evidence + pins). `meta.scope` names the keys, sessions, window, or why it is empty.
- **Case search (2026-12-24).** `GET /cases?q=` (2 to 200 characters) finds a case by number (`#10`), title, an alert's title, or a value of a call its alerts cite (pins and current evidence); each case found by a call carries it as `match`, and `meta.searched` lists what was searched. A session's other calls are not searched: they are context, not the case's evidence. Every listed case carries `cited_calls`, all the calls its alerts cite, absent above 10 (`services/agent_case_search.go`).
- **Still reachable (§6.6.5).** `GET .../cases/:id/reach`: C3 `AccessKeyReach` for each long-term key and `IdentityReach` for each identity (IAM user ARN or the session issuer role ARN from the case's evidence, matched to `iga_identity_accounts.source_key`; C5-7); session keys (ASIA) say they are their role's; unknown ones are `not_in_inventory`; claim `configured_path`; the active stops (not released) with `proof_state`, per subject. Case stops now carry `proof_state` and `target`, and include key stops naming a case key.
- **Who did it (§6.6 item 5).** Case detail `attribution`: access keys, sessions, identities (principal type/ARN, label), source IPs, user agents (C4-redacted).
- **Export (§6.6.6).** `POST /cases/:id/export` format `authsec.agent_case.v2`: adds `attribution`, `records` (the timeline, up to 5000, `records_truncated`), `records_scope`, `fixes` (W8 `agent_remediation.case_id`: ids and states only), stops with proof state; hash unchanged (canonical JSON sha256).
- **/capabilities** `case_correlation` (strengths, auto/recorded join, weak = related_link, split rule, `one_per_attacker: false`, routes, export format) and its contract row.
- **Decisions** (in code): C5-1 one alert per credential; C5-2 two different credentials never join on medium; C5-3 only complete sessions are strong; C5-4 strong joins, else at most 5 medium suggestions and 5 weak links; C5-5 case confidence = weakest join (accepted medium lowers it); C5-9 a suggestion is decided once per pair, accept closes an emptied case as duplicate; C5-6 timeline window ±1 h, empty without credentials; C5-7 reach identities from evidence/alerts by ARN; C5-8 export v2 carries records, bounded.
- **Tests.** Unit `services/agent_case_correlation_test.go` (strengths incl. same role/another session = weak, choice, best match, why, attribution, scope SQL, results). Integration `tests/integration/c5_cases_test.go`: `TestC5CaseCorrelationTimelineExportThroughTheStream` (fixtures through the stream endpoint with the connector secret: same-key sweep + log search = one case, strong joins; secret reads after refusals = linked case `success_after_attempts`; the same role's CI session firing the same R-WRITE-DELETE gets its own alert and its own case, linked weak, never in the attacker's cases; timeline 15 records in order, 8 refused, cited by R-REFUSED-SWEEP, paginated, no CI record, no marker; reach with the live stop only; export verifies its hash, every record verifies against `raw_hash`, no planted credential/pattern/raw body; workspace B 404 on detail, timeline, reach, export and the Go API NotFound) and `TestC5CaseReachConfiguredPath` (real scan + projection: the leaked key's case reaches by configured path through `AccessKeyReach`, walked once; another workspace NotFound). W3 tests updated: `acAlert` rows carry their identity's key; a shared workload alone no longer joins (weak link asserted).
- **Checks** (scratch Postgres 16 at 127.0.0.1:55250, DBs `secops_c5*`): full `tests/integration` package (770 s) passes except `TestP2IdetailPermissionsStatementCap` (504 `query_timeout` in the graph permissions read, also when run alone on this machine after the full run; C5 changes nothing in `internal/igaread`; same known graph-budget behaviour as batch 1/2); unit `services` (case tests), `routes`, `controllers/platform`, `internal/agentruntime/...` pass; fresh bootstrap == base bootstrap + 285 (pg_dump, 0 differences, `PGCLIENTENCODING=UTF8`); no new tables; ratchet 69 (baseline 72). Not run: `tests/integration/flows` (AS-182). Nothing tried against real AWS.
## 2026-11-27 — SecOps batch 3, c7-stops

Branch `secops/c7-stops-proof` (from `secops/b3-base`: PR #110 head + C4 + C3), migration 290, local commits only. Scope: SPEC-authsec-iga-backend.md §7.1 (stops: scope and proof per operation), §7.3 (stops from an alert or a case), §8 "Scoped containment", AWS only.

- **What proved a stop before (traced at 1e16a287).** `agentcontain.Proof` (`internal/agentcontain/verify.go` l.346-386): any refused call (AuthorizationDenied) attributed to the identity after `contained_at + VerifyGrace` (5 min, l.55) whose errorMessage names one of the stop's own policies (`ProofPolicyNames` l.276, `namesPolicy` l.313). Neither the action nor the session mattered: a refusal of an action that was already failing, or never done, proved it. The verify sink (`services/agent_runtime_contain_verify.go` l.113-160) took the earliest such refusal; `ProofStateOf` (`levels.go` l.192) maps verified+effective to `proven`. The key level was final `cannot_verify` (`Unverifiable`, verify.go l.65). `Late` judged sessions_before against `contained_at`, not the policy's T (the request time, `engineRun` Cutoff), so a session issued between T and contained_at counted against the stop.
- **Scoped proof (§7.1, `internal/agentcontain/scope.go`).** key: applied when ListAccessKeys reads Inactive; proven at a holding read-back past the cutoff that CloudTrail is received up to (`containEvidenceCovers`), with no success signed by the key in the window (`KeyReadbackProof`; `services/agent_runtime_contain_scope.go` `containKeyReadbackTx`, called by the job's 15-minute read-back); a refused call by the key is cited, never required; a failed read-back or the key found Active again = inconclusive (the window restarts after the re-apply); a success signed by the key after the cutoff = failed (`effective=false`); release never reactivates. sessions_before: proven only by a refusal of a session issued before T (session context) for an action THAT session (its ASIA key, else issuer + name + issue time) last did successfully before the stop; inconclusive at `token_expiry_at`; release removes the policy at once and records who and why. identity: proven only by a refusal of an action the identity last did successfully before the stop, whose message names the stop's own policy; inconclusive after a day; release (second person per W2-1), then a permitted call that succeeds = `rollback_state=verified` (a refusal naming the deny-all after release = failed; none within a day = inconclusive). The same rule holds at the model, chain and source_identity levels within their scope (a refusal of the role WITHOUT the agent's SourceIdentity is outside a source_identity stop's scope). Every refusal-proven level needs all four: in scope, after the cutoff, an action that succeeded before, and the stop's own policy named in the message; a refusal from the scope that reports an unnamed explicit deny or no reason is recorded (`verification.refused_policy_not_named`, cited in `proof_evidence_ids`) and leaves the stop inconclusive. Every proof cites evidence ids (`proof_evidence_ids`: CloudTrail event ids, `readback:` / `coverage:` / `probe:` references) and its basis (`proof_basis`); refusals seen and set aside are listed with why (`verification.set_aside`). Prior outcomes come from the evidence store's typed columns (270). Views carry `scope` (operation, covers, not covered, verified-when, result applied / verified_for_scope / inconclusive / failed / kept, cutoff, skew, window, evidence, rollback).
- **Stops from an alert or a case (§7.3).** `GET|POST /api/iga/v1/agent-runtime/{alerts,cases}/:id/{stop-scopes,stops}`: `scope` (key, sessions_before, identity; alias role) is required (400 `scope_required`), prefilled from and limited to the identities and AKIA keys the alert or the case's alerts cite (422 `access_key_not_cited`, `identity_not_cited`, `identity_required`, `access_key_required`); an unresolved principal offers none (409 `stop_subject_unresolved`). The stop is an ordinary containment with `origin_alert_id` / `origin_case_id`, held by the case (or the alert's open case). Tier map: both POSTs are `agent_containment.create`; the identity scope is tier 2 plus governance:emergency in the handler. `/capabilities` `agent_containment.scoped_proof` (contract updated).
- **Migration 290** (expand only): `agent_containment` proof cutoff, skew, window, basis, evidence ids, rollback state, evidence and time, origin alert and case (same-workspace FKs, `ON DELETE SET NULL (col)`); no new table. Containment schema verification now needs 290 (`AgentContainSchemaHead`).
- **Decisions:** C7-1 cutoff = contained_at + p95 of the connector's evidence skew over the prior day, at least VerifyGrace, at most 1 h, fixed at containment; C7-3 REVERTED on review: it let an unnamed explicit deny or a refusal with no reason prove a stop together with the action's earlier success; the reviewer kept the PR head's rule (AS-175) that only a refusal naming the stop's own policy proves it, because an unnamed deny may come from another policy added at the same time and nothing ties it to the stop (fix eedf22f5; such refusals are now evidence that leaves the stop inconclusive; 290's `proof_basis` CHECK lost the two unnamed bases); C7-4 "failing before" = the subject's latest attempt of that action before the stop was not a success, or there was none; C7-5 T of sessions_before stays the request time (R2-12), not caller-chosen; C7-6 unresolved principals offer no stop. (No C7-2.)
- **Checks** (scratch Postgres 16 at 127.0.0.1:55250, DBs `secops_c7*` bootstrapped from `001_bootstrap.sql`): unit `internal/agentcontain`, `internal/agentruntime/...`, `routes`, `controllers/platform` pass; `services` unit tests pass except the 7 pre-existing cgo/sqlite resource-server tests; integration `TestC7*` (11, after the C7-3 revert: unnamed and no-reason refusals leave a stop inconclusive with the event recorded; a refusal without the agent's SourceIdentity never proves a source_identity stop), `TestAgentContain*`, `TestContainW2*`, `TestP2Contract*`, `TestGovernanceTier*`, `TestP3T320*` pass; the full `tests/integration` package (820 s) passes except `TestP2EgatesE11HardBudgetsThroughTheRoutes` (graph time budget on this machine; fails on the base too). Fresh bootstrap == old bootstrap + 290 (pg_dump schema, 0 differences with PGCLIENTENCODING=UTF8); `agent_containment` keeps forced RLS; ratchet 69 (baseline 72). Two W0/W2 tests now seed the action's earlier success through the evidence sink (the new rule). Nothing was tried against real AWS (AS-189). Not run: `tests/integration/flows` (AS-182).
- **Not done.** The Cognito sign-up-off proof is C6's. The proof does not match resources (a refused GetObject on another bucket counts if GetObject succeeded before). AWS error-message formats per service are unverified (AS-189).

## 2026-11-27 — SecOps batch 3, c4-detect

Branch `secops/c4-detect` (from `secops/batch1` @ `84bb1774`), migrations 270-272, local commits only. Scope: SPEC-authsec-iga-backend.md §5.1 (evidence contract), §5.2 (telemetry contract), §6.4 (watch), §6.5 (detect), AWS only.

- **Evidence contract (§5.1).** One allowlisted record (`internal/agentruntime/record.go`, `EvidenceRecord` v2) for every producer; the evidence sink (`services/agent_evidence.go` `evidenceRowOf`) builds it, redacts, then hashes: `raw_hash` = sha256 over the redacted record (was: sha256 of the raw record, `parse.go` `RawHash(raw)` -> `agent_evidence.go` `hash := e.RawHash`). Producers traced: stream `agent_runtime_ingest.go` Ingest -> `classifyAgentEvent` -> `agentruntime.ParseEventBridge` -> `Dispatch`; poll `awsdiscovery/cloudtrail_window.go` `normaliseTrailEvent` -> `ParseCloudTrailRecord`; backfill `agent_trail_backfill.go` -> `ParseCloudTrailRecord`; Azure/K8s collectors -> `collectors.go`. All reach `AgentEvidenceSink.Process` through `agentruntime.Dispatch`, so all write the same record. Typed facts per service (`parse_facts.go`): logs `query_class`/`limit`/log group (never the pattern), S3 bucket/key (redacted), Cognito pool/identity ids and logins, STS role/target account/session name, passed roles (Lambda, CloudFormation, ECS, EC2 instance profile), issued key ids (responseElements: ids only), shared accounts. Caller-chosen free text (user agent, session name, object key) is redacted at the parser (`redact.go`). Migration 270: typed indexed columns `access_key_id, session_issuer, session_name, source_ip, user_agent, error_code`, `record_version`.
- **Telemetry contract (§5.2).** `detect.TelemetryContract` (producer, detail type, selectors, fields, missing state) per rule; workspace state computed from what arrived (`services/agent_rule_coverage.go`): `GET /api/iga/v1/coverage/rules`, `/capabilities` `detection_rules`, and `agent_alert.coverage_state` when an alert opens. Confirm rows (log searches, Cognito) carry `confirm: true`, `verification: unverified`.
- **Detect (§6.5).** The AI-only gate is gone: every principal is evaluated, labels are context (`subject_label` adds `identity`, `unresolved`; `subject_ai`). Unresolved principals (unknown key, other account, root, anonymous) get a stable derived id keyed by ARN or access key. D1/D6/D8 stay AI-only. D3 widened (IAM user/group calls; Lambda create/code/role-or-layer change and PassRole use on first use after learning); D2 widened (unauthenticated Cognito credentials). New rules R-REFUSED-SWEEP, R-LOG-SECRET-SEARCH, R-SECRET-SWEEP, R-COGNITO-CHAIN, R-ANON-S3, R-WRITE-DELETE, R-RHYTHM, R-FAST-PIVOT, R-KEY-NEW-PLACE, R-OFF-AWS-ROLE-CREDS, R-XACCOUNT, R-MODEL-THEN-ACT, R-INDICATOR, R-GUARDDUTY, all in the versioned rule settings (thresholds n/minutes, loosening = tier 3). Alert payload (§6.5.4): key and every key cited (`access_key_ids`, GIN), session key, source IP(s), user agent, principal, label, cited event ids, `evidence_result` succeeded/attempted/reported, coverage state. Titles follow §3 claim boundaries. Rate cap 6 alerts per identity and rule per 24 h (harmful successes never capped).
- **Watch (§6.4).** Baselines per identity (so per agent) and per long-term key: first-seen action, resource, destination, IP, network (/24 or /48 as the ASN stand-in), user-agent family; D6-D8 and the 24 h learning kept. Rule windows and the workspace chain (credentials issued, Cognito sign-ups) in `agent_detect_state` (271, RLS). Evidence by key or session: `GET /agent-runtime/evidence/calls`; keys: `GET /agent-runtime/access-keys[/:key]`.
- **GuardDuty.** Findings arrive on the stream ingest from a separate `aws.guardduty` rule (track C1 adds the rule), share the `agent_event_seen` marks (`guardduty:<id>:<updatedAt>`), never reach the CloudTrail sinks, are stored typed (`agent_guardduty_finding`, 272) and raise R-GUARDDUTY on the identity found by key (evidence), principal id (inventory) or as unresolved. `GET /agent-runtime/guardduty-findings`.
- **Indicators.** `agent_indicator_feed` (272) is platform data (no workspace, no RLS), seeded with the address the spec cites; operators add rows without a deploy. `GET /agent-runtime/indicators`.
- **Decisions** (in code): C4-1 40-character rule not on ARNs; C4-2 responseElements ids only; C4-3 AuthSec's own roles raise nothing; C4-4 network as ASN stand-in; C4-5 minimal action classifier until C3's; C4-6 widened D3 Lambda/PassRole on first use; C4-7 R-RHYTHM bursts need 2+ calls; C4-8 R-FAST-PIVOT needs the issuing call; C4-9 R-XACCOUNT first-seen per account (unresolved: no learning), sharing always; C4-10 R-COGNITO-CHAIN links by account and time; C4-11 unresolved principal keys; C4-12 rate cap; C4-13 "not seen" stands for "not logged"; C4-14 GuardDuty pushed, not pulled.
- **Checks.** See the final report; ratchet 69 (baseline 72); fresh bootstrap == old bootstrap + 270-272 (pg_dump, 0 differences); new workspace tables forced RLS. Not run: `tests/integration/flows` (AS-182). Nothing was tried against real AWS (AS-185).
- **Not done.** Hour-of-day and generic first-seen-sensitive-action rules (the governing spec does not list them; the baselines exist). Case correlation by indicator strength (§6.6) is not this track's.
## 2026-11-27 — SecOps batch 3, c3-exposure

Branch `secops/c3-exposure` (from `secops/batch1` @ 84bb1774), migration 260; local only, nothing pushed. Spec: SPEC-authsec-iga-backend.md §5.3, §6.3, §9 (AWS only).

- **Crown-jewel posture metric (§5.3, C3-1).** `posture.crown_jewel_reach` probed `iga_resources.crown_jewel`, which no migration creates, so it was always `source_missing`. It now probes `cloud_resource.crown_jewel` and joins the grant's `iga_resources` target to `cloud_resource` by workspace, provider `aws` and key: the AWS projection writes `source_key = ResourceRefKey(text)` (`internal/igagraph/permissions.go` `resourceRef`, `sourcekey.go:175`; `immutable_key` stays empty, recognition only) and the collector stores the same ARN text as `cloud_resource.native_id` (`services/cloud_aws_permission_scan.go` `getOrCreateResource`). Exact ARNs only; selectors are reach's job. Definition version 2. A schema-backed unit test checks every history probe against `001_bootstrap.sql` (it fails on the old probe) and found two more missing columns (AS-187). The integration test moves the metric through a real scan, projection and `PUT /resources/:id/classification`.
- **Action classifier (§6.3, `internal/awsactions`).** One class per IAM action or pattern: read, write, delete, permissions, credentials, unknown; never read by default. Sources: the AWS service reference's access-level flags, vendored for 32 services in `servicereference.tsv` by `gen/main.go` (no runtime fetch; header names source and date), plus curated lists (igagov's access-policy lists via `igagov.AccessActionLists`, and credentials/permissions/delete lists for IAM, STS, S3, Logs, EC2, Cognito). The highest-risk class wins (C3-3); a pattern takes the highest class it matches; a wildcard over an unvendored service is unknown.
- **Crown jewels from AWS tags (§6.3, migration 260).** The AWS permission scan reads each selected region's resources carrying the workspace's tag (`tag:GetResources`, discovery template 2026-11-27, `PermissionsVersion` bumped) and marks them `crown_jewel`, sensitivity high, `sensitivity_source = 'aws_tag'` (C3-7), creating the row when no statement names the resource. A person's classification always wins; a removed tag is followed only after a complete read (surface `resource_tags`, bonus evidence). The tag is per workspace (`crown_jewel_tag_setting`, RLS; default `authsec:crown-jewel=true`), `GET/PUT /api/iga/v1/classification/crown-jewel-tag`; a change is tier 3 and waits in `agent_pending_change` (kind `crown_jewel_tag_change`) for a second person (C3-6).
- **Reach (§6.3).** `GET /api/iga/v1/identities/:id/reach` (`:id` = identity ref/id or an AKIA access key id) and the Go API `services.IdentityReach(ctx, db, ws, identityID, opts)` / `services.AccessKeyReach(ctx, db, ws, keyID, opts)` (both return `*igaread.ReachView`; `igaread.(*Reader).ReachFor` underneath). The walk: the identity and its live groups, then roles it may assume up to `assume_hops` (default 2, max 4): a trust naming the principal is followed (caller's own permission not evaluated); an account-root trust only when the principal's own Allow covers `sts:AssumeRole` on the role (C3-10). Each Allow grant's targets: an exact ARN is one row; a selector is its own row plus every classified resource AuthSec knows that it matches. Each row: actions classified for the resource's service, highest class, highlight, crown-jewel/sensitivity, every path (principal chain, group, grant, policy, statement with its verbatim Condition), explicit Denies of the acting principal kept per path (all/some, conditional), the boundary verdict (inside/partly/outside); a path fully denied or outside the boundary is listed with that state, never dropped. The claim is `configured_path`, never proven access; limitations name what is not evaluated (conditions, resource policies, SCPs, session policies, caller permission). Budgets: 500 principals, 1000 rows, 5 paths a row, the graph's time reserve; a bound budget is `truncated.bound_by`. Another workspace's identity or key is 404 (route) / NotFound (Go API); a context carrying another workspace is refused. `/capabilities` gains `reach` (classes, classifier source, hop ceiling, crown-jewel tag availability).
- Decisions: C3-1 metric join by exact key; C3-2 reading a secret is read, not credentials; C3-3 highest-risk class wins, delete = destructive-verb write or curated; C3-4 vendored service reference, offline; C3-5 the 32 vendored services; C3-6 tag change is tier 3; C3-7 a tagged crown jewel is high sensitivity; C3-8 a scan never drops a person's classification (the tag pass re-stamps this connector's customer-classified rows, so reconciliation keeps them); C3-9 reach claims a configured path only; C3-10 the trust-following rules above.
- Checks (scratch Postgres 16 at 127.0.0.1:55250, DB `secops_c3` bootstrapped from `001_bootstrap.sql`; Docker not used): `go test ./tests/integration/ -run 'TestC3|TestHistory|TestP2ContractEveryRouteFieldByField|TestP2ListsRoutesPermissionsAndCrossWorkspace|TestP2S3b|TestAgentIdentity|TestGovernanceTiers'` passes (39 tests, incl. the three C3 tests); unit packages `internal/awsactions`, `internal/igaread`, `internal/awsdiscovery`, `internal/igagov`, `routes` pass; `services` unit tests pass except the resource-server tests that need cgo sqlite (environmental, unrelated). Fresh bootstrap == old bootstrap + 260 (pg_dump schema diff, 0 lines); `crown_jewel_tag_setting` has forced RLS; ratchet 69 (baseline 72); IGA isolation check unchanged from base (69 pre-existing failures, none new). `go build ./...` links only with `-p=2` on this machine (linker OOM otherwise). Not run: the full `tests/integration` package, `tests/integration/flows` (AS-182). Unverified against AWS: `tag:GetResources` filtering, the claim that SecurityAudit may already grant it.
- `TestHistoryMetricsSeededAndUnavailable` now expects crown-jewel reach available (value 0), no longer unavailable.
## 2026-11-27 — SecOps batch 3, a3-ci-session

Branch `secops/a3-ci-session` (from `secops/batch1` @ `84bb1774`, PR #110). Local only, nothing pushed.

- **Merged `origin/authsec-staging`** (PR #111, #113). Staging owns migration 163 (`163_native_tokens_auth_code_family.sql`); the gateway `pending_change` migration moved 163 -> 171 (the first free number before 211, the first migration that alters `pending_change`; nothing in 164-170 uses it). The runner keys `migration_logs` on `(version, name)`: a lab database that applied it as 163 applies it again as 171, which changes nothing (idempotent).
- **Go CI** (run 45764283607): the TOTP test key was not hex (every config-loading package exited at init, also on staging); the migration flow test hard-coded role `kloudone`. Fixed, then the tests this unmasked: the flow test expected a `clients` table production lacks and tolerated failed migrations; the AD sync tests inserted users into a missing workspace; the groups controller test overwrote `DB_*` with localhost:5432. The workflow now applies all master migrations before `go test`.
- **IGA isolation** (`tests/igaisolation`, 69 findings in 12 files): restructured the real couplings (four `SELECT id FROM workspaces` and one `roles` join -> `services/workspace_registry.go`; coverage, remediation proof and the approvals inbox stop naming `iga_*` tables, via IGA's GORM models, identity helpers and a history-side approval kind; `pg_catalog` qualified). Declared the SecOps estate that moves with IGA (W7 identity tables rw; agent-runtime tables W9 reads, r; `cloud_policy` r), each with its reason in the script.
- **Rehearsals** on a private scratch Postgres 16 (`secops_a3*` only):
  - Production-shaped DB: `origin/authsec-staging` binary boots an empty DB (115 applied, 0 failed), seeded with 2 workspaces, users, connectors, identities, alerts, containments, alert settings, a gateway and audit events.
  - Upgrade with this branch: found **AS-198** (170 and 243 dropped production's `possible_ai_workload` from `agent_alert.subject_label`; with such a row: 26 applied, 2 failed, backend refuses to start). Fixed (170, 243, bootstrap; 244 repairs lab DBs). After: fresh bootstrap == upgraded production copy (`schema-parity.sh`, 12126 lines, 0 differences); every seeded row byte-identical on the production columns.
  - Expand-only review of every statement in 164-244 touching a production table: all CHECK changes on production tables are supersets except AS-198 (fixed); the rest add columns with defaults, backfill only new columns (165, 193), widen or rebuild indexes under the same name (`uq_agent_containment_live` gains `target`; old inserts carry `target = ''`, so the old backend's unique-violation check still fires), or add triggers the old backend already satisfies (the audit delete guard admits staging's workspace purge, which sets `authsec.workspace_purge`). `iga_agent_instances.agent_id` loses NOT NULL; the old backend never reads that table's rows.
  - Backend rollback (rehearsal 4): new backend upgrades, rows written in the new shapes (reopened alert, `low`/`COV-01`/`USAGE-02`, `provider_key` label, `key`-level containment with `proof_state`, gateway `fail_mode`, `ask` decision, W7 agent, `pending_change`, chained audit row); the production binary then starts (0 applied) and serves healthz, readyz, capabilities, agents, alerts list/detail (old and new rows), alert settings, gateways list/detail, cross-workspace 404. Containments answer 503 (no enforcement role on the scratch stack, same as before the upgrade).
- **AS-182**: the integration harness runs without Docker (`TESTSUPPORT_PG_HOST`). `tests/integration/flows`: 188 passed, 1 skipped, 0 failed; onboarding and flags-off pass.
- **Split plan** for PR #110: 14 stacked local branches `secops/split-01..14`, each builds, passes migration hygiene and the ratchet (69); the IGA isolation check passes at every step that has IGA files; the tip equals this branch. See `docs/secops-pr110-split.md`.
- **AS-199** (`TestB9ForeignKeyCatalogGuard`), reviewer decision applied (`bbd96c04`, `671f1690`): migration 245 keys PR #110's two bare references; every PR #110 key has a B9 case; actor ids and one polymorphic subject are permanent exemptions; the 19 production findings are a shrink-only list (`tests/igagraph/b9_staging_exemptions.txt`) with a follow-up plan (`docs/as199-staging-fk-plan.md`). B9 passes; schema parity still 0 differences; seeded rows unchanged.
- Open: the AS-199 production references; sqlite-backed unit tests fail on this Windows build (cgo off), not on Linux CI.

---

## 2026-11-26 — SecOps backend upgrade, batch 2 and wiring (branch `secops/batch1`)

- Built from `secops/batch1` in parallel worktrees, then merged into it (local only, nothing pushed):
  - W5 (`secops/w5-tiers`, 210-212): one action -> tier map (`services/governance_tiers.go`) with `TierGuard` on every tiered route group (an unmapped write route answers 403 `tier_unmapped`); one second-person helper (`services/second_person.go`) used by all seven approval mechanisms (rule drift fixed: break-glass only for the sole approver, reviews everywhere, one set of error codes); approvals inbox `GET /api/iga/v1/approvals` and overdue break-glass reviews; `governance:remediate`; automation identities limited to tier 0/1 and never deciders; case subjects cannot approve requests about their case.
  - W4 (`secops/w4-asks`, 220): asks with responder-group deciders, due times from policy only, escalation, Slack buttons with step-up, e-mail, webhook, Jira, ServiceNow, PagerDuty, Opsgenie (Vault secrets, safehttp); `agent.ask_needed` writers raise real asks; case detail shows asks.
  - W8 (`secops/w8-remediation`, 230): remediation role template, prepared / IaC PR / write modes, writers remove_grant, rotate_secret, rotate_iam_key, rotate_provider_key (ask), retire_agent, revert_snapshot; proven only with the change event and an end-state read; apply is tier 4 plus a second person.
  - W6 (`secops/w6-gateway-joins`, 240-243): provider keys in Vault, AuthSec-issued `agk_` agent keys bound to a workload identity (key and identity both), run id, model version, argument bounds and holds, DNS lookup rows, VPC flow summaries, per-minute provider usage, reconciliation (observed / bypass / outside_use) with USAGE-02/03 alerts.
- Wiring after the merge: the tier map gained the 22 write routes merged after W5 branched and the W4/W6/W8 groups run `TierGuard`; `services/secops_wiring.go` installs remediation and gateway-hold asks (W4), gateway rule removal on retire (W6) and case evidence pins (W1); a platform stop raises an ask; migration 195 makes `agent_containment_hold.case_id` a same-workspace FK to `agent_case`.
- Checks on the final branch (local Postgres 16, Docker hung): fresh bootstrap == old bootstrap + 163..243 (0 differences); every workspace table has forced RLS; ratchet 69 (baseline 72); tier-map route test passes; wiring tests pass. Full `tests/integration` package (758 s): everything passes except `TestP2EgatesE11HardBudgetsThroughTheRoutes` (the graph read hits its time budget before the 500-node budget on this machine; fails the same on the base commit) and `TestP2IdetailPermissionsStatementCap` (passes alone; load). W2 tests now open real cases (195 FK); W9 seeds `proof_state`. Not run: `tests/integration/flows` (AS-182).

---

## 2026-11-25 — SecOps backend upgrade, batch 1 (branch `secops/batch1`)

- Built in parallel worktrees from `fix/w0-combined`, each with its own migration block, then combined on `secops/batch1` (local only, nothing pushed):
  - F5 / AS-174 (`secops/f5-gateway-stop`, 163): stopped agents refused by the gateway before cache and PDP; per-gateway fail mode and cache cap; generic `pending_change`.
  - F6+F8 / AS-179, AS-180 (`secops/f68-alert-rules-lifecycle`, 164-166): versioned detection rules, alert reopen and outcome codes, suppressions.
  - F7 / AS-177 (`secops/f7-audit-retention`, 167-169): audit retention per class, hash chain by trigger, durable writes, operator baseline and suspension.
  - W1 (`secops/w1-evidence-coverage`, 170): evidence store, source heartbeats and COV-01, capabilities C1..C13 per scope, Azure and Kubernetes ingest, trail backfill.
  - W7 (`secops/w7-agent-identity`, 177-181): one agent id with aliases, endings, instances and deployers, risk class, classification setter, directory, responder groups, hygiene. Routes are `/api/iga/v1/agent-identities` (`/agents` already exists).
  - W3 (`secops/w3-cases`, 186): cases, clustering by shared identity/workload within 24 h, notes, split, move, close/reopen, export hash.
  - W2 (`secops/w2-stops-proof`, 193-194): proof states, stop levels key/sessions_before/chain/source_identity/entra/kubernetes/gateway/platform, holds with second-person release, probe, narrow.
  - W9 (`secops/w9-history-metrics`, 200-201): daily snapshots with chain, as-of reads, SOC/posture metrics, CISO and population reports, bulk exports.
- Merge fixes: `001_bootstrap.sql` rebuilt as the base plus each branch's appended block (every branch only appends); duplicate constants and helpers removed; suppressed alerts are not clustered into cases; F5's gateway stop list now maps each W2 level (narrow cloud-side levels never refuse a whole identity at the gateway); W9's metrics test follows the merged schema; the API contract declares the new `/capabilities` blocks.
- Checks on the combined branch (local Postgres 16, Docker hung): fresh bootstrap == old bootstrap + 163..201 (pg_dump, 0 differences); every workspace table has forced RLS; ratchet 69 (baseline 72); full `tests/integration` package passes except `TestP2EgatesE11HardBudgetsThroughTheRoutes` and `TestP2IdetailPermissionsStatementCap` (graph time budgets on this machine; E11 fails on the base too). Not run: `tests/integration/flows` (AS-182).
- Batch 2 (W5 tiers, W4 asks, W8 remediation, W6 gateway keys and joins, migrations 210-249) runs on `secops/batch1`.

---

## 2026-11-24 — W0: fixes the SecOps-flows review says contradict the flows (branch `fix/w0-combined`)

- The review "Backend upgrade for the SecOps flows" (written against `161b0745`, which is not in this repo; `9840e246` is the migration-161 commit) was re-verified at `48ee78f5`. Its §3 citations hold apart from moved lines and a few wrong paths (gateway is `internal/agentgateway/gateway/`; provider-usage retention is `services/model_provider.go:54`, not migration 154; IaC closed-PR handling is `services/iga_gov_iac_delivery.go:1019-1027`). Corrections: F6 is audited (new value only); F8's acknowledge does record the actor; "no rotation writer" holds only for cloud keys. PR #109 (Agent Kit) closes none of the gaps (AS-181).
- Fixed, one branch each, merged here: AS-172 release never reactivates a key (`0d0e073c`); AS-175 verification only by a refusal naming the containment's policy (`99e0d734`); AS-173 Agent Action Guard decisions by the principal or a `governance:approve` holder, user sessions only (`b38cc695`); AS-176 containment drift re-applied with a 3-per-hour loop breaker (`16242aa0`).
- Tests: unit tests per fix; `TestAgentContain*` (8) and `TestP3T320EventVocabularyMatchesWriters` pass on the merged branch against a scratch pg16 loaded from `001_bootstrap.sql`; `Test_AgentAction_*` integration (TwoTenants). Ratchet 69 (baseline 72). `go test ./services/` has the 7 pre-existing cgo/sqlite failures (`TestCreateResourceServer_*`, `TestValidateResourceServer*`) on this Windows build.
- Open from the review: AS-174 (gateway fail-open, P0), AS-177 (audit purge/chain), AS-178, AS-179, AS-180, AS-181. Lab check needed for AS-175: whether CloudTrail errorMessage names the policy ARN for every service.

---

## 2026-11-18 — Machines are connections (branch `feat/agent-kit-control-plane`)

- `GET /authsec/discovery/connections` lists each machine (discovery source `vm_sensor`, an authsec-cli daemon) as provider `machine`: connected while it reports (the cluster agent's heartbeat rule), its last report as the scan, its agent count as the scope, no graph, remove only. Unit test of the mapping; the cross-workspace connections test now seeds a machine per workspace (A sees its own, never B's).
- UI (`feat/agent-kit-console`): no separate Machines page. Machines are added from Connections (picker and Connect more sources), listed there, and open at `/iga/connections/:id` with their own tabs; `/iga/machines[/:id]` redirect.
- Found by testing on a real machine (authsec-cli `4ab95cd`): `daemon install` wrote a unit whose ReadWritePaths named a missing /var/lib/authsec, so systemd never started the service (226/NAMESPACE), and /etc/authsec was read-only under ProtectSystem=full (the actuation credential). Fixed: install creates the folders, the unit tolerates a missing one and makes /etc/authsec writable.

---

## 2026-11-13 (cont.) — Agent Kit console and release

- UI (branch `feat/agent-kit-console` in Authsec-ui): IGA › Machines — add a machine (mint token, three commands, wait for registration), agents with quarantine/release, per-agent access with right-click block, policy editor with history and stale-save refusal, logs with OWASP tag filters, enforcement on/off and SIEM commands. Checked in a browser against a scratch backend.
- authsec-cli: `make release` (binaries, install.sh, SHA256SUMS) and docs/DEMO.md.
- CLAUDE.md listed `CORS_ALLOWED_ORIGINS`; the backend reads `CORS_ALLOW_ORIGIN` (config/config.go). Corrected.

---

## 2026-11-13 — AuthSec Agent Kit control plane (branch `feat/agent-kit-control-plane`)

- authsec-cli machines connect as discovery sources of kind `vm_sensor`: they register and heartbeat on `/agent-registration`, report agents as sightings (`source: vm_sensor`, metadata `machine.agent_id`), and hand over an actuation credential as Kubernetes agents do.
- Migration 162: `agentkit_events` (decisions, detections, agent start/stop, sensor, access summaries; source pinned to the workspace by a composite FK) and `agentkit_policies` (authsec.ai/v1 AgentPolicy YAML, one row per version). Both under RLS; bootstrap carries them; parity rehearsed (fresh == upgraded, the upgrade applies 162 only).
- Machine routes `/authsec/discovery/agentkit/machine/{events,policies}` always need a credential, whatever `IGA_DISCOVERY_INGEST_AUTH` says: the machine's actuation token, or a live ingest token of the workspace naming a vm_sensor source of it. A machine holding an actuation token speaks only with it. Policies come with an ETag.
- Console routes `/authsec/discovery/agentkit/{events,access,policies,policies/:agent/versions}` (discovery:read), `PUT policies/:agent` and `POST policies/:agent/block` (discovery:admin). A save names the version it started from (409 when stale). Block adds one deny rule (host, cidr, path, command, mcp) as a new version, keeping the YAML's comments; an agent without its own policy starts from a copy of `*`.
- Quarantine of a machine agent queues a `quarantine` instruction with payload `target: machine` to its vm_sensor source (no eviction); without actuation the decision stands and nothing is queued, as for clusters.
- Tests: `tests/integration/agentkit_test.go` (auth matrix, cross-workspace reads/writes/cursors/pulls, versions, block, quarantine), `services/agentkit_block_test.go`. Ratchet unchanged (72).
- Note: `scripts/schema-parity.sh` with pg_dump 18 reports `pg_attver` lines as differences; filtered, the schemas match.
## 2026-11-11 — Agent runtime review 3: ingest durability, shared Lambda interfaces, late log lines (branch `fix/agent-runtime-review-3`)

An external design review; every factual claim was checked against the code and AWS's documentation (spec §12).

### Done
- Event stream: migration 161 adds `agent_event_seen.dispatched_at`. An event is recorded undispatched, marked once every consumer returns, and dispatched again on EventBridge's retry if it never was. Before, a crash between the insert and the dispatch lost it for the live consumers.
- DNS attribution: the inventory records Lambda VPC subnets and security groups; a Lambda interface shared by several functions gives an unresolved `workload_set` (a role only when all share it), not the function its description names.
- Late log lines: DNS and AgentCore span reads cut windows by `@ingestionTime` and search event time 2 h back (`DNSLateArrival`, `SpanLateArrival`). The ingestion filter was run against the lab's Resolver log group.
- Specs corrected: Resolver logs only unique queries (counts are resolution activity); EventBridge delivery is best effort. Spec §12 records the review's PROPOSED product direction (governed runs, separate classification / visibility / attribution / control, intervention contracts, scoped detection, behaviour envelopes) for decision.
- Checks: build, vet, unit tests, tenancy ratchet 69 (baseline 72); schema parity (upgrade from 160 applies 161 only, equal to a fresh install); integration suite.

### Open
- Product decisions in spec §12.3. Detections still run only for labelled identities; "contained" still means applied, not observed.

---

## 2026-11-06 — Legacy agent-policy retirement and Phase 3 recovery, merged onto staging (branch `merge/legacy-policy-retire`)

Uncommitted work from 2026-10-13/14 (saved as-is on `wip/legacy-policy-retire-2026-10-14`) merged onto `authsec-staging` (after PR #106 and the round-3 security fixes).

### Done
- Phase 3: a role-only recovery plan gets its own approval (scope `recovery`), "Accept drift" and "Re-apply" on a drifted deployment, author notices (`review_response`), isolation proposals, `GET /findings?category`.
- Retired the pre-Phase-3 agent-policy feature (decision 2026-10-13, disposition plan): workers, `/authsec/governance/agent-policies`, warnings, notification settings, `/api/iga/v1/legacy/*`, the notification-channel copy.
- Migrations renumbered from 138/139 (taken upstream), then again past PR #106's 152-156, to `157_iga_gov_recovery_approval` (keeps 150's `agent_alert` notice kind) and `158_retire_legacy_agent_policy`; both mirrored at the end of bootstrap; policy schema head `158`.
- Kept, unlike the original work: `enforcement_plans` and the cluster agent's `GET /authsec/provisioning/enforcement-plan` poll (plus the console history route). Kubernetes access policies (146) read the agent's `bindings=` report from it. Plan entries no longer carry `policy_id`.

### Open
- `158` drops `agent_policies`, `agent_policy_actions`, `agent_policy_confirmations`, `agent_policy_warnings` and `governance_notification_settings` with their rows. Their production row counts have not been checked; check before release.

---

## 2026-11-05 — Agent runtime review fixes (branch `fix/agent-runtime-review`)

Fixes the code review of PR #105 (`reviews/agent-runtime-aws-code-review-2026-11-05.md` in the workspace). Migrations 159 (one live containment per target) and 160 (`cloud_trail_seen_event`). Committed locally; nothing pushed.

### Done
- Containment: ECS services matched by exact task-definition revision; one live holder per target (159); "verified" needs CloudTrail evidence past the cutoff in every read region or the stream, otherwise "unverifiable" (re-checked, not final); deny-immune and AWS-service calls ignored; every assumer in the blast radius; Lambda `authsec:protected` read live (`lambda:ListTags`, covered by SecurityAudit); failed policy steps cleaned up before a containment may end failed; release pulled forward; probe covers release actions.
- Alerts: D1 counts only direct `kms:Decrypt` with a secret encryption context and SSM reads with decryption; `agent_alerts` / `agent_runtime` capabilities and 503s until their schema verifies (sink and worker skip, ingest no longer fails); SIEM URLs redacted in views, audit and errors; SIEM delivery outcomes and retention closes in Logs; DB-clock lease; endpoint-limit lock; alert link to `/iga/agent-runtime/alerts/:id`.
- Evidence: inference runs when the projection completes; reads overlap the previous mark by 1 h and dedupe by eventID (160), with the pre-upgrade window counted once; per-day buckets and a 30-day window for the rule and findings (legacy documents read safely); root-user model calls raise a `human_credentials` finding; AWS mirror rows retired; usage endpoints show Access Advisor rows only and `last_used_at` is the last successful call; revoked connectors not listed; mirror refreshed after a confirm.
- Templates: resource control policy form (`form=rcp`); AgentCore runtime, batch inference and `bedrock-mantle:CreateInference` denied; empty tag denied; gate policy under `/authsec-gate/`; event stream gets a dead-letter queue, alarm, narrower pattern and `aws:SourceArn`; `RegisterScalableTarget` limited to ECS desired count.
- Checks: unit, `tests/integration` (all), flows/onboarding/flagsoff (only the two SPIRE 429 failures, which fail identically on `authsec-staging`), ratchet 72/0, schema parity (fresh == upgraded from the 151 schema).

### Open
- The lab items above; Q5 (AWS agents in the Agents list) now also changes phase-2 acceptance E16, updated to allow only mirrored AWS agents; production ingress body limit.

---

## 2026-11-05 — Agent runtime on the access graph (branch `feat/agent-runtime-graph`)

- `/graph`, `/graph/expand`, `/graph/path` and the identity and workload details: an AWS role, user or workload carries an additive `agent_runtime` object (label, model calls, open alerts, open findings, suggestion, containment) only when there is something to say; a contained role's grant edges carry `contained: {id, level}` while the containment is in force (identity level: every grant; model level: grants whose statement allows a model action). Nodes and edges without agent-runtime data are unchanged byte for byte.
- Labels come from the inference service's own rules through an `igaread.AgentRuntimeSource` installed at startup (`services/agent_runtime_graph.go`); one statement per table per graph level, inside the level's RLS transaction.
- `/capabilities` `features` is not extended: the frozen contract fixes it at eight keys.
## 2026-11-05 (cont.) — DNS-based detection of direct model-provider calls (branch `feat/agent-runtime-dns`)

Spec `SPEC-agent-runtime-visibility.md` §11. Committed locally; nothing pushed.

### Done
- Route 53 Resolver query logs (CloudWatch Logs destinations) read per region with one Logs Insights query per log group that returns only lookups of the model-endpoint list; findings `ai_network_traffic` attributed to the EC2 instance, Lambda or ECS task (or the VPC), resolved after 30 gap-free quiet days. Migration 153 (kind CHECK incl. `ai_config_hint`, `cloud_dns_cursor`). Discovery template 2026-11-05 (route53resolver List, logs StartQuery/GetQueryResults/StopQuery, ec2:DescribeNetworkInterfaces).
- Tests: unit (domain list and in-query filter, configs, windows, truncation, attribution, coverage, permission missing, S3 unsupported), integration (attribution, no other domain stored, cumulative windows, resolve and gap, two-workspace isolation under RLS); tenancy ratchet 72/72.

### Open
- Publish template 2026-11-05 to the template bucket before release; verify the Logs Insights query (field names, `coalesce`, `(?i)`) and the Lambda/ECS interface descriptions against the lab account; UI for the new finding kind and surfaces.

---
## 2026-11-05 — Model provider usage, OpenAI and Anthropic (branch `feat/agent-runtime-provider-usage`)

Spec `SPEC-agent-runtime-provider-usage.md`. Built opt-in despite review 2's concern (Ritam, pending Aditya). Committed locally; nothing pushed.

### Done
- Migration 154: `model_provider_connection` (admin key in Vault per workspace, fingerprint only in the row), `model_provider_key`, `model_provider_usage` (hourly); `agent_finding` admits `ai_config_hint`, `ai_network_traffic`, `unaccounted_model_usage`, `connector_id` nullable, `provider_connection_id` added.
- `internal/modelprovider`: GET-only clients for the OpenAI and Anthropic Admin APIs (fixed hosts, no redirects, 429 backoff, 401/403 as a refused key).
- Hourly sync worker, weak attribution by name (Secrets Manager secret names with readers, Lambda env-var names), finding `unaccounted_model_usage`.
- Routes `/api/iga/v1/agent-runtime/model-providers` (connect, list, get, rotate, revoke, sync, keys, usage), audited.

### Open
- Aditya's sign-off; UI (connect dialog, keys and usage views); Anthropic's Usage and Cost Analytics API (the messages report is legacy); verify both providers against a real organisation.
## 2026-11-05 — Agent runtime gateway: live control of MCP tool calls and model calls (branch `feat/agent-runtime-gateway`)

Spec `SPEC-agent-runtime-gateway.md` (revision 1, not reviewed): visibility spec rev 1 §5.7, with the gateway in the customer's environment (provider keys and MCP credentials never reach AuthSec). AuthSec is the PDP (OpenID AuthZEN Authorization API 1.0) and the decision-log sink.

### Done
- Migration 156 (`agent_gateway`, `agent_gateway_setting`, `agent_tool_policy`, `agent_gateway_decision` append-only with a 30-day default retention), RLS, bootstrap mirror; schema of the four tables identical on upgrade and fresh bootstrap.
- PDP `/authsec/pdp/access/v1/evaluation(s)`, `/authsec/pdp/v1/decisions`, `/authsec/pdp/v1/policy-hints` (gateway credential `agw_…` only; per-gateway limit; own per-IP ceiling). Admin `/api/iga/v1/agent-runtime/{gateways,gateway-settings,tool-policies,tool-policies/evaluate,gateway-decisions}`.
- Gateway binary `cmd/agent-gateway` (MCP Streamable HTTP proxy with header/body validation and tool pinning; OpenAI-compatible and Anthropic proxy with usage; cache; fail mode auto/closed/open; batched upload), `deploy/agent-gateway/` (Dockerfile, Helm values, README, example config).
- Tests: unit (`internal/agentgateway/...`), integration `TestAgentGateway*` (isolation, append-only, retention, rates), ratchet 72/72, IGA isolation check.

### Open
- Review of the spec; UI; pin approval from the console (Q1); mirroring decisions into `agent_activity_event` (155) once it lands; AuthZEN `/.well-known/authzen-configuration` at the host root.

---

## 2026-11-05 — Agent runtime visibility on AWS (branch `feat/agent-runtime-aws`)

Spec `SPEC-agent-runtime-visibility.md` revision 2, review 2 decisions in §10. Built by five parallel branches (`ar/p1a-evidence`, `ar/p1b-inference`, `ar/p2a-ingest`, `ar/p2b-alerts`, `ar/p3-contain`) on shared contracts (`internal/agentruntime`), merged. Committed locally; nothing pushed.

### Done
- P1a model-call evidence (147), P1b AI workloads / suggestions / findings / Agents-list mirror (148), P2a event-stream ingest and model-access templates (149), P2b detections D1-D8 and alerts (150), P3 containment (151).
- Fixes found in testing: alert links named a console page that does not exist (now the connection page, AS-124); the agent runtime and alert routes used `config.DB` instead of the graph controller's handle; the event ingest has its own per-IP rate budget.
- Tests: unit (all packages), integration for each part including isolation, regression suites (access policies, capabilities contract, Logs vocabulary, R1b, R2, AWS scans), tenancy ratchet 72/72.

### To verify in the lab (220171243705)
- `bedrock-mantle` event source and IAM namespace; Bedrock token field names; Lambda/ECS session-name format; Lambda/ECS `aws:ResourceTag` on the containment actions; `kms:Decrypt` invokedBy for Secrets Manager; suggestion precision (Q1 condition).

### Open
- UI: built on `Authsec-ui` branch `feat/agent-runtime-ui` (alert link switched).
- Production ingress: 1 MB body limit on `/authsec/ingest/aws/events`.

---

## 2026-11-04 — Azure blocks in tenants without PIM (AS-171)

- A colleague found every Azure access block stuck on "Applying" in a tenant without Entra ID P2: the PIM schedule read (added after 22 Oct, so AI Search had worked then) answers 400 `AadPremiumLicenseRequired`, and the block retried it every minute forever. That answer now means the tenant has no PIM, so nothing is time-bound and the block proceeds; any other PIM error still waits. Stuck blocks proceed on their next retry once deployed.

---

## 2026-10-30 — Enforcement with nothing to list (UI-062)

- Owner's call: the agent watches the whole cluster and agents can land in any namespace, so the namespace entry is unnecessary. Quarantine now reaches every namespace by default (iga-agent 0.6.1: one ClusterRole for networkpolicies and reading pods; the agent itself refuses kube-system, kube-public, kube-node-lease and its own namespace). Destruction stays in Roles per `enforcement.deleteNamespaces`.
- Access policies keep named roles (owner chose "named roles, offered when needed"): `bind` on every role would let a compromised agent or control plane make itself cluster-admin. RoleBindings are changed in every namespace; the agent reports `binding_roles` on its heartbeat; a policy for a role not allowed is refused naming it (`detail.role`, `detail.allowed_roles` on the preview blocker) and the form shows the command that adds it.
- UI: the setup dialog has "Let AuthSec enforce" instead of namespaces; the Enforcement tab has no namespace fields and says why access policies are off.
- AS-169: on omniman, support-bot showed "0 rules" after k3s-master's connection was removed and re-created (a read-only query on the replica showed its new grants ended `subject_retired` each sweep). The sweep's assignment-id lookup returned the removed connection's ended row for the same binding key; it now reads live rows only.
- UI-063 (owner's call after testing research-bot: per-role allowing does not scale): access policies act on every role (`enforcement.bindings.roles="*"`, iga-agent 0.6.2), installed by the console's setup command. The agent restores only subjects it recorded removing and never touches system: roles or the cluster's own namespaces.
- AS-170: upgrading k3s-master's agent to every role stranded support-bot (removed by 0.6.1, no receipt; restore refused). Restored by hand; 0.6.3 adds `enforcement.bindings.legacyRoles`, filled in by the console, so older removals stay restorable across the upgrade.
- To do: release iga-agent 0.6.1 (`make release` in iga-agent; the session's push was refused as a new public surface). The UI's commands name chart 0.6.1, so release it before deploying this UI.

---

## 2026-10-29 (cont.) — Kubernetes onboarding without cloning anything (UI-061)

- The iga-agent chart is published as an OCI artifact beside the image: `oci://docker-repo-public.authnull.com/charts/authsec-iga-agent` (pulls are anonymous, checked). `make chart-push` publishes it, `make release` pushes the image under its appVersion and then the chart. `image.tag` defaults to the appVersion, not the mutable `production` tag (which points at an old build reporting "dev").
- Add connection > Kubernetes is one dialog: a cluster name, optional namespaces to enforce in, and the command with everything filled in (chart and version, `VITE_API_URL`, workspace, a new ingest token). It waits for the agent to register and links to it. The old five-step wizard is gone: its chart path needed a clone, its control plane URL was the console's, it set no ingest token, and its hand-made row's name collided with the agent's registration.
- Enforcement and Scope commands name the same published chart.
- To do: push chart 0.6.0 (`make chart-push` in iga-agent; the automated push was refused by the session's permission check as a new public surface).

---

## 2026-10-29 — Enforcement turns on from the console alone (UI-060)

- Why: turning enforcement on still meant copying a token into a Secret and a Helm upgrade that swapped the agent's discovery credential, and discovery was refused until that ran. On k3s-master the upgrade failed (no `actuation.namespaces`) and discovery was 401 again.
- Backend: `POST /governance/connectors/:id/actuation` with `{"delivery":"agent"}` turns the connector **pending** (`actuation_enabled_at` set, no hash). Discovery stays on the ingest token. The registration response carries `actuation` (off/pending/on) to a verified caller; a pending connector takes the credential the agent offers (`actuation_token` in the body) once, only from a call a valid ingest token authenticated (never warn/off-mode unauthenticated), then refuses the ingest token as before. Re-posting rotates; DELETE turns off. Work can queue while pending. No migration: pending is "enabled, no hash". The old token-shown-once path (empty body) is unchanged.
- iga-agent 0.6.0 (`internal/credential`): with the actuation role and no token given by hand, the agent generates its credential, stores it in `<release>-actuation` (chart renders it with no data and grants get/update on that name only) with a conditional update so replicas converge on one, and offers it when the heartbeat says pending. A refused credential is dropped for good and discovery falls back to the ingest token (a hand-given token too). The heartbeat reports `actuation_credential` none/fixed/managed.
- UI: Turn on / Rotate / Turn off are one click; the tab says when the agent cannot take it up (no role, a hand-given token, older than 0.6.0) and gives the one Helm command (namespaces and binding roles, `--reset-then-reuse-values`, copy disabled while incomplete). No token panel, no Secret command, no switch-back step.
- Still a cluster-admin step by design: which namespaces the agent may write in (Kubernetes RBAC cannot be widened from the console).
- iga-agent 0.6.0 (`f854ec2`, image `iga-agent:0.6.0`, amd64+arm64) deployed to k3s-master as Helm revision 12, keeping the release's values: it still uses the hand-minted token (`actuation.existingSecret=authsec-iga-actuation`, controlPlane on the same Secret), so it behaves as 0.5.0 did until the backend with the hand-over is live. Then: run the Enforcement tab's command (it points controlPlane back at `authsec-iga-ingest` and clears the hand-given token), press Rotate, and delete the `authsec-iga-actuation` Secret.
- Backend and UI are committed on `authsec-staging`; the owner builds and deploys them.

---

## 2026-10-28 (cont.) — Enforcement on k3s-master; turning it off (UI-058, UI-059)

- Enforcement turned on for k3s-master from the console. Minting the token cut the cluster's discovery for 7 minutes (UI-058): the server then accepts its reports only under that token. The agent (Helm revision 7-9) now sends it for discovery and actuation; quarantine and access policies act only in `agent-live-demo` (role `llm-key-reader`).
- Live demo: `support-bot` in `agent-live-demo` (iga-agent `examples/live-demo`) logs WORKING / ACCESS BLOCKED / NETWORK BLOCKED every 5 s. An access policy on `rag-agent` / `rag-reader` was proven end to end (binding emptied, `can-i` no, then restored on end).
- `agent-demo`, `iga-demo` and `iga-test` deleted with their bots, and the demo ClusterRoles and the stale cluster-viewer binding of `agent-demo/ops-agent`.
- UI-059: enforcement can be turned off (refused while something is in force).
- Open: quarantine selects pods by one label (could match more than the workload); a token rotation needs the agent's pods restarted.

---

## 2026-10-28 (cont.) — Kubernetes enforcement from the console (UI-057)

- A Kubernetes connection has an **Enforcement** tab: "Turn on enforcement" mints the cluster's actuation token (governance:admin; "Rotate token" after a confirmation), shown once with the two commands to run in the cluster (a Secret, then a Helm upgrade with the quarantine namespaces and, for access policies, the binding roles and namespaces). It shows what the agent reports: quarantine and access policies "Can act" / "Waiting for the agent" / "Off", the mode, the plan.
- A sighting's page has **Quarantine** (reason required) and **Release**, and says whether the quarantine is blocked in the cluster, waiting, or not blocked (with the server's reason).
- Both need this UI deployed; the backend endpoints were already on authsec-staging. The cluster steps stay manual by design: the console never reaches into a cluster.

---

## 2026-10-28 — authsec-staging merged again; iga-agent 0.5.0 on k3s-master

- UI: 12 staging commits merged (Azure vocabulary, Azure agent Access Graph, tabs). `azureGraphSummary.ts` stays deleted (nothing imports it); 396 tests, lint 0 errors, build OK. Backend: nothing new on staging.
- **iga-agent 0.5.0 deployed** to `authsec-system` on k3s-master, the production cluster (Helm revision 6, image `iga-agent:0.5.0`, commit `3dc0e408b1ef`, amd64+arm64, pushed as its own tag; the registry's `production` tag was not touched). Behaviour unchanged: roles `discovery`, enforcement `observe`, no actuation token, `enforcement.bindings` off. It re-registered as the same discovery source and swept as before.
- Drift found and folded in: the release's values said `workspace.id` f25343ed…, but the ConfigMap had been changed with `kubectl apply` to 884d366f… (what the agent reports to). The upgrade sets 884d366f… in Helm, so a later upgrade no longer moves the agent to another workspace.
- The registry holds only `production` and `0.5.0` of iga-agent; 0.4.2 ran from the node's local image (`IfNotPresent`).
- Not yet possible here: Kubernetes access policies need the backend from this branch (prod runs `authsec-staging`), an actuation token, and `enforcement.bindings` on for chosen roles.

---

## 2026-10-27 — Manual test report: fixes on `feat/iga-enforcement`

The tester's report (9 bugs, aditya.app.authsec.ai) was checked against the code. None came from the access-policy work. Fixed, each with a test:
- **UI-050:** an Azure connection's Graph card read the Kubernetes sentence; the sentence now follows the provider.
- **AS-166:** the Slack message showed operator settings and Vault; users now read "Slack is not set up on this server", and the detail stays in the startup log.
- **AS-167:** the cluster counters read agent fields no agent sends (0.5.0 included); the panel now counts what Discovery holds for the cluster.
- **UI-051:** the Policy list's "Used by" line shows its full value on hover.
- **UI-052:** resource pages have Create policy. The form now fills a resource of every AWS type; before, the graph card's "New access policy" on Lambda, KMS, SQS, SNS or a Bedrock model opened with no resource.
- **AS-168:** an Azure tenant is named by its organization name (read on its next scan) instead of its GUID.
- **UI-053:** an unknown connection's breadcrumb reads "Not found", not "Bad Id".
- **UI-055:** S3 rows say "No account in the ARN" instead of "Unknown account".
- **UI-054 (found during the review, ours):** Kubernetes pages said policy is not supported although Kubernetes access policies are; they now offer one.

Then the rest, on the recommended options:
- **UI-056:** Azure Resources leaves Entra permissions out of its list and count (new inventory parameter `exclude_kind`), says how many, and shows them on request. Deploy the backend before the UI.
- **UI-055:** pattern rows (`*`, `/apis/*`) stay listed (a pattern can reach many resources); the list counts them and offers exact references only.
- **UI-051:** Kubernetes workloads lead with their own name instead of the agent's "container (Kind/name) in ns/namespace".

The report did not exercise any access-policy enforcement; those checks, and agent 0.5.0 on the cluster, are still to run.

---

## 2026-10-24 (cont.) — authsec-staging merged into `feat/iga-enforcement`

- Staging's PR #98 added an Azure data-plane table for AI Search, Key Vault, Service Bus and Event Hubs. This branch already maps those types, and more, in `services/iga_gov_access_azure_planes.go`. The merge keeps that table and drops staging's duplicate in `iga_gov_access_azure.go`.
- **Adopted from #98:** an allow of read and write on Service Bus or Event Hubs assigns Data Owner. A preview warning says it also manages the namespace. This branch had refused that combination.
- **#98's unit tests adapted to this branch's behaviour:**
  - a storage account block also covers queues, tables, files and the SAS paths;
  - a mapped type's read is its data and key actions, not the management read.
- Every removal and restore case those tests check still holds. #98's integration test (TestAccessPolicyAzureSearchIndex) runs unchanged.

---

## 2026-10-24 (cont.) — Open items closed

- **AS-138:** all 21 R2/R3 mutation routes now assert their audit row over HTTP (TestP3R2R3RoutesAudited, with a fake AgentCore for the push).
- **AS-135:** an Azure block never removes a PIM-activated or time-bound assignment, so the restore at the end can no longer make it permanent.
  - The check reads `roleAssignmentScheduleInstances` (api 2020-10-01).
  - In the preview, a time-bound assignment is a blocker.
  - If PIM activates one while a block is on, the job leaves it in place and records it as drift.
  - If PIM cannot be read, the preview warns and the job waits rather than removing.
- **AS-155** (recommended defaults; the owner may revisit):
  - The deploy's rollout waits 20 minutes, and it rolls back only after a crash or a failed verification, never on a timeout alone.
  - The pre-migration dump refuses to run unless the database volume has at least the database's size free.
- **UI-049:** reviewed in code. Only checkbox cells could clip their own focus ring, and they are now overflow-visible.
- **AS-154:** reviewed and accepted as a risk, with the reasons in ISSUES.
- **Final check, all green:**
  - backend: vet, unit tests, ratchet 72, full governance suite (449 s), RLS flows;
  - UI: type-check, 354 tests, lint with 0 errors;
  - agent: every test except the two chart NOTES tests, which need a reachable cluster and were already failing before these changes.

---

## 2026-10-24 (cont.) — Verification pass, and Kubernetes access policies (backend, UI, iga-agent)

### Checked against primary sources
- **Bedrock.** Global inference profiles check the model as `arn:aws:bedrock:::foundation-model/<model>`, with no Region. That ARN is now denied explicitly. Whether application profiles and prompt routers also check the model is not settled by AWS's docs; the preview says so (`app_profiles_unverified`).
- **Secrets Manager.** ListSecrets leaves out secrets scheduled for deletion by default, which is the documented `IncludePlannedDeletion` behaviour.
- **KMS.** Grants only allow, so an identity Deny still wins.
- **Lambda.** A function URL with auth type NONE skips IAM.
- **Azure.**
  - Every role GUID in the code matches Microsoft's built-in role pages: Key Vault, Search, Storage, Cognitive Services, Service Bus, Event Hubs, Reader, Contributor.
  - The Key Vault plane missed ARM's `Microsoft.KeyVault/vaults/secrets/write`, which sets a value through management. A write block now takes it, and a broader holder is reported as inherited.
- **Not checkable without an account:** the ARN a listing of SSM's root path is authorized on, DynamoDB's conditions, and the AS-135 PIM case.
- **The one unexplained full-suite failure** did not recur in four further runs.

### Kubernetes access policies (AS-165)
- **Backend.**
  - Migration 146: `iga_gov_k8s_access`, job `k8s_access`, instructions `remove_binding_subject`/`restore_binding_subject`, and `discovery_sources.enforcement_bindings`.
  - A policy names a Role or ClusterRole (graph id) and ServiceAccounts. Only block and all access are allowed.
  - One row per (ServiceAccount, binding), placed by the binding's `discovery_source_id`.
  - The job queues the instruction in its own workspace transaction, waits for the agent, removes again on drift (a sweep at least 15 minutes after the removal still lists the subject), and restores into the recorded binding uid.
  - Refusals: an agent without the switch (`k8s_agent_cannot_act`), no binding of the role (`k8s_no_binding`), and a second live block on the same subject and binding (`k8s_policy_conflict`).
  - Capabilities report `access_policies.k8s`. A ServiceAccount's access names each role's `role_id`.
  - Schema parity holds: fresh bootstrap equals an upgraded database.
- **iga-agent** (branch `feat/iga-enforcement`, chart and app 0.5.0).
  - Gated by `enforcement.bindings.enabled`, `namespaces`, `roles` and `clusterWide`.
  - The agent reads and writes the whole binding object, conditional on `resourceVersion`, and retries on conflict.
  - It reports the binding's uid only when it removed something. A restore into a replaced or deleted binding is reported, not done.
  - The chart grants get/update on bindings and `bind` with `resourceNames` limited to the listed roles. It never grants `escalate`, `create` or `delete`. Unset value blocks fall back to chart defaults.
  - The agent reports `bindings=` on its plan poll.
- **UI.** Kubernetes is a provider when the server serves it. The picker chooses a ServiceAccount, then a role it holds. The rule is fixed to block all access.
- **Not done:** allow (creating RoleBindings, which needs `bind` on every role customers want to grant), User/Group subjects, and a test against a live cluster. The NOTES chart tests need a reachable cluster in this environment and were already failing before this change.

---

## 2026-10-24 (cont.) — Kubernetes enforcement: prerequisites

### Done
- Mapped what Kubernetes access policies need (spec R1k, "blocked" until K-1 to K-3):
  - The instruction kind CHECK (last set in 026) needs a migration for new kinds.
  - The agent refuses payloads without `namespace` and `workload_name`, and has no RBAC client methods or RBAC write verbs.
  - A binding is stored only as per-subject `iga_policy_assignment` rows; its UID and resourceVersion are dropped.
  - Snapshots carry no ordering.
- K-1, ordering half (AS-164): a snapshot whose sweep started no later than the last accepted sweep of its source and cluster is refused with 409 `sweep_stale`. The authentication half was already done (AS-014).

### Next (needs the owner's go-ahead: it changes what the in-cluster agent may do in customer clusters)
- **K-2:** keep the binding's UID and resourceVersion (agent and wire model), and read bindings by identity.
- **K-3:** a separate actuation permission set in the Helm chart, per opted-in namespace:
  - `get`/`list`/`patch` on rolebindings;
  - `bind` limited by `resourceNames`;
  - `create` on subjectaccessreviews;
  - no `escalate`.
- **Instruction kinds:**
  - `remove_binding_subject` / `restore_binding_subject`, with a resourceVersion precondition and the before-state recorded;
  - `apply_rolebinding` / `delete_rolebinding` for an allow;
  - migration 146 for the kind CHECK;
  - an `iga_gov_k8s_access` deployment table mirroring `iga_gov_azure_access`.

---

## 2026-10-24 (cont.) — IGA enforcement, steps 7 and 8 (both repos)

### Step 7: Azure storage services, Service Bus, Event Hubs
- A storage account block now covers blobs, queue messages, table entities and files, plus every key and SAS path (listKeys, listAccountSas, listServiceSas). A container stays blobs only. An allow on an account still assigns a blob role and says so (`azure_allow_blobs_only`).
- New planes:
  - queues (Storage Queue Data Reader/Contributor);
  - tables (Table Data Reader/Contributor);
  - file shares (SMB Share Reader/Contributor, which keep file ACLs);
  - Service Bus and Event Hubs: receive is read, send is write, delete is refused. An allow names one level, because no built-in role does both without managing the namespace. SAS keys being on is warned (`azure_sas_keys_also`).
- All role GUIDs and data actions were checked against Microsoft's built-in-roles and permissions pages.
- Fixes:
  - Each plane has its own data prefix (`dataNS`), so a blob role on the account neither reaches a queue nor counts as inherited.
  - Wildcard data actions (`Microsoft.Storage/*`) count.
  - The auth mode is read on the top-level resource. Before, an OpenAI deployment, search index or Service Bus queue read its own properties and was refused.

### Resource-type descriptor (AS-163)
- Capabilities' `access_policies.types` (`igagov.AccessKindViews`) list each AWS type: service, noun, prefix, block only, the levels a block may name and the levels an allow may name. The form takes its rules from it (`typeRules`) and falls back to its registry for an older server.

### Step 8: Lambda, KMS, SQS, SNS
- **Lambda.**
  - Block: the function with every version and alias. A read block also refuses AddPermission, PutResourcePolicy and Create/UpdateFunctionUrlConfig.
  - Allow: invoking only.
  - The preview reads the function's resource policy from the last complete scan and warns `function_url_public` when a URL takes auth type NONE. No IAM block reaches such callers.
- **KMS.** Block only. Read is decrypt and CreateGrant; write is encrypt, data keys, sign and administration; delete is deletion, disable and imported material. Multi-Region keys are denied in every Region.
- **SQS.** Block every level and its hand-offs; allow the plain message actions.
- **SNS.** Block subscribe, publish, delete and hand-offs; allow publishing only.
- **UI.** One generic reader for these single-ARN types. The form shows only the levels an allow may name.

---

## 2026-10-24 (cont.) — IGA enforcement, step 6: Bedrock and AgentCore, block only (both repos)

### Done
- Action tables are now read from AWS's machine-readable service reference (`https://servicereference.us-east-1.amazonaws.com/v1/<service>/<service>.json`). The Secrets Manager and SSM tables were re-checked against it, and SSM gained the parameter resource policy (sharing) in its read block.
- `BedrockModelTarget`: picked through a foundation-model ARN or a system inference profile (`us.`, `eu.`, `global.`...) of it. Denied in every region, together with the profiles that route to it. Also denied: InvokeModel/InvokeModelWithResponseStream on `*` with `StringLike bedrock:ModelArn`, which covers application profiles and prompt routers when AWS sets the key. Read means calling the model (Converse authorizes as InvokeModel) and batch jobs. Write means building on it (customization, provisioned throughput, profiles, routers, evaluations). Delete is refused.
- `BedrockAgentTarget` (every alias and version) and `AgentCoreRuntimeTarget` (every endpoint), with read = invoke.
- New discovery source for picking: the resolver accepts a discovered Bedrock agent or AgentCore runtime by its `iga_workload` id. Its ARN comes from the recognition key, and its placement from the workload's support rows. This works in preview, create, edit and every view. No collector change was needed: the workload scan already lists them.
- UI: three new types (Allow off; Delete off for a model). Agents and runtimes are picked from the workloads list, models from records. The graph marks covered nodes.

### Not covered / to check
- OAuth (JWT authorizer) callers of a runtime do not use IAM.
- Whether `bedrock:ModelArn` is present for application profiles and prompt routers.
- Foundation models that no IAM policy names cannot be picked yet. A model list from the agents' `FoundationModel` attribute or from ListFoundationModels would add them.

---

## 2026-10-24 (cont.) — IGA enforcement, step 5: AWS SSM parameters, block only (both repos)

### Done
- `SSMParameterTarget` (`internal/igagov/access_ssm.go`), block only. Read: GetParameter(s), GetParameterHistory (it returns the current value), tags, and `AuthSecAccessPath`: GetParametersByPath on `parameter/` and every path above the parameter. The GetParametersByPath API reference says a role denied `/a/b` can still read it by listing `/a` recursively, so the block refuses listing those paths for its whole window (warned as `path_listing_blocked`). Write: PutParameter, labels, tags. Delete: DeleteParameter(s).
- Discovery already types these ARNs as `ssm_parameter` (generic fallback); no existence check: the ARN is exact.
- The block-only refusal now names the type's noun.
- UI: the SSM parameter type (Allow off), `parameterOf`/`groupParameters`, graph coverage of the exact parameter.

### To check against AWS
- Which ARN a listing of the root path "/" is authorized on.

---

## 2026-10-24 (cont.) — IGA enforcement, step 4: Azure OpenAI / AI Services (both repos)

### Done
- A data-plane entry for `microsoft.cognitiveservices/accounts` (and `/deployments`). Read: every inference action (chat, completions, embeddings, audio, realtime, images, search) and reading files, stored completions, thread messages and responses. Write: files, fine-tunes, assistants, responses, batches, stored completions, deployments. Delete: the same objects. Every level includes `listKeys`/`regenerateKey` (a key reaches all data). The management read is not included, so Reader is never removed.
- Allow: Cognitive Services OpenAI User (read; warned that it also creates assistants, responses and generations) or Contributor (write/delete).
- ARM properties: no `customSubDomainName` → blocker `azure_ai_keys_only` (Entra tokens need it); local auth on → warning `azure_ai_keys_also`.
- Role GUIDs and every action name were checked against Microsoft's built-in roles page and the provider operations page (2026-10-24); the Search role GUIDs from step 2 match as well.
- UI: OpenAI access-level wording.

### Not covered
- Other data planes of an AI Services account (Speech, Language, Content Safety, MaaS): a role reaching only those is refused for read/write/delete (unclassified) and removed by "all".

---

## 2026-10-24 (cont.) — IGA enforcement, step 3: AWS Secrets Manager, block only (both repos)

### Done
- `SecretTarget` (`internal/igagov/access_secretsmanager.go`), registered with `BlockOnly`. A block denies every secret named N in the account in every region (`arn:p:secretsmanager:*:A:secret:N-??????`): replicas, a secret re-created under the name and a pick through a selector row write the same document.
- Read denies GetSecretValue (BatchGetSecretValue checks it per secret) and the paths that hand the value on: replicate, rotate, resource policy, tags. Write and delete add `AuthSecAccessOverwrite` (CreateSecret on `*` with `ForceOverwriteReplicaSecret` and `secretsmanager:Name`). Never denied: actions without a resource type (ListSecrets, BatchGetSecretValue, GetRandomPassword), which a scoped Deny cannot reach.
- Service: an allow on a block-only type is refused (preview, create, edit); capabilities list `block_only`. The name is checked against ListSecrets of the latest published scan of the secret's own account: a complete scan that does not list it refuses (`resource_not_current`; this also catches a partial ARN such as `prod/db-backup` read as `prod/db`, and a secret scheduled for deletion), otherwise the warning `existence_not_verified`.
- UI: the Secret type in the form (Allow off), `secretOf`/`groupSecrets`, graph coverage by account and name in any region.

### To check against AWS
- Which ARN CreateSecret is authorized against when it overwrites a replica (the statement uses `*` and the name condition until then). Whether ListSecrets leaves out secrets scheduled for deletion by default.
- Step 3b (allow): the exact suffix and the UpdateSecret/DeleteSecret conditions on a live account.

### Known gap
- A secret reachable only through `Resource: "*"` has no Discovery row to pick. Projecting ListSecrets observations into `iga_resources` is a separate change.

---

## 2026-10-24 (cont.) — IGA enforcement, step 2: Azure Key Vault and AI Search (both repos)

### Done
- A per-type table of Azure data planes (`services/iga_gov_access_azure_planes.go`), built on Aman's `fix/azure-access-data-actions` review (its Key Vault and Search entries and role GUIDs kept; Service Bus and Event Hubs left for step 7 with their correct roles).
- Key Vault secrets: read getSecret/readMetadata/backup, write setSecret/update/restore/recover, delete delete/purge; allow Key Vault Secrets User / Officer. AI Search documents: read/write/delete; query keys for read, admin keys for read, write and delete; allow Search Index Data Reader / Contributor.
- Read on a mapped type no longer means the management read (a Reader role grants no secret): no false inherited-access blocker from a subscription Reader.
- AS-121 narrowed: a data role is unclassified only if it has data outside the mapped plane (Key Vault keys and certificates are still refused; "all" removes them).
- A live ARM read of the resource: vault on access policies and keys-only search service are blockers; a search service that also takes keys is a warning; an unreadable one a warning.
- UI: access-level wording for vaults and search services.

### To check against Azure
- The four data role GUIDs and the data action names were checked against the reviewer's notes and memory, not against a live tenant; verify with `az role definition list` before release.

---

## 2026-10-24 (cont.) — Staging review findings, round 1 (both repos, `feat/iga-enforcement`)

### Done
- Plan items 9 and 11 finished: Azure gaps on Discovery as a closeable notice (UI-042); an own-app subscription read that timed out or was throttled is `not_checked`, not "Reader denied" (AS-126).
- Access policies: failed AWS rows removed (AS-129), `$` in S3 folders (AS-130), End during a running check (AS-131), Azure inherited access after apply is drift (AS-132), Azure removals without R2 (AS-133), restore keeps condition version and description (AS-134), Azure scheduled status (AS-136), allow role warning (AS-139), 144 job-kind check (AS-140), quota warn at 10 / refuse at 20 (AS-141), list truncation (AS-142), Resume after a kept policy (AS-143), S3 tag/ACL/lifecycle/access points (AS-144), cross-workspace Edit/Pause/Resume/Delete tests, audit rows for the six access-policy routes (AS-138, part).
- Azure onboarding: fail-closed credential lookups and recorded unconfigured app (AS-145), env overlay never in production (AS-146), internal errors hidden and session mismatch 404 (AS-147).
- Links: every console path the backend writes is a page the console serves (AS-148, TestConsoleLinksNameServedPages).
- Auto-scan scheduler: change after claim wins (AS-149), time zone without time (AS-150), cross-workspace test, CI runs the scheduler and governance schema suites (AS-151), scheduler_active deployment-wide (AS-152).
- UI: UI-043 to UI-048.
- Checkpoint: full governance suite (529 s), all unit tests, ratchet 72.

### Open
- AS-135 (PIM activations restored as permanent): needs a live tenant with PIM.
- AS-138: the 21 R2/R3 mutation routes still have no audit_events assertion.
- UI-049 (shared TableCell clipping): needs a visual pass.
- AS-155 (deploy.yml rollback and backups): owner decision.

---

## 2026-10-24 — IGA enforcement, step 1: DynamoDB tables (branch `feat/iga-enforcement`, both repos)

### Done
- Backend: S3 documents pinned byte for byte (`71a413a`); a resource type is now an `AWSAccessTarget` registered in `igagov.AccessKinds()`, with one statement builder for every type (`ef6e8b6`); the service plans, previews and builds views through the target and the view gains `resource_type` and `region` (`fa9e531`); the DynamoDB table target (`31dd58b`); DynamoDB in the service (`4eaa3d3`) and its integration tests (`fd6fc4d`).
- DynamoDB semantics (checked against the AWS Service Authorization Reference, copies in the session scratchpad): a block denies the item actions on the table and everything under it, plus for read the stream, export, restores, AWS Backup jobs, Kinesis streaming, cross-account replicas, every PartiQL write and writes that ask for the item back; for delete DeleteTable and TTL; creating a replica of the table in any region (checked on the replica's ARN). An allow is item access on the table and its indexes only (DescribeTable with read; without read no PartiQL and ReturnValues NONE). Not closable in IAM, so a preview note: a write whose condition fails returns the item.
- Owner decisions applied: a block may name a table in another account, an allow may not (`resource_other_account`); a row no current scan supports is `resource_not_current`; patterns and global-table ARNs are refused.
- UI: resource-type registry (`18d634b`), API types (`50cd45a`), S3 pins (`c972595`), bucket/table switch and table picker (`e923bfe`), graph marks and card (`e5f606c`).

### To check against a live AWS account
- `aws iam simulate-principal-policy` for the generated documents (action names, the replica-region ARN). Condition keys DynamoDB actually sets (PartiQL `RETURNING`, `ReturnValuesOnConditionCheckFailure`) need real calls on a test table.

---

## 2026-10-23 — IGA enforcement, step 0: Azure access fixes (branch `feat/iga-enforcement`)

On top of `authsec-staging` (pulled 2026-10-23). Plan: fix the serious Azure access bugs first, then extend enforcement one service at a time (DynamoDB, Key Vault/AI Search, Secrets Manager, ...), then Kubernetes. Committed locally; nothing pushed.

### Done
- AS-118: Azure onboarding returns only to origins AuthSec serves (`3dc402d`).
- AS-119: a block that ends hands the assignments it removed to another live block on the same principal that still needs them gone (an edited policy's new version, another policy) instead of restoring them; an approved row holding handed assignments ends through `expiring`, so they are restored. `revoked` is appended atomically.
- AS-120: preview blocker `azure_policy_conflict` (block and allow on the same principal, overlapping scopes; the policy's own rows excluded on edit/resume); blocks never record AuthSec's allow assignments.
- AS-121: on non-storage resources "all" also removes roles with data actions in the provider namespace; read/write/delete with such a role is a preview blocker `azure_data_access_unclassified`.
- Tests: `TestAccessPolicyAzureOverlappingBlocks`, `TestAccessPolicyAzureBlockAndAllow`, `TestAccessPolicyAzureNonStorageData` (all three fail on the old code); the Azure test setup is shared (`azLab`).
- AS-122: a restore Azure can never accept (principal, role or resource gone) is skipped and recorded, and the row ends, so the policy can be deleted; transient errors keep retrying. AS-123: a block that fails to deploy after removing assignments restores them first, then ends `failed`. `TestAccessPolicyAzureRestoreFailures`, `TestAccessPolicyAzureFailedDeployRestores` (both fail on the old code).
- AS-124 (both repos): `/iga/policy/setup[/section]` forwards to a connection's tab with the query kept, so Slack messages already sent work; Notifications appear on Azure connections; readiness remedies name the identity page or the connection's IaC tab.
- AS-125: the schema guard counts 137/144's tables, and its key checks (hidden behind the count) list 144's connector/identity ids and both tables' `created_by` with reasons; `tests/igagovschema` passes.
- Azure gap notices on Discovery: not a bug. Akash removed the strip on purpose (1d1d9d9, abaa356); gaps stay on the connection's Overview and Coverage tabs. Only the stale comment was fixed (UI `da15334`).
- AS-126: `ConnectCustom` reads subscriptions 4 at a time (`customSubscriptionReads`), so large tenants no longer time out.
- AS-127: new enforcement bindings get template v2 only while R2 is available (schema verified), else v1.
- The full governance suite (`IGA_TEST_DSN` only; with `TEST_DATABASE_URL` also set, one test resets the database under the others) and all unit tests pass.

### Next
- Step 0 is done. Allow re-apply stays as it is (owner's decision, 2026-10-23): an allow removed outside AuthSec is re-applied at the next check on AWS and Azure, and ending the policy is how access is revoked.
- Next: step 1, AWS DynamoDB access policies.

---

## 2026-10-22 — Azure access policies reach data planes (branch `fix/azure-access-data-actions`)

### Done
- Found in production: a block on a Foundry project's identity left its agent answering, because the agent reads an Azure AI Search index with Search Index Data Reader, a role with data actions only, and a block outside storage accounts looked at management actions only.
- `azureActions` now adds data actions (and key listings) for AI Search, Key Vault secrets, Service Bus and Event Hubs (`azureDataPlanes` in `services/iga_gov_access_azure.go`); an allow assigns Search Index Data Reader/Contributor and Key Vault Secrets User/Officer there. Storage accounts and every other type are unchanged. The preview notes AI Search API keys and Key Vault access policies, which role assignments do not cover.
- Tests: `TestAzureActions*`, `TestAzureBlockReachesSearchIndexData`, `TestAzureAllowAssignsDataRoles`, `TestAzureDataPlaneChildTypes` (unit); `TestAccessPolicyAzureSearchIndex` (integration). The existing `TestAccessPolicyAzure` and the AWS access-policy tests still pass.

### Known limits
- Cognitive Services / Azure OpenAI and Cosmos DB are not in the table: Cosmos DB's data RBAC is not ARM role assignments, and OpenAI's data actions need a decision on what "read" means for a model.

---

## 2026-10-20 — Azure discovery made multi-tenant; access policies on Azure (branch `fix/azure-tenancy`)

### Done
- PR #92 (Azure onboarding): migrations renumbered 141–143; 18 files run under RLS (`scripts/tenant-rls-files.txt`); workspace-qualified joins; `Test_Isolation_AzureDiscovery`, `Test_AzureProjectionUnderRLS`.
- Access policies on Azure resources (migration 144, table `iga_gov_azure_access`, job `azure_access`), same routes and statuses as AWS. Allow: AuthSec creates a role assignment (Storage Blob Data Reader/Contributor on storage accounts, Reader/Contributor elsewhere) and deletes it at the end. Block: AuthSec records and removes the principal's own assignments on the resource that grant the access, and restores them on End, Pause or expiry. `TestAccessPolicyAzure` (fake RBAC client).

### Known limits
- Azure RBAC has no customer deny: access from a broader scope (resource group, subscription) is a preview blocker (`azure_inherited_access`); access through Entra groups is not examined.
- Assignments have no expiry of their own; the end depends on AuthSec's job.
- AuthSec's Azure app needs `Microsoft.Authorization/roleAssignments/write` and `/delete` on the subscription (blocker `azure_write_access_missing`).
- Committed locally; nothing pushed.

---

## 2026-10-22 — Azure access policies match AWS in the console (branch `feat/policy-azure-backend`)

On top of 2784c81 (switch removal) and 1ad9b4d (SPEC-access-policies.md, D-114). Committed locally; nothing pushed.

### Done
- D-114: Azure on `/graph`, `/graph/expand`, `/graph/path` (`internal/igaread/traverse_azure.go`): identity -> role assignment -> resource or leaf scope; reverse from a resource lists the assignments and their holders. AWS and k8s responses unchanged (contract test).
- Policy views say the cloud (`resource.provider/name/kind`, `roles[].kind`, `deployments[].target_ref`, `?provider=`); readiness `azure_subscriptions`; provider wording; new status `ending` until every deployment has left the cloud; migration 144 checked on its own (Azure 503 without it, AWS unaffected).
- Tests: `TestP2AzureGraph*` (reverse, forward, isolation), `TestP2AzureGraph*` unit tests, `TestAccessPolicyAzure` extended, `TestAccessPolicyAzureWithout144`.

### To check after deploy
- `GET /api/iga/v1/graph?root=resource:9cbb0fd8-5c8f-4c70-a972-672c93d10873&direction=reverse`: storage account <- Storage Blob Data Reader <- authsec-agent-iga-project-test-01.
- `root=identity:302bd535-ef0c-4196-af09-c975eb3c5b82`: its storage and Search assignments.
- `GET /api/iga/v1/policy/access-policies/readiness`: Authnull (6811c717…) ready.

---

## 2026-10-13 — Ritam's IGA work made multi-tenant (branch `fix/governance-tenancy`)

Review of all 102 non-merge commits by ritam77 / ritamAN77 / Ritam Kundu since 2026-10-05 (7 parallel reviews), then the fixes. Kept every feature and its logic; changed how each transaction is scoped. Committed locally; nothing pushed.

### Done
- AS-110 webhook SSRF (`bba54ca`); AS-111 cross-workspace user deletes and purges refused (`7005360`); migration 131 (RLS on every workspace table; a workspace reads the users it has memberships for).
- AS-108: `tenancy.InWorkspace` / `InWorkspaceRead`; policy jobs' `InTx` runs under RLS for the job's workspace; 56 governance/IGA files converted (six implementer groups: findings and evidence; authoring, owners, reviews, settings, events, notify; deployments and the AWS executor; rollout and the enforcement binding; IaC, Slack, job queue, legacy compat; Ritam's older discovery/k8s/actuation code). Cross-workspace statements carry TENANT-EXEMPT reasons. The quarantine is empty.
- Ratchet: multi-line raw SQL is counted (AS-112); RLS-files guard (`scripts/tenant-rls-files.txt`): a base handle there only opens a workspace transaction. Main baseline 82 → 72.
- Migrations 132 (iga_gov_notification unique per workspace) and 133 (iga_gov_job kind CHECK re-created; 052 had been edited in place).
- Discovery ingress: `enforce` by default when `ENVIRONMENT=production` (set `IGA_DISCOVERY_INGEST_AUTH=warn` explicitly to keep the old behaviour); no workspace-existence oracle.
- AS-113 found during the conversion: an actuation report could change another workspace's agent (id-only update).
- id-only updates in deployments, IaC, actuation, discovery and k8s now also match workspace_id; IGAGovAttemptLog refuses a workspace other than the job's.
- The long-failing TestP3T311TrustLiveWithdrawArchiveIsolation was a test race (asynchronous audit write); fixed.
- CI: the IGA isolation check runs on pull requests.

### Verified
- build, vet (incl. integration tags), ratchet, unit tests, flows/onboarding/flagsoff, the full Phase 3 suite on a fresh database (all pass), IGA isolation check, schema parity: a database built by current staging upgrades with 131-133 to the fresh schema.

### Later the same day (PR #89 conflicts)
- authsec-staging gained Phase 3 R1b, R2 and R3 (Ritam, 060-062); merged into the branch and converted to RLS like the rest (AS-114), with cross-workspace tests for R2 grants/revocations, the R2 expiry job and R3 runtime controls.
- Found and fixed: the RLS-files guard matched nothing on gawk (AS-114); 133 had dropped R2's job kinds (AS-115, migration 134); 061's plan check accepted any direct split through a NULL comparison (AS-116, migration 135); R3 holds/budgets could name another workspace's rows (AS-117, migration 136).
- tests/igagovschema (failing on staging as well) brought up to date with R1b/R2/R3 and the tenancy migrations.

### Next
- AS-112: burn down the 72 older unscoped statements.
- Before deploying: mint discovery ingest tokens for every collector (production now enforces), see DEPLOYMENT_CHECKLIST.

## 2026-10-12 (cont.) — authsec-staging merged again (PR conflicts)

The PR from fix/p0-containment to authsec-staging had conflicts; staging was merged into the branch locally (120 commits: IGA governance phase 3, migrations 047-059). Nothing pushed.

### Conflicts and how they were resolved
- `go.mod`: our direct requirements kept; `go mod tidy` (same versions as staging).
- `cmd/main.go`: both shutdown steps (policy job worker, metrics server).
- `services/policy_warning_senders.go`: staging's `notify.Webhook`; `internal/notify` now defaults to the SSRF-safe client (AS-042 would otherwise have regressed).
- User deletes (`admin_invite`, `admin_user`, `enduser`, `scim_admin`): our scoped transactions kept, staging's 409 `user_has_audit_history` added on top.
- `database/workspace_repository.go` DeleteTenant: our RLS transaction with staging's purge order and `authsec.workspace_purge` flag; users are counted before the cascading workspace delete.
- `001_bootstrap.sql`: staging's 047-059 block, then ours (101-130), so 111's RLS loop covers the new tables.
- Semantic: `policyID` declared twice (ours renamed `spirePolicyID`).
- Four staging tests assumed lenient behaviour: a foreign body workspace is now 404 (AuthMiddleware), users need a home workspace (105), the purge runs as the workspace owner (no super admin), and the tenancy context is set in harnesses.
- Staging's purge test found AS-109 (workspace delete always 500 on our branch); fixed.

### Verified
- Upgrade path: a DB migrated by the staging binary (58 migrations) upgrades with this build (21 applied) to the same schema as a fresh install (`scripts/schema-parity.sh`).
- Ratchet: main 0; staging's 295 statements quarantined (AS-108).
- TestP3T311ProposeCompileApprove and TestP3T311TrustLiveWithdrawArchiveIsolation fail on staging itself as well (audit rows); not caused by the merge.

## 2026-10-12 — Manual test reports (two interns): verified and fixed

Two manual test reports (Identity Providers, Directory Sync, Custom Domains, Groups/Team; Apps, Clients, Roles, Logs) were checked against the code; every reported failure was reproduced or traced before it was changed. Committed locally; nothing pushed.

### Done
- **UI-035/UI-036** (UI `4f49ee9`): IdP Edit used the table row key as the id and always opened the SAML page; OIDC had no edit page and its activate/delete used a name slug. All actions now use `identity_providers.id`; new OIDC edit page; breadcrumb and back fixed; Microsoft/GitHub field names and help.
- **UI-037** (UI `d7ecfac`): the pre-registration mutation dropped `client_kind`, so "AI Agent" clients were stored as `human_app`. "Approved" right after pre-registration is intended (admin pre-registration is the approval).
- **AS-104** (`8434ffe`, UI `2d616a4`): role delete 500 reproduced (composite FK SET NULL on an application's default role; RESTRICT from memberships for admin/held roles). Now deletes, or 409 with a reason.
- **AS-105** (`cc29ba4`, `45d556f`, UI `b954a42`): directory sync secure defaults; AD `use_ssl=false` was stored as true (GORM default tag); AD skip-verify refused in production unless `DIRECTORY_SYNC_ALLOW_SKIP_VERIFY=true`; Entra always verifies TLS; editing Entra kept failing (secret required) and loaded the AuthSec workspace/client ids as the Entra tenant/app; duplicate name 409.
- **UI-038** (UI `b954a42`): the "akashnr" pre-fill was the browser filling the operator's own login (`autoComplete="username"/"current-password"`), not stored data; secrets are masked by the API and never reached the form.
- **AS-106** (`3700865`, UI `4d999d5`): domain names validated on both sides; DNS verification says why it failed; another workspace's domain is 404.
- **UI-039** (UI `aad18eb`): Team page Invite member action.
- Tests: Test_RoleDelete, Test_SyncConfig_TLSSettings, Test_SyncConfig_EntraUpdateKeepsSecret, Test_CustomDomains_ValidateAndExplain (each fails on the old code), TestValidateDomainName, TestMatchTXT, TestCheckADSkipVerify; UI identityProviders, resourceServersApi, syncConfigForm, domainValidation tests.
- Verified: backend build, vet, unit tests, flows/onboarding/flagsoff integration suites, ratchet 0; UI type-check 0, 181 tests, lint 0 errors, build.

### Not changed (decisions or not reproducible)
- **UI-040 Groups**: no Groups page exists in this build by design (routes removed; UsersPage says so). Owner decision: build it or leave it out. Found **AS-107** on the way (`/authz/groups/:id` parses UUIDs as integers).
- **Entra "an error is displayed"** (Directory Sync 9): no error text was captured. Causes fixed: the edit-mode tenant/app id, the secret requirement, autofilled credentials. Remaining causes are configuration (Graph `User.Read.All` application permission with admin consent, now stated in the form). Test Connection still performs a full dry-run fetch, which can hit the 30 s UI timeout on large directories.
- **Plain LDAP** is still allowed (warned in the UI and logged); refusing it needs StartTLS support or an owner decision.

## 2026-10-08 (cont.) — AS-081 multi-tenant SPIRE; Phase 6 complete

Owner decision: make the embedded SPIRE control plane multi-tenant. Committed locally; nothing pushed.

### Done
- **AS-081** (agent, merged):
  - Migration 120 adds `spire_*` control-plane tables, one per workspace under RLS. They replace the per-workspace-database tables the code still queried.
  - Repositories run on the scoped layer.
  - PKI provisioning and the JWT routes are behind `AuthMiddleware` and need owner or admin.
  - Node attestation uses single-use workspace join tokens (new `/v1/join-tokens` admin endpoints).
  - Agent and mTLS routes take the workspace from the verified client certificate, which must chain to that workspace's CA.
  - The `/spire` headless routes are behind `AuthMiddleware` and scoped. `oidc/exchange/spiffe` returns 410.
  - The production startup refusal is removed.
  - Rate limits now key on the trusted client address (`90e3c03`).
- **Phase 6:**
  - Legacy gin keys retired (`ad67c6c`).
  - RLS fails closed for `authsec_tenant` (130, `a9b63f1`).
  - The `authsec_platform` BYPASSRLS role remains a superuser deploy step.
- **Deploy:** `docs/DEPLOYMENT_CHECKLIST.md` written for the manual deploy.
- **Bootstrap fix:** the 120/130 blocks were rebuilt after the merge left a conflict marker (`7916dda`).

### Verification
- Build, vet and unit tests pass.
- The flows, onboarding and flagsoff suites pass, including 7 new SPIRE tenancy tests and 6 certificate-auth unit tests.
- Ratchet 0; schema parity holds over 66 migrations.

### Left for later (from the AS-081 review)
- Vault mount `pki/` prefix handling is inconsistent across services.
- `/v1/jwt/renew` renews any valid token the caller holds.
- Within one workspace, any SVID can renew any attested workload.
- The headless OIDC signing key is in process memory only.
- `spire_audit_logs.workspace_id` is nullable text.

---

## 2026-10-08 — Owner decisions applied; staging merged

The owner accepted the recommendations. Committed locally; nothing pushed.

### Done
- **AS-060**, two parts:
  - Resource URIs are unique per workspace; a URI that another workspace holds can be registered only by the owner of its host (a verified workspace domain), and lookups resolve to that owner (`7ef036a`).
  - Workload-identity issuers are unique per workspace. The token endpoint tries each provider for the issuer, needs exactly one to accept the token, and binds the result to the requested client (`6d7b64b`).
- **AS-098:** `.env` is untracked in both repos.
- **OPS-001:** the deploy jobs already run in a `production` GitHub Environment; required reviewers must be added in the repo settings.
- **AS-015:** already sends Deprecation and Sunset headers; retirement waits for the SDK.
- **Two stale IGA integration tests** fixed (`757b337`); the whole `tests/integration` package passes.
- **CLAUDE.md:** stale facts updated.
- **`authsec-staging` merged into both branches.** It had moved by 26 backend and 7 UI commits.
  - **Migration renumbering:** staging's 043–046 have already run in production, so this branch's migrations moved, in the same order, to 101–119.
  - **Discovery ingress:** staging's ingest tokens replace this branch's collector tokens. The actuation-token binding is kept.
  - **Kubernetes reads:** staging's new features run under this branch's RLS reads.

### Migration renumbering
| Former | Now |
|---|---|
| `043_login_tickets` | `101_login_tickets` |
| `044_trusted_issuer_workspace` | `102_trusted_issuer_workspace` |
| `045_tenancy_expand` | `103_tenancy_expand` |
| `046_tenancy_backfill` | `104_tenancy_backfill` |
| `047_tenancy_contract` | `105_tenancy_contract` |
| `048_tenancy_indexes_uniques` | `106_tenancy_indexes_uniques` |
| `050_session_token_revocations` | `107_session_token_revocations` |
| `051_audit_events_append_only` | `108_audit_events_append_only` |
| `052_users_delete_permission` | `109_users_delete_permission` |
| `053_voice_active_sessions` | `110_voice_active_sessions` |
| `054_row_level_security` | `111_row_level_security` |
| `055_platform_rows_null` | `112_platform_rows_null` |
| `065_auth_lockouts` | `113_auth_lockouts` |
| `066_ciba_request_resource_binding` | `114_ciba_request_resource_binding` |
| `068_otp_entries_scope` | `115_otp_entries_scope` |
| `069_tenancy_ws_index_backfill` | `116_tenancy_ws_index_backfill` |
| `070_entra_tenant_id_expand` | `117_entra_tenant_id_expand` |
| `071_resource_uri_per_workspace` | `118_resource_uri_per_workspace` |
| `072_wip_issuer_per_workspace` | `119_wip_issuer_per_workspace` |

`067_discovery_collector_tokens` was removed: staging's ingest tokens replace it.

### Release notes (deploy)
- **Migrations:** staging's 043–046 have already run in production. On deploy, 101–119 apply in order; on a database that never had them, all of them apply.
- **Discovery ingress:**
  - `DISCOVERY_ALLOW_UNAUTHENTICATED_INGRESS` and `/discovery/collector-tokens` are gone. Use `/discovery/ingest-tokens` and `IGA_DISCOVERY_INGEST_AUTH`.
  - The default `warn` mode accepts unauthenticated reports. Set `enforce` once every collector has a token.
- **Resource servers:** registering a URL that another workspace already uses now needs a verified domain covering its host.
- **Workload federation:** the `client_id` a token request names must be the client of the workload the token maps to.

### Waiting on the owner
- **AS-081:** the embedded SPIRE control plane. The UI's SPIRE wizard points customers at `/spiresvc`, so this needs a product call before removal. Also check that production does not set `ENABLE_EMBEDDED_SPIRE`: since `deb5645` the server refuses to start with it in production.
- **OPS-001:** add the required reviewers.
- **AS-097:** run the contract migration after the next deploy.
- **AS-098:** rotate the secrets if they were ever used outside dev.
- **ENV-001.**

---

## 2026-10-07 (cont. 3) — "complete what's left"

Branches `fix/p0-containment` (backend) and `feat/ui-voice-perf` (UI); nothing pushed.

### Done
- **Ratchet 151 → 0.** Every raw SQL statement outside `internal/tenancy` is either handed to the scoped layer or carries a specific TENANT-EXEMPT reason.
  - **New scoped helpers:** `tenancy.GormExec` and `tenancy.GormRaw` for GORM code, and `tenancy.InsertContext` for `INSERT ... VALUES` under RLS.
  - **Ratchet rules:** a scoped or exempt statement covers its whole multi-line SQL string, and every raw string's open/closed state is tracked. This was checked with probe files.
  - **Quarantined code:** embedded SPIRE (AS-081) is not counted.
  - **IGA/graph cluster** (agent):
    - the GitHub and Kubernetes projections now run under RLS;
    - the claim and recovery loops carry exemption notes;
    - AS-103 fixed.
- **Bugs fixed, each with a test that fails on the old code:**
  - AS-077: a successful PKI retry never marked the workspace active.
  - AS-103: governance revocation crossed workspaces for a subject with memberships in two workspaces.
- **Workspace predicates added to lookups that matched by id alone:**
  - SPIRE cleanup on service-account delete;
  - the connector broker's last-seen updates;
  - trusted-issuer revocation;
  - resource-server tool counts;
  - the provisioning resource-server name;
  - the scope resolver's group subquery;
  - the applications connections joins;
  - SoD `user_groups`;
  - birthright lookups.
  - Policy role ceilings read only the workspace's own roles or platform roles.
- **Test fixture:** the provisioning fixture failed after AS-061 (`11ca70d`); it now uses an application role.
- **UI-033:**
  - per-person UI state (wizard progress, tours, dismissed notices) is keyed by workspace and user;
  - the `Tenant*` cache tags are renamed.

### Verification
- Build, vet and unit tests pass.
- The flows, onboarding and flagsoff suites pass.
- The igagraph and ownership (governance, provisioning, agent policy) suites pass on throwaway DBs.
- UI: 27 files / 167 tests, tsc, lint with 0 errors, and the build all pass.

### Still open (owner decisions or a deploy)
- AS-060: per-workspace resource URIs need ownership verification first.
- AS-015, AS-081, AS-097 (contract), AS-098, OPS-001, ENV-001.
- AS-092: deferred, cosmetic.
- UI-022: browser end-to-end tests.

---

## 2026-10-07 (cont. 2) — P2/P3 burn-down, schema parity, ratchet

Branch `fix/p0-containment` (backend) and `feat/ui-voice-perf` (UI); nothing pushed.

### Done
- **AS-065:** SPIFFE SVIDs are verified by kid against the workspace bundle, and the tenancy context is set (`0b0ec03`).
- **AS-076:** PSAT verification is never switched off by `ENVIRONMENT`; skipping it needs an explicit flag (`e65fff6`).
- **AS-078:** admin WebAuthn and MFA status act in the signed-in workspace (`4fb6ccd`, `9291044`; UI `b1faa55`). Before this fix, an admin could get passkey-registration options for another workspace's account with the same email.
- **AS-079:** platform rows are `workspace_id IS NULL`, with a CHECK against new system-workspace rows (055, `456ffd4`).
- **AS-080:** `scripts/schema-parity.sh` shows that a fresh bootstrap and an upgraded DB end with the same schema. 069 adds the two indexes the upgrade path had missed (`456ffd4`).
- **AS-081:** embedded SPIRE is refused at startup in production and staging (`deb5645`).
- **AS-094:** dead config and code deleted, about 930 lines (`04eeb37`).
- **AS-097:** expand step for `entra_tenant_id` (070, `a44fa5a`).
- **AS-060:** the ADR records why four uniques stay global for now, and the steps to finish (`87aec78`).
- **Ratchet:**
  - It now skips RLS-only packages and statements handed to the scoped layer (`538b92d`, `ef6c39a`).
  - SCIM writes moved onto the scoped layer (`24ef0e7`).
  - 445 → 303.
- **IGA FK catalog test** updated for 047 (`2bd9077`).

- **Ratchet 303 → 175.** The admin controllers, the platform and end-user controllers, and the OAuth AS follow-up statements moved onto the scoped layer, plus most repositories. Statements that run before a workspace is known carry specific TENANT-EXEMPT reasons. The parallel agents found and fixed three cross-tenant or broken-flow bugs:
  - AS-099: admin sign-up could take over another workspace's pending domain (`946237b`).
  - AS-100: AD/Entra sync never created memberships (`64ccc89`).
  - AS-101: end-user sign-up deleted other workspaces' pending registrations (`30d546a`).
  Eight unrouted legacy `UserController` handlers were also deleted (`3dabc45`).
- **After the agents:** the agent action guard is scoped (AS-102, `70ad2fe`). The voice repository rewrite an agent left uncommitted was verified and merged (`c992db2`). Platform and pre-session statements got specific exemptions (`ecfcb02`). Ratchet now 151.
- **Interrupted:** two of the three agents hit the spend limit. Their committed work is merged and verified (build, vet, unit, flows, onboarding and flagsoff all pass). Left to do: `services/oauth_as_service.go`, `scope_resolver.go` and `governance_certify_service.go`, and `database/ciba_auth_repository.go` and `user_repository.go`.

### Verification
- Build, vet and unit tests pass.
- The flows, onboarding, flagsoff and igagraph suites pass.
- Migrations 055, 066–070 were rehearsed on clones of the scratch DB; all are idempotent.
- Schema parity: fresh == upgraded.

### Release notes (deploy)
- **Migrations:**
  - 055: platform rows. The `migrations:*` permissions are removed, and every workspace admin role gains `users:read` and `users:write`.
  - 069: indexes.
  - 070: `entra_tenant_id`, kept in sync with the old column by a trigger.
- **New or changed settings:**
  - `SPIRE_K8S_INSECURE_SKIP_TOKEN_VERIFY` and `SPIRE_DEV_MTLS_BYPASS`: development only.
  - `ICP_SERVICE_URL` is required in production when SPIFFE SVIDs are used.
  - `ENABLE_EMBEDDED_SPIRE` is refused in production and staging.
  - `ADMIN_CROSS_TENANT_ACCESS` is removed; nothing read it.
- **Admin MFA status:** send `workspace_id`. Without it, an email that exists in more than one workspace now gets a 400.

### Needs the owner
- AS-098: `.env` is tracked with dev secrets. Confirm that no environment uses these values, then untrack the file.
- AS-081: fix or remove the embedded SPIRE control plane.
- AS-015: retire legacy `/uflow/auth/ciba` (needs a Python SDK change).
- AS-097: run the contract migration after the next deploy.
- OPS-001: the deploy-on-push process.
- ENV-001: the root-owned Go module cache (needs `sudo`).

---

## 2026-10-07 (cont.) — Data layer, auth P0/P1 remainders, IGA reads

Same branch (`fix/p0-containment`), nothing pushed.

### Done
- **Scoped layer:**
  - Legacy CIBA, device codes, TOTP devices, and the workspace-plane devices, CIBA and TOTP repositories (`b8cf865`, `4a4c2a2`, `5489e6f`, `84b80ac`).
  - The unused `EndUserRepository` was deleted (`143f93d`).
  - IGA graph and Kubernetes graph reads take the workspace from the tenant context and run under RLS (`28c92ca`, `b940571`).
  - Ratchet 464 → 445.
- **Auth and security:**
  - AS-014 (`fa5a39c`)
  - AS-044 and AS-015 (`53e8b81`)
  - AS-018 (`09a8bff`)
  - AS-025 (`21396a2`)
  - AS-038 (`f77562e`)
  - AS-064 (`ea07bb1`)
  - AS-083 (`e7ead9d`)
  - AS-095 (`6a243ce`)
- **Fixes found while merging:**
  - A `//` TENANT-EXEMPT note inside a SQL string broke admin sign-up (`6b5a98a`).
  - The IGA FK catalog test now covers 047's `cloud_*` workspace keys (`2bd9077`).

### Verification
- Build, vet and unit tests pass.
- The flows, onboarding, flagsoff and igagraph suites pass.
- The ratchet is at 445 against a baseline of 446.
- Migrations 066–068 were applied twice to a clone of the scratch DB: they apply cleanly and are idempotent.
- `001_bootstrap.sql` applies to an empty DB and reaches the same end state.

### Release notes (deploy)
- **Migrations:**
  - 066 adds `workspace_ciba_auth_requests.resource_server_id`.
  - 067 adds `discovery_collector_tokens`.
  - 068 adds `otp_entries.workspace_id` and `purpose`.
- **Discovery collectors:** collectors without an actuation token stop reporting. To keep them reporting, do one of these:
  - mint a collector token (`POST /authsec/discovery/collector-tokens`) and set it as `controlPlane.sourceToken`;
  - set `DISCOVERY_ALLOW_UNAUTHENTICATED_INGRESS=true`.
- **CIBA:** workspace CIBA needs HTTP Basic client authentication. `CIBA_ALLOW_UNAUTHENTICATED_CLIENTS=true` is a temporary opt-out.
- **Registration:** `POST /uflow/user/register` now only starts registration. The account is created by `/user/register/complete` with the emailed OTP.
- **OTP codes:** codes issued before the upgrade no longer verify. Users request a new one.
- **Host checks:** Host, Origin and `X-Forwarded-Host` count only for allow-listed hosts. Set `CORS_ALLOW_ORIGIN`, `BASE_URL` and `TRUSTED_PROXIES` correctly.

### Still open
- AS-015: retire legacy `/uflow/auth/ciba` (the Python SDK has no client secret).
- AS-060, 065, 076, 078, 079, 080, 081, 094, 097.
- The ratchet's remaining 445 raw statements.
- UI-033, OPS-001, ENV-001.

---

## 2026-10-07 — Voice tables, row-level security, remaining areas and P2/P3

**Owner asked for:** build the voice-auth tables; switch on RLS; move the remaining areas onto the scoped layer and work through P2/P3. Committed locally on `fix/p0-containment` (backend) and `feat/ui-voice-perf` (UI, stacked on `fix/ui-integrations`); nothing pushed.

### Done
- **Voice auth (AS-047), `208d8e7`:**
  - Migration 053 adds `voice_active_sessions`.
  - The voice flow was unsafe as well as broken, so voice backends must now authenticate as an OAuth client of the workspace, and a session belongs to its client.
  - UI watcher re-mounted (`d773999`).
- **Row-level security (AS-050), `978e8d7`:**
  - Migration 054 enables and forces the `tenancy_isolation` policy on all 163 workspace tables.
  - `internal/tenancy` transactions set `app.workspace_id` and `SET LOCAL ROLE authsec_tenant`, because superusers bypass RLS.
  - A test fails if any workspace table lacks the policy.
- **Multi-tenant sign-up (AS-030), `c9b6b11`:** single-tenant guard removed; a second workspace signs up end to end.
- **Scoped-layer migration:**
  - Admin users, seeding, the workspace registry, end-user lookups and sign-up writes (`f397c7a`, `fd643db`).
  - Ratchet 482 → 464.
- **P1/P2 fixes:** AS-033, 034, 004, 036, 042, 061, 067, 071, 072, 073, 075, 082, 096. See `ISSUES.md`.
- **UI:** route-level code splitting (UI-034).

### Interrupted
- All three parallel agents hit the account spend limit.
- Their committed work was merged and verified after each set (build, vet, unit, all integration suites, upgrade rehearsals 053, 054 and 065, each 0 failed).
- Small uncommitted remainders were finished and verified here: the AS-061 connection-grant check, and the SSRF client.
- One large uncommitted remainder was **discarded**: the database/ device, CIBA, TOTP and OTP repositories moved onto the scoped layer. It conflicted with the newly merged TOTP lockout code and was untested. That migration is still to do.

### Release notes (deploy)
- **Row-level security:** run `scripts/create-tenant-role.sql` if migration 054 logged that it could not create `authsec_tenant`.
- **New settings:**
  - `TRUSTED_PROXIES` (unset means forwarding headers are ignored)
  - `AUTH_LOCKOUT_MAX_FAILURES`, `AUTH_LOCKOUT_WINDOW`, `AUTH_LOCKOUT_DURATION`
  - `METRICS_TOKEN` or `METRICS_ADDR` (otherwise metrics are not exposed)
  - `OUTBOUND_ALLOWED_HOSTS`, `OUTBOUND_ALLOWED_CIDRS`
- **Startup now refuses to run when:**
  - `ENVIRONMENT=production` and the native signing key is ephemeral, unless Vault works or `NATIVE_RSA_PRIVATE_KEY_B64` is set;
  - XAA issuance flags are on without `XAA_NATIVE_SEALER`.
- **Behaviour changes for clients:**
  - Voice assistant backends must use OAuth client credentials.
  - Session tokens are now class-bound: admin tokens work on the console, end-user tokens on self-service, SDK tokens on the SDK surface. Tokens issued before this change keep working until they expire.

### Still open
- AS-014: per-workspace collector credentials.
- AS-015/044: CIBA client authentication.
- AS-018, AS-025, AS-038: remaining parts.
- AS-060: global `resource_uri` and issuer uniques.
- AS-064, 065, 076, 078, 079, 080, 081, 083, 094, 095, 097.
- The ratchet's remaining 464 raw statements.
- UI-033: `Tenant*` naming.
- OPS-001: deploy-on-push process.
- ENV-001: local Go module cache owned by root (needs your `sudo`).

## 2026-10-06 (cont.) — Phases 1–6 run back to back (owner: "complete each phase and commit, do not push")

**Branches (local only, nothing pushed):**
- Backend: `fix/p0-containment`, about 50 commits on top of `authsec-staging`.
- UI: `fix/p0-admin-login-ticket` → `chore/ui-stabilize` → `feat/ui-tenancy` → `fix/ui-integrations`. Each branch is stacked on the previous one; the tip is `fix/ui-integrations`.

### By phase
- **P0 containment (before Phase 1).**
  - Sign-in chain: login tickets.
  - The token's workspace is enforced on path, query and body.
  - User management and SCIM need owner/admin.
  - Global listings are scoped, and password hashes are never serialized.
  - OTPs no longer echoed; the TOTP key and its rotation are fixed; secrets are out of logs.
  - Token exchange requires client authentication.
  - Issuers and SPIFFE providers are scoped to a workspace.
  - SAML signatures are verified; legacy CIBA, registration and OIDC paths are scoped.
  - Discovery, provisioning, redirect approval, extsvc and delegation-token lookups stay in their workspace.
  - OIDC sign-in is a first factor only.
  - Policies enforced by default; session revocation and logout; audit persistence; one reconciler leader across replicas.
- **Phase 1:** `docs/adr/0001-tenancy-model.md`.
- **Phase 2:**
  - Default tests green without local services.
  - `go mod tidy`.
  - `deploy/dev` stack (Postgres, Hydra, Vault) and a `Makefile`.
  - `/authsec/healthz` and `/authsec/readyz`.
  - `internal/tenancy` scoped layer.
  - `TwoTenants` isolation harness.
  - TENANT-EXEMPT ratchet wired into CI.
  - UI type-check and lint at 0 errors.
- **Phase 3:**
  - Migrations 045–048: missing `workspace_id` columns, backfill with orphan report, FKs and NOT NULL added NOT VALID, per-workspace uniques. Plus 050 (session revocation), 051 (audit append-only) and 052 (`users:delete` for admins).
  - Per-request membership re-check.
  - Users and identity domain moved onto the scoped layer.
  - Agent/resource-plane fixes.
  - Isolation tests per endpoint for users, groups, RBAC, password reset, sync/SCIM and the agent plane.
  - Ratchet 487 → 482.
- **Phase 4 (UI):**
  - Workspace from token claims.
  - Full cache reset on identity change, cross-tab and logout, plus server-side logout.
  - Workspace switcher (backed by `GET /authsec/workspaces`).
  - OIDC `state_token`.
  - About 12 broken integrations fixed.
  - Global 401 handler, not-found states, HubSpot token leak closed.
- **Phase 6 (in part):**
  - `tests/integration/flows/e2e_agent_books_flight_test.go`: the two-tenant flight-booking story.
  - Unscoped-SQL sweep: 482 statements remain outside the layer. By area: database 107, igaread 84, controllers/admin 62, services 51, controllers/platform 47, repository 46, other 85. 9 TENANT-EXEMPT markers.

### Verification at the end
- **Backend:** `go build`, `go vet` and `go test ./...` green. Integration flows, onboarding and flags-off green. Ratchet at its baseline.
- **Upgrade rehearsals on the scratch DB:** 043 → 052 applied, 0 failed.
- **UI:** type-check 0 errors, lint 0 errors (572 warnings), 26 files / 165 tests pass, build OK.

### Not done / needs a decision
- **RLS** is not enabled on tables yet. It needs the application/owner DB role split (ADR §4.4) and a deploy change.
- **Caller migration** is finished for users and identity only. The other domains are still scoped by hand, and the ratchet tracks them.
- **Interrupted agents.** Two delegated agents stopped on the account spend limit. Their committed work was merged and verified; the users-domain work-in-progress was finished by hand and verified.
- **Phase 5 leftovers:** open P2/P3 rows in `docs/ISSUES.md`, e.g. AS-047 voice tables, AS-060 global `resource_uri`/issuer squatting, AS-079 platform-row convention, AS-080 bootstrap drift, AS-014 per-workspace collector credentials, AS-015 legacy CIBA client authentication.
- **Release notes required:**
  - TOTP key must be valid hex in production (startup fails otherwise).
  - Collectors with actuation must set `controlPlane.sourceToken`.
  - The Python SDK's legacy CIBA call must send `client_id`.
  - SAML IdPs must sign responses.
  - Run `scripts/tenancy-validate.sql` after the 047 deploy.
  - Test passkey registration on Windows Hello.
- **Housekeeping:**
  - Agent worktrees remain under `.claude/worktrees/`, which git ignores; remove them with `git worktree remove`.
  - Containers still running: `authsec-audit-pg` and the `authsec-dev` compose stack.

## 2026-10-06 (cont.) — P0 containment track, item 1: interactive sign-in chain (AS-001/002/003/029, UI-001)

**Status:** done, pending your review. **Uncommitted** on backend branch `fix/p0-containment` and UI branch `fix/p0-admin-login-ticket`. Nothing is pushed. You approved the two edits the permission classifier had blocked.

### What changed
- **Login tickets.**
  - Migration `101_login_tickets.sql`, with the same end state in `001_bootstrap.sql`, plus a new package `internal/logintickets`.
  - Tickets are opaque, stored as SHA-256 hashes, last 15 minutes, are single use, and carry a realm (`admin` or `enduser`).
- **Issued only after a server-verified first factor:**
  - admin: `/uflow/login`, `/auth/admin/login` (when MFA is required), the OIDC admin login response
  - end user: `/uflow/user/login`, `/uflow/user/oidc/login`, the SAML ACS redirect
  - **Never** issued by the anonymous `/uflow/user/saml/login` (AS-029).
- **`middlewares.RequireLoginSubject`** gates every enrolment and verification route under `/authsec/webauthn/*`: admin, end-user, legacy, biometric, TOTP and SMS.
  - It accepts a ticket or a Bearer session, and body or query `email`, `workspace_id` and `user_id` must match it.
  - A 2xx from a verify route marks the ticket as MFA-verified.
  - `mfa/status` and `mfa/loginStatus` stay open for the Python SDK.
- **Both `webauthn-callback` endpoints** mint only by consuming a verified ticket of their realm, for that ticket's subject.
- **The forged-attestation fallback is deleted** (`handlers/fallback.go`, plus its uses in all three handlers).
- **CORS** allows `X-Login-Ticket`.
- **UI:**
  - `src/auth/loginTicket.ts` provides `withLoginTicket`, applied to `baseApi`, `userAuthApi` and `oidcApi`: it sends the header on MFA and callback URLs, captures `login_ticket` from responses, and clears the ticket after a successful callback.
  - `main.tsx` picks up the ticket from the SAML redirect URL.

### Verification
- **Backend:** 9 new integration tests (`tests/integration/flows/{admin,enduser}_login_ticket_test.go`), all pass.
  - Full flows suite: only the pre-existing `Test_MCP_RegisterDiscoverActivate` failure.
  - `go test ./...`: only the 3 known "no Postgres on :5432" failures.
  - `go build` and `go vet` are clean; gofmt is clean on every changed hunk.
- **Upgrade rehearsal:** the audit's scratch DB (at 042, with data) applied 043 with "1 applied, 0 failed". The Phase-0 live exploit now returns 401.
- **UI:** 5 new vitest tests; full suite 14 files / 123 tests pass; `vite build` OK; tsc error count unchanged (197, pre-existing); no new lint errors.
- **Not tested end to end:** a real browser WebAuthn ceremony, and a SAML IdP round-trip. ⚠️ Check Windows Hello passkey registration manually; the deleted fallback existed for it.

### Next
- Review, then commit (one commit per repo).
- Continue the P0 list: AS-006 (body `workspace_id`), AS-009, AS-019, AS-007/008/023, AS-010/011/012, …

## 2026-10-06 — Phase 0: Discovery and audit (read-only)

**Status:** complete, awaiting approval to start Phase 1 (ADR-0001).

### Done
- Read CLAUDE.md and AGENTS.md. The workspace-level `../AGENTS.md` and `../.claude/DEFINITION-OF-DONE.md` that AGENTS.md references **do not exist** in `merger/`.
- Mapped both repos: stack, entry points, config, DB, migrations, auth, tests, CI. Filled the `<!-- FILL -->` sections of CLAUDE.md.
- Built, vetted, tested and ran the backend against a scratch Postgres 16 container (`authsec-audit-pg`, `127.0.0.1:55432`, throwaway). Built, tested, type-checked, linted and started the frontend dev server.
- Ran a smoke test over HTTP: register → OTP → complete → login for workspace A. To get a second workspace past the single-tenant guard, flipped A's `status` to `inactive` **in the scratch DB only**, registered B, then flipped A back.
- Reproduced three cross-tenant P0s at runtime (AS-001, AS-006, AS-009) and several other issues.
- Traced the multi-tenancy history: DB-per-tenant → extracted to `mt-plugin` (`764a654`) → single-tenant substrate (`69c82a3`) → tenant model removed, workspace replaces tenant (`05e289d`).
- Ran parallel read-only audit agents (schema, request context, data access ×6 parts, tokens and runtime authz, core flows ×4 parts, frontend). Their reports are kept verbatim under `docs/audit/`.
- Wrote `docs/AUDIT.md`, `docs/ISSUES.md` (about 95 rows) and this log.

### Learned
- The tenant is the **workspace**. A shared DB with `workspace_id` is about 82% present at the schema level, but enforcement is manual, inconsistent and absent in the older uflow, WebAuthn, CIBA, OIDC and SAML code.
- The admin UI login currently depends on the AS-001 bypass, so it has to be fixed together with the UI (UI-001).
- Without Vault, every backend restart invalidates all tokens (ephemeral native keys and HS secrets); expect this in local testing.
- Admin-auth endpoints are rate-limited to 5/min per IP across register and login, which matters when scripting tests.

### Housekeeping
- `go.mod` was found modified mid-session (a `go mod tidy`-style reclassification, likely from an audit sub-agent). It was **reverted** to HEAD to keep Phase 0 read-only, and logged as AS-091.
- The pre-existing uncommitted edit to `CLAUDE.md` (the new template) was kept; only its FILL sections were completed.
- The scratch container `authsec-audit-pg` is still present (data: the two test workspaces). Remove with `docker rm -f authsec-audit-pg` when no longer needed.
- Nothing was committed or pushed.

### Next
- Waiting for approval. Proposed next steps:
  1. Decide whether P0 containment (AS-001…AS-028) runs **before** Phase 1/2 as a hotfix track, or inside Phase 3/5.
  2. Phase 1: ADR-0001 tenancy model.
- Open questions for the user:
  - Can a user belong to several workspaces (memberships plus switching), or exactly one?
  - Is a platform super-admin realm needed?
  - Are the legacy uflow, CIBA and oocmgr endpoints still used by any client other than this UI (SDKs, demos)? If not, delete them rather than fix them.
  - Is the TOTP key typo (AS-020) still live in prod, and can we schedule a re-encryption migration?
  - Should `ENV-001` (root-owned Go module cache) be fixed with `sudo chown`?

## 2026-12-21: tracking templates (Agent H, local, not published)

Brief: wt/BRIEF-tracking-round3.md (Agent H). Prepared only: no AWS call, nothing published. No migration.

### Done
- Event stream self-traffic filter (AS-334, AS-310's proposal): `authsec-agent-event-stream.yaml` 2026-12-21. The forward-all pair's invokedBy anything-but names events.amazonaws.com too; three ForwardAllCond branches admit invokedBy exactly events.amazonaws.com except sts:AssumeRole whose requestParameters.roleArn is `!GetAtt AuthSecEventInvokeRole.Arn` (exact ARN; never name, path, prefix or tag). AS-270's rule kept (every branch: invokedBy absent, an anything-but naming the API destination service, or exactly events.amazonaws.com).
- Discovery SSM permission (AS-335, closes AS-324 once published): `SsmParameterInventory` (ssm:DescribeParameters on `*`) in AuthSecCloudDiscoveryAdditionalReads, `permissions.go` surface `ssm-parameters`; `NeverReadSecretValues` unchanged (every GetParameter* denied).
- Versions 2026-12-21: discovery, event stream member, StackSet launcher (version only), integration parent (Discovery and Monitoring pins; Enforcement and Remediation stay 2026-12-18); `TemplateVersion`, `AgentEventStreamTemplateVersion`, `IntegrationTemplateVersion`; new `SSMParameterInventoryTemplateVersion`; `PermissionsVersion` unchanged.

### Checked
- `go build ./...`, `go vet ./internal/awsdiscovery/`, `go test ./internal/awsdiscovery/` (pass; extended `event_stream_pattern_test.go`), `go test ./services/` (only the 7 cgo/sqlite stub failures of this machine).
- cfn-lint: not available on this machine (no cfn-lint, no AUTHSEC_CFN_LINT).

### Next
- Integrator: publish the four objects in order (AS-336) before deploying, then `scripts/check-published-templates.sh`.
- Decisions: move `services.EventStreamLoopFixVersion` to 2026-12-21 so Complete setup offers the update to 2026-12-17/18 stream stacks; AS-313 (2026-12-18 stacks lose S06 explanation after the bump).
## 2026-12-21: tracking training export (tracking_features/1, Agent G, local)

Brief: BRIEF-tracking-round3 (Agent G); decisions Q3 and Q10 of 2026-12-21. Read only: nothing live reads or writes anything new; no migration.

### Done
- Manifest `tracking_features/1` (AS-331, AS-332): 44 features in `services/agent_tracking_export.go` (`TrackingFeatureNames`), documented with type, source and null rule in `docs/tracking-features-v1.md`; checksum (SHA-256 of the names joined with `
`) `91637159fd86aacab3050754105ee65659706ac50ad6a46ba74839fc1b43baf5`.
- No leakage: features are a pure function of `trackingFeatureInput`, which has no field for the disposition, severity, reasons, impact, suspicion, evidence quality, revision, would_be, retrospective, privilege class, effective access, attachments, ongoing exposure, mapping, scoring or any alert outcome. Sensitivity counts only as valid at the event; the AI label is null on historical rows; potential exposure comes from the request alone.
- Export route `GET /api/iga/v1/agent-runtime/tracking/export?from=&to=` (`discovery:admin`, UTC, at most 31 days): NDJSON streamed 500 events per read-only workspace transaction; ids only as 12 hex of SHA-256; stored disposition as `baseline` outside `x`; labels at export time from resolved alerts citing the event (never stored, never on TEST rows).
- `labs/tracking-export/scenarios.yaml` (template, two synthetic refs) and `README.md` (export, checksum validation, scenario join).
- One test file, `services/agent_tracking_export_test.go`: names, order, checksum, the doc's table, the input's fields, and that changing every decision output, later fact and identifier leaves `x` unchanged; a row carries no raw id, ARN, account, key or name; TEST rows and non-analyst outcomes never label.

### Checked
- `go build ./...`; `go vet` services, controllers/platform; tests of services (Tracking, Evidence), routes, controllers/platform.
- Ratchet 72/72, quarantine 0; migration and IGA isolation checks (no migration, so no parity run).
- Scratch DB `trkg_demo` (dropped): workspace A with S01, S02 (two revisions: the newest, `unmapped`, exported), S03, S07 and a TEST GuardDuty sample; an alert citing S03 resolved true_positive -> `suspicious`; S01's alert resolved duplicate -> no label; a forced true_positive alert on the TEST row -> no label; nulls where the evidence is absent (GuardDuty, workspace B). Workspace B (same event id as A's S03) exported only its own row; an unknown workspace exported the meta line only; 40 days, a non-UTC bound and a missing `to` -> 400.

### Next
- Aman: provide `aws_event/1` so the two manifests can be mapped (AS-333).
- Aditya: whether event refs should be salted per workspace (today the same CloudTrail event id gives the same ref in any workspace, as the brief specifies).

## 2026-12-21: tracking policy v2 (tracking/2, Agent D, local)

Brief: wt/BRIEF-tracking-round2.md (Agent D), decisions wt/DECISIONS-tracking-aditya-2026-12-21.md Q1-Q5, Q7 and S04's mapping. Shadow only: no alert, case, severity, suppression, quiet rule, notification or containment changes. No migration.

### Done
- Q1 S07 by effective privilege change (AS-319): `services/agent_tracking_policy2.go` (`trackingPrivilegeOf`, `trackingPrivilegeEnrich`, `judge`); parser facts of the document's class only (`agentruntime.PolicyAdminClass`).
- Q2 history (AS-320): `context.retrospective`, `would_have_alerted=true` filter on the tracking list and the replay, `ongoing_exposure_candidate`.
- Q3 scoring metadata, Q5 mapping states, Q7 windows, S04 on `link_strength == "strong"` (AS-321); policy version `tracking/2`, older rows read as written.
- Q4 retention follows the evidence (AS-322); the case timeline says when complete replay is no longer available.

### Checked
- `go build ./...`, `go vet` (services, agentruntime, controllers/platform, cmd, routes), unit tests of those packages.
- Integration on scratch Postgres: TestAgentEvidence*, TestC4ARTEX/NormalDay/GuardDutyThroughStream pass (none skipped).
- Ratchet 72/72, migration hygiene, IGA isolation. No migration, so no parity run.
- Scratch scenarios (deleted): S01, S02, S03, S07 attach / inline over restrictive / version default / version not default / SetDefault known (earlier decision) / SetDefault unknown / denied / conditional, S11 history with retrospective critical and ongoing exposure, S14 scoring metadata, a partially mapped event, S04 matrix, S13, Q4 purge.

### Next
- F's link grading (`strong`) to make S04 reachable; E's temporal classification feeds `sensitivity.verified` unchanged.
- Aditya: severities of potential exposures; whether `would_have_alerted` should also cover live findings of unmapped history.
## 2026-12-21: tracking broker trust and link grading (Agent F, local)

Brief: BRIEF-tracking-round2 (Agent F), decisions Q6, Q7, Q8 of 2026-12-21. Shadow only: no alert, case, severity or notification changes; existing bindings keep their activation and behaviour.

### Done
- Broker trust (AS-327): migration 500, `internal/awsdiscovery/broker_trust.go` (ClassifyBrokerTrust), `services/iga_gov_r3_broker_trust.go`, `BindBrokerRole` `dedicated`, `RuntimeBrokerDeps.TrustDocument`/`Principal`.
- Revalidation and drift (AS-328): `RunBrokerTrustWorker`, kill switch `AUTHSEC_DISABLE_BROKER_TRUST_CHECK`, events `broker_role.trust_checked` / `broker_role.trust_drift`.
- Link grading (AS-329): strong/supporting/weak/insufficient, distinct ids, `trackingRunLinkOf` for Agent D.
- Link windows (AS-330): `link-windows/1`.

### Checked
- `go build`, `go vet` (services, awsdiscovery, controllers/platform, models, cmd); tests of awsdiscovery, models, routes, controllers/platform; services (only the cgo/sqlite stubs fail, as on the base).
- Integration on a scratch DB: TestP3R3RuntimeControlsWorkspaceIsolation, TestP3R2R3RoutesAudited, TestP3EventsRedactedBeforeInsert, TestC7SourceIdentityStopNeedsTheAgentsSession; tests/igagovschema, tests/igaisolation.
- Ratchet 72/72, quarantine 0; migration and IGA isolation checks; bootstrap parity (BASE_REF=49e49127).
- Scratch DB with fake AWS: dedicated binds refused for account root, no SetSourceIdentity, no ExternalId, unreadable; an exclusive dedicated binding + verified session = supporting (`execution_not_established`), shared = supporting (`trust_not_exclusive`, `binding_not_dedicated`), legacy flagged; S05 same role = weak, no run_ref; lookalike/chained/no created_at as before; workspace B sees nothing; drift detected with an event; no ExternalId, ARN or error text in trust_detail or events.

### Next
- Aditya: whether drift on a dedicated binding should stop brokering (today flag only); what a trusted execution id would be (strong needs it).

## 2026-12-21: tracking replay and run link (Agent C, local)

Brief: BRIEF-tracking-parallel §5 (S04/S05 link source, S11/S16 replay, one case timeline, S15). Read only; nothing changes an alert, a case, a decision or a notification.

### Done
- Run link (AS-315): `services/agent_tracking_link.go`; the R3 broker session is the only source AuthSec sets. Evidence records keep `source_identity`. `/tracking/events` items gain `run_ref`, `link_strength`, `run_link`, and a brokered `scope`.
- Replay (AS-316): `GET /api/iga/v1/agent-runtime/tracking/replay` (`services/agent_tracking_replay.go`), reading A's decisions through its own gate.
- Case timeline (AS-317): `access`, `tracking`, `decisions` per record; notes, handoffs, configured reach reference and coverage beside them (`services/agent_case_tracking.go`).
- Coverage gaps per region over the window (AS-318).

### Checked
- `go build`, `go vet` (services, controllers/platform, agentruntime, routes), tests of agentruntime, routes, controllers/platform; services tests (only the cgo/sqlite stubs fail, as on the base).
- Tenant ratchet 72/72, quarantine 0; migration and IGA isolation checks.
- Scratch database (synthetic): S04 link verified + out_of_scope for the denied payroll read; S05 two runs on one role a minute apart get separate run_refs, an ordinary session on the same role gets none; lookalike session none; S11 event order vs receipt order, late poll event, historical backfill; S15 eu-west-1 read_failed + stream_never_seen while us-east-1 receives (partial); S16 closed case replayed twice: same digest and verdict, table fingerprints unchanged; S13 the other workspace gets 404 and no links; persisted-decision path with a mock 475 table (two revisions explained).

### Next
- A maps S04 from `run_ref` + `scope.value = out_of_scope`; Aditya to confirm the 10-minute chained-session window and whether R3-brokered calls are the S04 run definition.

## 2026-12-21: AWS action tracking, first handoff (tracking/1, local)

Brief: Ritam-IGA-Tracking-and-Alerts §1 (S01, S02, S03, S10). Nothing changes an alert, a case or a notification.

### Done
- Target recovery for refused and successful SSM parameter and Secrets Manager secret reads (`internal/agentruntime/target.go`, AS-303), on every path (stream, poll, backfill all use `ParseCloudTrailRecord`).
- Evidence keeps every delivery path once (migration 470, AS-304).
- Evidence filters by outcome and operation; `GET /api/iga/v1/agent-runtime/tracking/events` with a shadow candidate (AS-305).

### Checked
- `go build`, `go vet`, unit tests of agentruntime, awsdiscovery, routes, controllers, services (matching).
- Tenant ratchet 72/72, migration hygiene, IGA isolation, bootstrap parity (base ea25cc02).
- Scratch database: S01 timeline, S02 timeline with target unknown, S03 queue medium, S10 one row with paths [aws_stream, cloudtrail_poll], a second workspace sees nothing.

### Next
- AS-306 (SSM parameters not inventoried) needs a decision.
- §2: candidate decisions computed in the alert sink before the baseline learns, persisted with policy version.

## 2026-12-21: tracking decisions (tracking/1, persisted shadow, local)

Brief: wt/BRIEF-tracking-parallel.md §3 (Agent A). Shadow only: no alert, case, severity, suppression, quiet rule, notification or containment changes; nothing live reads the table.

### Done
- Migration 475 `agent_tracking_decision` + bootstrap mirror, RLS, purge rule and statement, 180-day retention worker (kill switch `AUTHSEC_DISABLE_TRACKING_DECISION_RETENTION`) (AS-307).
- `services/agent_tracking_decisions.go`: capture in the alert sink (baseline state before evaluation, findings, quiet, suppression, alert ids), decisions written after the identity transaction commits in their own workspace transaction; orphan events and GuardDuty findings decided too; one decision per event, revisions only on a changed interpretation (AS-307).
- Policy tracking/1 precedence 2-7 in one pure function `trackingDecide` (AS-308); S14 recorded as `scorer_unavailable` (AS-309).
- The tracking read returns the persisted decision with `revision`, `decided_at`, the three levels and `observed` (additive).

### Checked
- `go build ./...`, `go vet` (services, monitoring, cmd), unit tests of services (the sqlite/cgo resource-server tests fail the same at the base), monitoring, controllers/platform, routes, agentruntime.
- Integration on scratch Postgres: alert, rule, noise, detection, evidence, purge, provenance, GuardDuty and health suites pass; TestAgentLiveDiscovery and TestAgentRuntimePossibleAIWorkloadFromConfigHints fail identically on the base commit. RLS flows pass with the new table.
- Ratchet 72/72, migration hygiene, IGA isolation, bootstrap parity (base af081cd3).
- Scratch scenarios: S01, S02, S03, S07 (also on a familiar role), S08, S09, S10, S13, S14, historical, orphan; hook wiring for S06 and S12 with stand-in hooks; revision 2 kept beside revision 1; a panicking hook contained.
- Lock: the added in-transaction work is in memory, about 1-3 ms per 1,000 events; the separate decision write takes about 0.5 s per 1,000 events (one statement per 200 rows), outside the identity lock.

### Next
- The noise work's `TrackingExplains` / `TrackingIntegrity` (S06, S12) and a trusted run link (S04).
## 2026-12-21: tracking noise (self traffic, S06, S12; local, shadow only)

Brief: wt/BRIEF-tracking-parallel.md §4 (agent B). Nothing changes a detection, an alert, a case or a delivery.

### Done
- `GET /api/iga/v1/agent-runtime/tracking/self-traffic` (`services.SelfTrafficReport`, AS-310): AuthSec's own traffic by exact ARN, the proposed narrow stream filter and its denominator. Template change proposed, not applied.
- `TrackingExplains` (S06, AS-311): exact template documents resolved per stack (`internal/awsdiscovery/managed_policy_shape.go`), request details on `Event.Shadow` (never stored).
- `TrackingIntegrity` (S12, AS-312) and migration 480 `aws_managed_resource.stack_deleted_at` (one line in the alert sink records it before the batch is judged).

### Checked
- build, vet, unit tests of agentruntime, awsdiscovery, routes, controllers; integration tests on the scratch DB; ratchet 72; migration and isolation checks; bootstrap parity.
- Scratch program on real code: S06 a-i and S07, S12 a-m, self traffic on 1,108 synthetic events, S13.

### Next
- AS-311 and AS-313 need decisions; AS-314 needs the decision writer's revisions.

## 2026-12-21: tracking SSM inventory and temporal classification (Agent E, local)

Brief: wt/BRIEF-tracking-round2.md (Agent E), decisions Q9 and Q10 of wt/DECISIONS-tracking-aditya-2026-12-21.md. Shadow for tracking; the inventory is a new bonus scan surface.

### Done
- SSM parameter inventory (AS-306, AS-323): the permission scan's parameter pass, metadata and tags only, rows `ssm_parameter` joined by the tracking read through the redacted target ARN; migration 496 (`inventory_region`, `inventory_modified_at`, `inventory_attrs`).
- Discovery permission (AS-324): not named in the template; proposal only, no template edited or published.
- Temporal classification (AS-325): migration 495 and trigger; `trackingSensitivityOf` with `observed_at`, `valid_at_event`, `current`; one class reader `trackingClassesOf` (tracking list and replay).

### Checked
- See the commit's report: build, vet, existing tests, ratchet, migration and isolation checks, bootstrap parity (base 49e49127), scratch scenario on Postgres 55250 (`trke_a`, dropped).

### Next
- AS-324 template statement (Aditya/Ritam to approve, then bump and publish).
- AS-326: the decisions' class read must call `trackingClassesOf`.

## 2026-12-22: tracking policy v3 and noise checks (Agent I, local, shadow only)

Brief: wt/BRIEF-tracking-round4.md (Agent I), decisions wt/DECISIONS-tracking-aditya-round2.md Q4-Q9. Nothing changes a live detection, suppression, alert, case or delivery.

### Done
- tracking/3 (`services/agent_tracking_policy3.go`): the privilege change's severity table with `effect`, `severity_basis` and an `approval` matched on operation, actor, resource, window and intent (AS-351).
- `has_existing_finding` and `view=combined` on `/tracking/events` and `/tracking/replay`, `marks` on every item (AS-352).
- Q7 shadow comparison of the live own-provisioning quiet with the exact template check: `context.own_setup_check`, `own_setup_shadow` in `/tracking/self-traffic` (AS-353, live unchanged).
- Versioned template registry from git history (`internal/awsdiscovery/managed_template_registry.go`, `templatehistory/`), used by `TrackingExplains` (AS-354).
- Stack deletion while connected is `unexpected_loss`, resources deleted with it too; AuthSec's own disconnection (integration removed, event stream revoked) is the only planned teardown (AS-355).

### Checked
- build, vet (services, awsdiscovery, controllers/platform), unit tests of awsdiscovery and controllers/platform (services: only this machine's existing sqlite/cgo failures), integration tests on scratch DB `trki_it` (own provenance, alerts, evidence, C4, L2, N1, F2, purge): pass; ratchet 72; migration and isolation checks. No migration.
- Scratch program on `trki_demo` through `agentruntime.Dispatch` (evidence and alert sinks, the real CloudTrail parser): decisions p1-p7, e1-e6, h1-h2, d1-d3, the filters, replay, the self-traffic summary, workspace B isolation.

### Next
- Read `own_setup_shadow` on UberX; decide AS-353 (narrow live suppression).
- AS-336 still blocks: publish templates 2026-12-21.
## 2026-12-21: tracking explanation, keyed export refs, feature reconciliation (Agent K, local)

Branch `feat/tracking-explain` (base `30cba227`) covers Aditya's round-2 decisions P0 (incident replay), Q10 and Q11. All of it is shadow and read only: nothing live changes. No migration.

- **Explanation (AS-346).** `GET /api/iga/v1/agent-runtime/tracking/events/:event_ref/explain` answers:
  - who initiated the event, and in which role session;
  - what happened in the 30 minutes before and after (same session, else same principal);
  - the target and its basis;
  - why AWS refused: the error code is observed, and an explicit Deny is inferred from the configured policies (the document is never returned);
  - why the candidate is what it is: the stored decision, rule S03, and sensitivity valid at the event;
  - what High (S04) would need: a strong run link, a trusted execution id and a declared scope.

  Every statement is `observed`, `inferred` or `unavailable`, with evidence refs. "Nothing after" is observed only with complete coverage. `/tracking/replay` also takes `session_issuer` + `session_name` + `session_created_at`.
- **Keyed export refs (AS-347, AS-349).** `ws`, `ident` and `event_ref` are HMAC-SHA256 under a platform secret in Vault (`kv/data/secret/platform/tracking-export-ref`), derived per workspace and versioned (`meta.ref_key_version`, `ref_scheme`). Without a key the export answers 503 `export_ref_key_unavailable`; it never falls back to SHA-256. `GET /tracking/export/refs?event_id=` gives labs refs for joins. The key must be provisioned before deploy (AS-349).
- **Reconciliation (AS-348).** `docs/tracking-features-reconciliation.md` compares `tracking_features/1` (44 features) with `aws_event/1` (65): 14 equivalent, 10 mapped, 20 only in tracking and 41 only in aws_event. Neither contract changed.
- **Checked on scratch** (`trkk_explain`, dropped afterwards):
  - The payroll scenario explains as expected: receipt read allowed 2 s before, payroll denied, crown-jewel tag observed 12:25:53Z, decision queue/medium.
  - The other workspace's event, and the same ref under another workspace, are 404.
  - Denial variants: explicit, conditional, implicit, allowed elsewhere, and first seen after the event.
  - Exporting twice gives identical refs, with no raw id or key in the stream. The same event id gets different refs in two workspaces. A rotation changes the refs. A missing or short key, or no Vault, is 503.
  - Gates: build, vet, `services` tracking tests, ratchet 72, migration and IGA isolation checks.
- **Next:**
  - Provision the Vault key (AS-349).
  - Aditya and Aman to decide §8 of the reconciliation.
  - The S04 evidence (execution id, scope declaration) is Agent J's design.
## 2026-12-21: tracking broker suspension, conversion and execution attribution (Agent J, local)

Brief: BRIEF-tracking-round4 (Agent J), decisions Q1, Q2, Q3 and P1 of DECISIONS-tracking-aditya-round2. Branch `feat/tracking-broker2` (base 30cba227). Migration 515, AS-342..345.

### Done
- **Q2** (AS-342): a confirmed trust drift on a DEDICATED broker binding suspends new brokered sessions (`services/iga_gov_r3_broker_suspend.go`, hooked into `recordBrokerTrust`); `BrokerSession` refuses with 409 `broker_role_trust_suspended` before the decision is spent and records `broker_session.refused`; existing sessions are listed in the suspension and on `GET /runtime/broker-roles/:id/sessions`, never revoked; an exclusive read restores (`broker_role.restored`), on the hourly worker or `POST /runtime/broker-roles/:id/verify-trust`. Shared and legacy bindings unchanged.
- **Q3** (AS-343): `POST /runtime/broker-roles` with `dedicated: true` + `confirm_dedicated_conversion: true` (interactive administrator, exclusive trust now) replaces a live legacy/shared binding; the old row is kept disabled with `superseded_by`, its sessions stay on it.
- **Q1/P1** (AS-344, AS-345): `docs/design/execution-attribution.md` (AWS telemetry alone vs the broker vs minimum changes vs SDK/runtime). Not built.
- Scratch DB `trkj_main` (dropped): conversion refusals (409 unconfirmed, 403 automation, 422 non_exclusive, 404 other workspace's connector), conversion (legacy row disabled + superseded_by, dedicated row exclusive, max_session_seconds kept), session before drift issued, drift -> suspended with the live session listed, new session 409 and decision unspent, shared non-exclusive binding still issues, workspace A gets 404 on B's binding, verify after fix restores and the refused decision then brokers.

### Checks
build, vet, tier test, existing tests of touched packages (services' sqlite tests need cgo, unrelated), integration `TestP3T320*`, `TestP3R2R3RoutesAudited` (verify-trust added to the audit walk), `TestP3R3RuntimeControlsWorkspaceIsolation`, ratchet, migration and isolation checks, bootstrap parity (base 30cba227).

### Next
- Decide the design's open questions (execution lifetime, sub-agents, scope-violation evidence) before building steps 1-5.
## 2026-12-22: aws_event/1 features and export (Agent M, local, shadow only)

Brief: `wt/BRIEF-tracking-round5.md` Agent M with Aditya's decisions of 2026-12-22 (64-hex refs, run_ref null, sampling all, `full_inclusion`). AS-360..364, migration 525.

- `internal/agentruntime/awsevent`: the 65 features (`Observe` before evaluation, `Complete` after), bucket, rules-1 scorer, keep reason; names checksum `53a4e7d3...1c0f` pinned.
- Capture in `processIdentity` (in memory, shadow), stored on the decision row (525); crown jewel at event time in the writer; principal-less events over an empty baseline.
- Export `?features=aws_event/1` in Aman's pack format; refs 64 hex in both exports and `/export/refs` (+ `principal=` lookup for principals.yaml).
- Docs: `docs/aws-event-1-availability.md` (64 available, 1 derivable, 0 missing), `docs/tracking-features-v1.md`, `labs/tracking-export/`.

### Checks
build, vet, gofmt, `awsevent` and `detect` tests, services tests (new `TestAWSEventExportNoRawIdentifiers` in the existing export test file; checks acceptance vector A8), integration alert/C4/L2/N1/F2/P3T320 suites unchanged (`TestAgentRuntimePossibleAIWorkloadFromConfigHints` fails identically on 87e3ee00), ratchet, migration check, IGA isolation, bootstrap parity. Scratch DB `trkm_demo` (dropped): S03 payroll denial, S07 admin attach, crown jewel before/after its tag, an orphan, workspace B isolation (lookups answer []); Aman's validator: only HEX12 errors on the 64-hex export, RESULT OK on the 12-hex debug copy.

### Next
- Aman's updated pack (64 hex) for acceptance; his reconciliation CSV; principals.yaml from the lab workspace via `/export/refs?principal=`.

## 2026-12-22: tracking effective privilege, tracking/4 (Agent N, local, shadow only)

Brief: wt/BRIEF-tracking-round5.md (Agent N); decisions wt/DECISIONS-tracking-aditya-round2.md Q4 and wt/DECISIONS-effective-privilege-aditya-2026-12-22.md (milestone 1). Nothing changes a live detection, suppression, alert, case or delivery.

### Done
- tracking/4 (`services/agent_tracking_privilege.go`, `judge` in `agent_tracking_policy3.go`): five effects; confirmed effective only for a full grant in force with every control (boundary, SCP, explicit deny, conditions) checked or not applicable and none limiting; severity, effect and evidence confidence independent (AS-365).
- NotAction judged with its effect, resource scope, the document's own denies and the holder's restrictions (`agentruntime.PolicyAdminClass`, `PolicyEscalationReachable`, `PolicyDeniedActions`).
- Conditions judged per key (`agentruntime.AssessAdminConditions`, `Settle`): classification, evaluation, a fixed sentence; never a value; not_evaluable distinct from proven_impossible; CloudFormation-only stays high unless a principal pin is established from the inventory. `/explain` shows each key.
- Revisions: `context.revision_reason` (previous revision and what changed); earlier revisions and tracking/3 rows are kept.
- The SCP control is `unavailable` (`organization_not_read`) in this commit: no organization data is collected, so no grant is confirmed effective. The optional organization read is a separate commit (see below).

### Scratch DB `trkn_rev` (real writer, CloudTrail parser, RLS transaction; one workspace decided by 87e3ee00, then 075d92b5, then this code)

| Case | Expected | Actual | Effect | Evidence confidence | Reason codes |
|---|---|---|---|---|---|
| A attach AdministratorAccess, no boundary, no SCP data | high | high | potentially_effective | medium | control_unavailable_scp |
| B boundary allows only s3 | medium | medium | restricted_by_known_controls | medium | control_limits_permissions_boundary |
| C explicit Deny `*` on `*` | medium | medium | restricted_by_known_controls | medium | control_limits_explicit_deny |
| D all controls established (with organization data) | critical | critical | confirmed_effective | high | admin_grant_success |
| E conditional explicit deny | high | high | potentially_effective | high | control_qualifies_explicit_deny |
| F member account | high | high | potentially_effective | medium | control_unavailable_scp |
| G inline admin + narrow deny | high | high | potentially_effective | high | control_qualifies_explicit_deny |
| H holder not inventoried | high | high | potentially_effective | low | control_unavailable_permissions_boundary, control_unavailable_explicit_deny |
| I boundary allows everything (with organization data) | critical | critical | confirmed_effective | high | admin_grant_success |
| J version not made default | medium | medium | configured | - | admin_inactive_or_unattached |
| K attach refused | medium | medium | not_effective | - | prevented_attempt |
| L PowerUserAccess-shaped NotAction | not admin | none (timeline) | - (below_admin) | - | privilege_below_admin |
| M NotAction leaving iam:*, holders unknown | high | high | potentially_effective | low | admin_potentially_effective_holders_unknown |
| N MFA-conditioned admin | high | high | potentially_effective | high | condition_readily_satisfiable |
| O SourceIp-conditioned admin | high | high | potentially_effective | high | condition_not_evaluable |
| P CalledVia cloudformation admin | high | high | potentially_effective | high | condition_restricts_unestablished, deployment_context_not_established |
| Q impossible condition (Bool true + Null true) | restricted | medium | restricted_by_known_controls | high | condition_proven_impossible |
| R CalledVia + PrincipalArn pinned to another role | restricted | medium | restricted_by_known_controls | high | condition_proven_impossible (pin excludes the holder) |
| S CalledVia + PrincipalArn pinned to the holder, trust read | medium | medium | potentially_effective | high | condition_restricts_established |

Without the organization commit D and I read potentially_effective / high (`organization_not_read`); every other severity is the same, but evidence confidence drops to medium where the SCP was the only gap (D, E, G, I, N-S).

Changed from the first tracking/4 run (075d92b5): L high -> none (below admin); M effect unknown -> potentially_effective (high kept); N, O, P medium (restricted) -> high; Q and R medium (restricted, condition presence) -> medium (restricted, proven impossible); every row gained admin_capability and evidence_confidence (revision 2 with `revision_reason`). From tracking/3: A-I critical -> as above; M medium -> high.

### Checked
- See the commit report: build, vet, unit tests of touched packages, ratchet 72, migration and isolation checks, bootstrap parity with and without the organization commit.

### Next
- Milestone 2 (proposal first): Organizations discovery, attachment history with stream IAM updates, per-holder assessment (AS-368).

## 2026-12-24: aws_event/1 triage model receiver (Agent P, local, shadow only)

Task 6 of Aman's handover, approved by Aditya. Branch `feat/triage-gbm-receiver` from `origin/authsec-staging` `9039e8ee`. AS-380..384, no migration.

- `internal/agentruntime/triage/gbm`: agent-detector's GBM engine copied verbatim (`internal/model` at v0.8.1 `0460494`, unchanged at `4632036`; only the package and provenance lines differ), `embed.go` as spec §4.3, empty `model.bin`, `model.meta.json` `{}`. No model embedded.
- `internal/agentruntime/awsevent/model.go`: `NamesSHA256()`, `CheckModel` (spec §6.4 checks), `Model.Score` (P(suspicious), level from the meta's thresholds), `EmbeddedModel()` (checked once).
- `services/agent_tracking_scorer.go`: `trackingScorer` now scores the captured aws_event/1 vector of the alert step (the one stored on the decision row), never the event; states not_configured (no model, unchanged), available, refused, unavailable, failed in `context.scoring` (new omitempty fields `ml_level`, `model_id`, `ml_reason`).
- `labs/event-triage/cmd/triagecheck`: `manifest`, `info`, `parity`, `rules`.

### Checks
build, vet, gofmt; tests: `awsevent` (model accept/refuse/score, no embedded model), `triagecheck` (parity PASS and FAIL, manifest, info, rules A1-A8), services `TestTrackingScoringStates` and `TestTrackingScorerIsShadow` (same decision with and without a model except scoring; no revision); the rest of the services package passes except the 7 sqlite tests that need cgo (environment). Ratchet 72, migration check, IGA isolation.

### Next
- When Aman delivers a package and Aditya approves: spec §11 "Receiving a model" (CLAUDE.md §7, 2026-12-24).
- AS-384: the rest of the triage spec if Aditya asks.
## 2026-12-24: E2E fixes, own principal R-XACCOUNT and Secrets Manager name targets (Agent Q, local)

Branch `fix/own-principal-xaccount` from `origin/authsec-staging` 9039e8ee. Two bugs found in end-to-end testing on 2026-12-24, both approved.

### Done
- AS-385: AuthSec's own principal assuming THIS connector's enforcement, self-test or remediation role no longer raises R-XACCOUNT. `EvalContext.ConnectorRoleAssume` (`connectorRoleAssume` in `services/agent_runtime_detect_context.go`) uses `assumedByAuthSec`'s strict caller test and matches the target by exact ARN in the connector's account against the connector's own binding rows (`cloud_enforcement_binding.role_arn`/`selftest_role_arn`, AWS `cloud_remediation_binding.role_arn`), which exist from connect, so the self-test right after connect is covered before any provenance. Any other role, another unique id, a lookalike name or another connector's role still alerts.
- AS-386: tracking resolves a Secrets Manager read made by secret NAME to the secret's ARN from the inventory (`services/agent_tracking_secret_names.go`): `cloud_resource` kind `secretsmanager_secret` and the connector's latest ListSecrets reading (`cloud_resource_policy_observation`), strictly in the event's workspace, connector, account and region, by exact name, and only when exactly one secret matches (else `name_not_in_inventory` / `name_ambiguous`). Basis `inventory_name_match`; sensitivity then follows `trackingClassesOf`. Shadow only: the parser, the stored evidence, Resources, RequestFacts and every live rule are unchanged.

### Checked
- `go build ./...`, `go vet` (services, agentruntime), unit tests of the touched code, the new DB test against scratch `trkq_a` (port 55250), the related integration tests (`TestC4*`, `TestAgentRuntimeAlertsPerWorkspaceAndIsolation`, `TestAgentRuntimeAlertBackfillGroupedPerBatch`), ratchet 72, migration check, IGA isolation check. No migration.

### Not done
- The tracking queue view (`queue=true`) still selects only records whose STORED target is set, so a queued candidate on a name-matched target is listed in the main view but not the queue view.
- A name is matched against today's inventory at read time; the decision writer matches at decision time (near the event). A secret deleted and recreated under the same name before the read resolves to the new ARN.

## 2026-12-22: poll exclusion of EventBridge's own invoke-role AssumeRole (Agent O, local)

Brief: Aditya's conditions on narrowing the scheduled poll (wt/TRACKING-VERIFICATION-2026-12-22.md §2). Branch `feat/poll-self-traffic` from 87e3ee00.

### Done
- Commit A (preview, no behaviour change): `ownEventBridgeInvocation` (`services/agent_poll_exclusion.go`), `Event.Shadow.RequestKeys` for sts AssumeRole, `poll_exclusion_preview` in `GET /tracking/self-traffic` (AS-369).
- Commit B (activation): the poll leaves those events out before `Dispatch`; `agent_poll_exclusion` (535), `agent_poll_excluded_total{reason}`, `excluded_own_eventbridge_invocations` in `GET /coverage/sources` (AS-370).

### Checked
- build, vet, gofmt, the classifier table test, focused services/monitoring/agentruntime tests, integration tests on scratch DB (purge every last bit, own provenance, RLS flows): pass; ratchet 72; migration, isolation and bootstrap parity checks.
- Scratch DB `trko_demo` (dropped), 47 UberX-shaped records through the real parser and evidence sink: before 47 stored; after 17 stored, 30 left out, every kept class stored (see AS-370).

### Next
- AS-372: read the preview on UberX, then deploy commit B.
- AS-371: backfill and older stream stacks.

## 2026-12-24: CloudTrail poll reads completely over successive scans (Agent W, local)

Branch `fix/poll-complete-read` from `review/tracking-round4` 52b9ac9f. AS-400..404, no new migration (535 is the ported one).

### Done
- AS-401: e4ff6361 (poll exclusion of EventBridge's own invoke-role AssumeRole, AS-370) ported; conflicts were docs, the bootstrap and the RLS file list only. The AS-372 validation is recorded as passed.
- AS-400: `ReadWindow` keeps what a read could not reach as a backlog on the cursor (`window_from`/`covered_from` while partial) and the next scan continues it after its own window, in the backlog's time slice, newest first; one budget per stream and read (400 pages). The general pass no longer re-reads the last 48 hours from a mark (`LegacyReached` asks the cursor). The cloudtrail-events surface says `catching up: ...` with the unread range and its span while a backlog remains, reached once caught up; `backlog_from`/`backlog_to` let R1b and the canary gates keep their 48-hour claim (`TrailWindowWhole`). Counting, seen events, the store's concurrency check and usage coverage (`behind` transient, `partial` sticky for lost gaps) follow the backlog.
- Composition: a left-out own invocation is still read (cursor and coverage); one taken from the backlog counts as new in `agent_poll_exclusion`.

### Checked
- build, vet, gofmt; `internal/awsdiscovery`, `models`, `internal/igagov` unit tests pass; `services` unit tests pass except the 7 resource-server tests that need cgo sqlite (environment, unrelated). New window tests are in the existing test file; `TestLegacyTrailCoverage` is rewritten for the new surface.
- Integration on scratch DB `trkw_poll`: P1a (incl. new `TestP1aBacklogIsReadOnTheNextScan`), P3 T3.04 attribution, CloudTrail surfaces, DNS traffic, purge every last bit, `Test_RLS_*` flows.
- Gates: ratchet 72, migration check, IGA isolation check, bootstrap parity.

### Next
- Deploy, then watch "What the last scan read" on the two lab accounts: `catching up` while the 90-day history drains (it lapses past 90 days where the budget cannot keep up), then reached.
- AS-402..404 (residuals).
## 2026-12-24: DNS read, DNS parameter, DynamoDB stream, unresolved refs (Agent V, local, AS-410..413)

Found in the end-to-end lab test (uberx-lab-2): a VPC Lambda's lookups of `api.openai.com` were in the Route 53 query log, but AuthSec's first read failed.

- AS-410: DNS query-log reads start at the log group's creation time; `not_yet_logged` instead of "access denied" for a new group.
- AS-411: integration template 2026-12-24 passes `DnsQueryLogGroupArns` to Discovery; onboarding request `dns_query_log_group_arns`; Complete setup can set it.
- AS-412: event stream 2026-12-24 forwards DynamoDB events, data events included; parser accepts them.
- AS-413: the export-reference lookup finds roles AuthSec never inventoried, through the sink's own key function.

### Template publication list (NOT published; Aditya's rule: new versions only, list first)
Publish in this order, parent last, to `<AUTHSEC_AWS_TEMPLATE_BASE_URL>`:
1. `aws/agent-runtime/2026-12-24/authsec-agent-event-stream.yaml` (member)
2. `aws/agent-runtime/2026-12-24/authsec-agent-event-stream-stackset.yaml` (launcher, pins the member 2026-12-24)
3. `aws/integration/2026-12-24/authsec-aws-integration.yaml` (parent: Discovery stays `aws/2026-12-21/`, Monitoring 2026-12-24, Enforcement and Remediation pins unchanged)

Then run `scripts/check-published-templates.sh` and update an existing account through Complete setup (parent update, every parameter kept).

### Checks
build, vet, `internal/awsdiscovery` and `internal/agentruntime` tests (pattern sizes, invokedBy rule, parent pins), services DNS/complete-setup/onboarding tests, `TestTrackingPrincipalIdentitiesFindsUnresolvedRoles` on scratch Postgres.
