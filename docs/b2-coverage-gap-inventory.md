# B2 — Policy coverage gap inventory

Phase 1 of workstream B2 (`wt/SPEC-2026-12-28-iga-backend.md`, "B2 — Why is
policy coverage incomplete?"). Read at `origin/authsec-staging` `6bf00c49`,
which includes PR #187 (`27d8db70`, AS-470..475). Line numbers are at that
commit.

PR #187 already passes the stored surface reason through the readers: every
`CoverageNote` carries `integration`, `api`, `error_code` and `scanned_at`,
`ConnectionGap` carries `error_code`, and the resource detail carries
`resource_policy_supported`. This inventory does not repeat that work. It asks
what is still missing once those fields are present.

## Causes

The spec's twelve causes, with the short names used below and in the code:

| Cause | Name |
|---|---|
| AuthSec does not collect this policy at all | `unsupported` |
| Collected by another AuthSec surface, but not shown in this view | `excluded_by_view` |
| Collection is turned off or not set up | `disabled` |
| The region is not in the integration's selected scope | `outside_selected_region` |
| AWS refused the discovery role | `collector_permission_denied` |
| The console viewer may not see it | `viewer_permission_denied` |
| The resource does not exist | `missing_resource` |
| Read: the resource has no policy | `confirmed_no_policy` |
| The scan stopped, was throttled, or its credentials expired | `incomplete_scan` |
| Read, but the document could not be interpreted | `unreadable_document` |
| AuthSec failed after reading | `processing_error` |
| Nothing recorded | `unknown` |

## Scope by scope

### 1. Graph scanner: S3 bucket and KMS key resource policies (the resource page)

- **Attempted.** Every `s3_bucket` and `kms_key` that a scanned identity statement names (`getOrCreateResource`, `services/cloud_aws_permission_scan.go:1312`). Deduplicated by ARN in `scanResourcePolicies` (`:1435`).
- **Provider operations.** `s3:GetBucketPolicy`, `kms:GetKeyPolicy` (`internal/awsdiscovery/resource_policies.go:142,204`). The bucket-owner check calls `s3:ListBuckets` (`:166`).
- **Recorded today.**
  - A policy that is present: one `cloud_observation` row per content (`source_api` = the call, `sanitized_facts.has_deny/parse_failed`), deduplicated across runs (`:1489`).
  - Per run, in aggregate: the `resource_policies` surface on `cloud_scan_run.coverage` (state, failed count, first failing call and AWS code; `services/cloud_aws_collection_coverage.go:104-123`).
  - Nothing at all for an absent policy, a missing resource, a skipped other-account bucket or key, an evidence write that failed, or which object a refusal belonged to.
- **Reader.** `ResourcePoliciesOf` (`internal/igaread/resource_detail.go:407`) → `resource_policy {read, has_deny}`. `resourceCoverage` (`:283`) adds the account's `resource_policies` note when the connector's newest run names the reference (`names_it`).

| Cause | Distinguishable from stored data today? |
|---|---|
| unsupported | Yes: `resource_policy_supported` (type not in `ResourcePolicyTypes`, `:212`). But it does not separate "no AuthSec collector reads it" from "the governance collector reads it, this page does not" (SQS, SNS, Lambda, Secrets Manager). |
| excluded_by_view | Partly. An object selector or pattern is told by the reference text. Types collected only by governance are not told apart from unsupported. |
| disabled | Not applicable per object: the graph scan always tries both calls. A nil client looked like "no policy" (`BucketPolicy` returns empty) and is not recorded. |
| outside_selected_region | Not applicable: KMS reads in the key's ARN region and S3 follows the bucket-region redirect, whatever the selection. |
| collector_permission_denied | Account-wide only: the surface's first call and code. Which object was refused, and whether an SCP or a resource policy refused it rather than a missing grant, is lost. |
| viewer_permission_denied | Not a collection fact. The read routes are gated by `iga:read`, so a viewer without it gets 403 for the whole route. Never stored. |
| missing_resource | **No.** `isNoSuchPolicy` (`resource_policies.go:124`) treats `NoSuchBucket` and KMS `NotFoundException` as "no policy", and the scanner records nothing for either. |
| confirmed_no_policy | **No.** Recorded nowhere. `resource_policy.read = false` means both "not read" and "read, no policy" (D-19 Raise). |
| incomplete_scan | Account-wide only (`throttled`, or `partial` with `Throttling`/`ExpiredToken`/time-out). Not per object. |
| unreadable_document | Yes, for a present policy: `parse_failed` in the observation's facts gives `has_deny: null`. |
| processing_error | **No.** An evidence write failure is logged only (`:1499`). |
| unknown | Every run before this change. Must stay unknown. |

**Needs collector instrumentation and persistence:** a per-object, per-run outcome with the cause, the call, AWS's code and the denying policy type (never the message), so that one bucket is not diagnosed from the account-wide surface. That needs a new table: `cloud_scan_run.coverage` is per surface and bounded (`CoverageItemLimit`, failures only), so it cannot hold every object's success.

### 2. Governance collection pipeline (056; the access-policy compiler and route analysis)

- **Attempted.** Every resource of 13 forms, found by listing (`collectedForms`, `resource_policies.go`): S3 buckets, directory buckets, access points, multi-region and Object Lambda access points, KMS keys, SQS queues, SNS topics, Lambda functions, versions, aliases and layer versions, Secrets Manager secrets. Per selected region; account-scoped forms once.
- **Provider operations.** Listings (`ListBuckets`, `ListKeys`, `ListQueues`, `ListTopics`, `ListFunctions`, `ListSecrets`, ...) and policy reads (`GetBucketPolicy`, `GetKeyPolicy`, `GetQueueAttributes`, `GetTopicAttributes`, `GetPolicy`, `GetLayerVersionPolicy`, `secretsmanager:GetResourcePolicy`, the S3 Control policy calls).
- **When it runs.** Only inside the scan run, when the graph pipeline and the policy gate are available (`services/cloud_aws_scan_worker.go:352`). Not on every deployment or every run.
- **Recorded today.**
  - `cloud_resource_policy_coverage` per (form, region): `state` complete/partial/denied/not_collected, counts, and `reason` in prose.
  - `cloud_resource_policy_observation` per resource read: `policy_present`, `parse_state`, `read_at`. This includes "no policy".
  - Per-ARN failures (`ReadFailure{Call, Code, Denied, Throttled}`, `resource_policies.go:424`) and the first failing call and code (`FormCoverage.API/ErrorCode`) are **not** persisted (`evidenceRows`, `services/cloud_aws_resource_policy_collection.go:177-227`).

| Cause | Distinguishable today? |
|---|---|
| unsupported | Yes: a form not in the CHECK list is never collected. |
| disabled | Yes: `not_collected` with "discovery template update needed", or "no client". |
| outside_selected_region | Yes: `not_collected`, `ReasonRegionNotSelected`. |
| collector_permission_denied | Per (form, region) in prose only (`denied`, "refused (AccessDenied)"). No per object, no structured code. |
| confirmed_no_policy | Yes, per object (`policy_present = false`). |
| missing_resource | Not applicable: only listed resources are read. |
| incomplete_scan | Per (form, region): `partial` with the budget or listing reason. |
| unreadable_document | Yes (`parse_state = unparseable`). |
| processing_error | Per unit: a failed write leaves no rows (`WriteErrors`, logged). |

**Can its results be reused for the resource page?**
- **Scope:** different. It lists everything in selected regions; the graph reads what statements name.
- **Revision:** the same `scan_run_id` as the graph scan, so the `iga_publication` rule can be applied.
- **Object identity:** the exact ARN. A bucket matches (`arn:aws:s3:::name`). A KMS key matches only when the statement names the key ARN, not an alias. A secret matches only when the statement names the full ARN with its random suffix, which statements rarely do.
- **Observation time:** `read_at`.

So it can confirm "no policy" or "present" for an exact ARN, in the same published run, when the policy gate ran. It cannot explain a failure per object, because failures are not stored. **Not reused in this change** (see "Not done").

### 3. Identity policies (inline, managed, trust)

- **Attempted.** `iam:GetAccountAuthorizationDetails` (per filter) and `iam:GetPolicyVersion`.
- **Recorded today.**
  - `iam_roles`/`iam_users`/`iam_groups`/`iam_policies`/`policy_documents` surfaces with call and code (D-71).
  - Per document: `cloud_policy.document_error`, `cloud_identity.trust_parse_error`, and up to 100 named unreadable documents in `policy_documents.items` (`models.CoverageItem`).
- **Distinguishable:**
  - collector_permission_denied, incomplete_scan (`partial`/`throttled`) and unreadable_document are distinguishable per surface and per document.
  - unsupported (SCPs: `organizations` surface `unsupported`) is distinguishable.
  - disabled is not applicable.
  - confirmed_no_policy is not applicable: an identity's documents are listed with the identity.
- **Needs:** nothing new to persist. The readers can map the existing state and code to a cause and a remedy.

### 4. SSM parameters

- **Attempted.** Inventory only: `ssm:DescribeParameters` per selected region, and tags (`services/cloud_aws_ssm_parameters.go:107`). Never `GetParameter*` (template hard-deny).
- **Resource policies.** `ssm:GetResourcePolicies` is **not called by any collector in this repository**: neither the graph scanner nor the governance pipeline reads SSM parameter policies. This is true of these two collectors, not a claim about every product surface.
- **Recorded today.**
  - The `ssm_parameters` surface (state, regions as items, first call and code).
  - No surface at all when no client could be built (`NoClient`, `:179`).
  - `cloud_resource` rows of kind `ssm_parameter`.
- **Distinguishable:** collector_permission_denied, incomplete_scan and outside_selected_region per surface. Its resource policy on the resource page is `unsupported` (no collector).
- **Needs:** a cause and a remedy from the existing surface fields.

### 5. Secrets Manager secrets

- **Graph:** a secret reference is a resource. Its policy is not read by the graph scan (`resource_policy_supported = false`).
- **Governance:** collects `secretsmanager:GetResourcePolicy` per selected region (form `secretsmanager_secret`). The access-policy "name currently listed" check reads its observations.
- **On the resource page:** the cause is `excluded_by_view`, never `unsupported`.

### 6. Lambda, SQS, SNS and the other `ResourcePolicyTypes` candidates

- **`ResourcePolicyTypes`** is `{s3_bucket, kms_key}` only.
- **SQS queues, SNS topics, Lambda functions and layers** are collected by governance only, so `excluded_by_view` on the resource page.
- **DynamoDB, RDS and the rest:** no collector, so `unsupported`.

## A workload denied versus the discovery role denied

| | A workload denied `ssm:GetParameter` | The discovery role denied a collection call |
|---|---|---|
| What it is | Runtime evidence: a customer principal's call, from CloudTrail | Coverage: AuthSec's own read during a scan |
| Where it is stored | `agent_evidence_event` (`error_code`, target, principal); shadow tracking decisions; alerts | `cloud_scan_run.coverage` surfaces; with this change, also `cloud_resource_policy_read` |
| Reader | activity, tracking explain/replay, alerts | `meta.coverage`, `GET /coverage`, `resource_policy_coverage` |
| Does it change coverage? | Never | Yes |
| Does it suggest an AWS access request? | Never | Only for an AWS `AccessDenied`-family code on that call |

The two are stored in different tables and never joined. The coverage readers
read only scan-run data.

## Conclusion (input to Phase 2)

1. **New persistence is needed for scope 1 only:** one row per (scan run, object): outcome, cause, call, AWS code, denying policy type and remedy. Without it, confirmed_no_policy, missing_resource, per-object refusal, other-account skip and processing_error cannot be told apart.
2. **Collector instrumentation for scope 1:**
   - Tell `NoSuchBucket` and KMS `NotFoundException` (missing resource) apart from `NoSuchBucketPolicy` (no policy).
   - Tell a nil client (disabled) apart from "no policy".
   - Classify a refusal's denying policy type from AWS's documented phrase (`awsdiscovery.ClassifyDenial`) without keeping the message.
3. **Reader mapping, no persistence, for scopes 3 and 4** (and the account-level half of 1): a cause and a remedy from the stored state and code, on `meta.coverage` notes and `GET /coverage` surfaces.
4. **The resource page stops diagnosing one object from the account-wide surface** when that object's own read is recorded.
5. **Not done here:**
   - Reusing governance observations on the resource page.
   - Persisting governance per-ARN failures (the compiler consumes them per form and region).
   - Reading SSM parameter policies.
