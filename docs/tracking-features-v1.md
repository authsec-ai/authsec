# Tracking features v1 (`tracking_features/1`)

AuthSec's own feature manifest for the tracking training export
(`GET /api/iga/v1/agent-runtime/tracking/export`, AS-331..333). It is built only
from what tracking already stores: the event's evidence record
(`agent_evidence_event`) and the facts a shadow decision
(`agent_tracking_decision`, newest revision per event, current policy version
first) recorded about the event. It is NOT the `aws_event/1` triage manifest,
which is not in this repository.

- Version: `tracking_features/1`
- Names: 44, in the order below (the order is the order of `x`).
- Checksum: SHA-256 of the ordered names joined with `\n` (no trailing
  newline), lowercase hex:
  `91637159fd86aacab3050754105ee65659706ac50ad6a46ba74839fc1b43baf5`
- Code: `services/agent_tracking_export.go` (`TrackingFeatureNames`,
  `trackingFeatureMap`); pinned by `services/agent_tracking_export_test.go`.

Changing a name, the order or the meaning of a feature is a new version
(`tracking_features/2`), never an edit of this one.

## Values

Every feature is a number: `1`/`0` for booleans, a small integer for counts and
ordinals. JSON `null` means **not established** (the evidence record is gone or
was never stored, the decision's policy did not record the fact, or the fact
does not apply). `0` means **observed zero** only where the table says the
feature is defined.

## No leakage

The features are a pure function of a narrow input (`trackingFeatureInput`)
that has no field for anything decided after the event or by the decision:

- never the decision's disposition, severity, reasons, impact, suspicion,
  evidence quality, revision, `would_be` or `retrospective` (the disposition is
  exported as `baseline` OUTSIDE `x`, for comparison only);
- never the privilege class, `effective_access`, `attached` or
  `ongoing_exposure` (they read today's inventory), the mapping state or the
  scoring metadata;
- never an alert's state or outcome (those make the label);
- sensitivity counts only as valid at the event's time (Q10): a classification
  observed after the event is "unknown", never today's value;
- the AI label is the one decided when a live event was processed; for imported
  history it was decided later, so it is `null`.

The live pipeline's outcome (`live_*`, `automation_declared`) is what the
existing detections did at the time: **context** features, kept so a model can
be compared with and conditioned on the rules, never a label.

No identifier, name, ARN, account id, access key, IP, user agent, prompt,
resource path, error text or token is a feature or appears in a row.

## Features

Source key: `rec` = the evidence record (`agent_evidence_event.body` and
`principal_kind`, read in memory and dropped); `ctx` = the decision's
`context`; `obs` = the decision's `observed`; `row` = the decision row's own
column.

| # | Name | Type | Source | Null when |
|---|---|---|---|---|
| 1 | `pk_assumed_role` | bool | rec `principal_kind` = AssumedRole | no record or no principal kind |
| 2 | `pk_iam_user` | bool | rec `principal_kind` = IAMUser | as 1 |
| 3 | `pk_root` | bool | rec `principal_kind` = Root | as 1 |
| 4 | `pk_aws_service` | bool | rec `principal_kind` = AWSService | as 1 |
| 5 | `pk_federated` | bool | rec `principal_kind` in FederatedUser, SAMLUser, WebIdentityUser, IdentityCenterUser | as 1 |
| 6 | `pk_other` | bool | any other principal kind | as 1 |
| 7 | `invoked_by_aws_service` | bool | rec `invoked_by` set (an AWS service made the call) | no record |
| 8 | `from_console` | bool | rec `from_console` (console sign-in credentials) | no record |
| 9 | `actor_unresolved` | bool | ctx `actor.class` = unresolved | class not recorded |
| 10 | `ai_label_level` | ordinal 0-3 | ctx `actor.label`: identity 0, suggested_agent 1, ai_workload 2, agent 3 | unresolved, not recorded, or historical row |
| 11 | `automation_declared` | bool | obs: a live finding fell under a declared automation identity | no live finding |
| 12 | `actor_action_familiar` | bool | ctx `actor.familiarity`: familiar 1, new 0 (baseline BEFORE the event) | learning or unknown |
| 13 | `svc_iam` | bool | ctx `action` service = iam | no action |
| 14 | `svc_ssm` | bool | service = ssm | no action |
| 15 | `svc_secretsmanager` | bool | service = secretsmanager | no action |
| 16 | `svc_s3` | bool | service = s3 | no action |
| 17 | `svc_sts` | bool | service = sts | no action |
| 18 | `svc_bedrock` | bool | service = bedrock or bedrock-* | no action |
| 19 | `svc_other` | bool | any other service | no action |
| 20 | `read_only` | bool | rec `read_only` | no record, or the record does not state it |
| 21 | `model_call` | bool | the action is a model call (`Event.IsModelCall`) | no action |
| 22 | `secret_read` | bool | the record is a secret read (`detect.SecretRead`: GetSecretValue, decrypting SSM read, direct KMS Decrypt of a secret) | no record |
| 23 | `iam_change` | bool | iam and not read-only (record's `read_only`, else the operation name) | no action |
| 24 | `logging_change` | bool | cloudtrail and not read-only | no action |
| 25 | `outcome_denied` | bool | ctx `outcome` = denied (AWS refused it) | outcome not success/denied/error (a GuardDuty report) |
| 26 | `outcome_error` | bool | ctx `outcome` = error | as 25 |
| 27 | `target_known` | bool | ctx `target.ref` present; 0 for not_recorded | operation's target not tracked |
| 28 | `target_basis_level` | ordinal 0-3 | ctx `target.basis`: unknown 0, validated_error_resource 1, request_field 2, resources 3 | not tracked or not recorded |
| 29 | `sens_verified_at_event` | bool | ctx sensitivity verified AND `valid_at_event` = true | never null |
| 30 | `sens_crown_jewel_at_event` | bool | ctx crown jewel AND `valid_at_event` = true | never null |
| 31 | `sens_unknown_at_event` | bool | ctx `valid_at_event` is not true (no target, not inventoried, observed later, no time) | never null |
| 32 | `priv_change` | bool | ctx `privilege` present (an IAM write that changes privilege) | decision of tracking/1 (did not parse privilege) |
| 33 | `priv_admin_level` | ordinal 0-3 | ctx `privilege.admin`: not_admin 0, broad 1, admin_conditional 2, admin 3 | no privilege change, or admin unknown |
| 34 | `priv_potential_exposure` | bool | a successful CreatePolicyVersion whose request states set_as_default=false with an administrator-class document (Q1, from the request only; never the stored class) | admin unknown, set_as_default not stated, or tracking/1 |
| 35 | `priv_set_as_default` | bool | CreatePolicyVersion's set_as_default; 1 for SetDefaultPolicyVersion; 0 for other changes or none | not stated, or tracking/1 |
| 36 | `live_finding_count` | count | obs: live findings of the event | never null |
| 37 | `live_max_severity_rank` | ordinal 0-4 | obs: highest live severity (none 0, low 1, medium 2, high 3, critical 4) | never null |
| 38 | `live_suppressed` | bool | obs: a live finding was suppressed | never null |
| 39 | `live_quiet` | bool | obs: a live finding was quiet | never null |
| 40 | `live_explained_count` | count | ctx `explained_by.detections` (findings a proven AuthSec-own operation explains, S06) | never null |
| 41 | `live_unexplained_count` | count | `live_finding_count` minus 40 | never null |
| 42 | `link_strength_level` | ordinal 0-3 | ctx `link_strength`: insufficient 0, weak 1, supporting 2, strong 3 | unknown or not graded |
| 43 | `historical` | bool | row `historical` (activity before monitoring started) | never null |
| 44 | `test` | bool | row `test` (GuardDuty sample) | never null |

## Export format

NDJSON, `application/x-ndjson`, streamed 500 events per page. Line 1:

```json
{"meta":{"v":1,"features_version":"tracking_features/1","names":["pk_assumed_role","..."],"checksum":"91637159...baf5","classes":["routine","notable","suspicious"],"from":"2026-12-01T00:00:00Z","to":"2026-12-22T00:00:00Z","labels_available":true,"ref_scheme":"hmac-sha256.ws-derived.v2-full","ref_key_version":1}}
```

Then one row per event, ordered by event time:

| Field | Meaning |
|---|---|
| `ws`, `ident`, `event_ref` | keyed references (Q10, AS-347; full digest AS-363): the lowercase hex of the FULL HMAC-SHA256 (64 characters; until 2026-12-22 its first 12 hex, `ref_scheme` `hmac-sha256/ws-derived/v1`: a deliberate format change, one format for every export) under a key derived per workspace from the platform secret in Vault (`kv/data/secret/platform/tracking-export-ref`, `{"version","key"}`): `ws` of the workspace id, `ident` of the identity id (`""` when none), `event_ref` of the provider event id. Stable across exports while `meta.ref_key_version` holds; different in every workspace, so exports of different workspaces cannot be joined. Without the key the export is 503 `export_ref_key_unavailable` (never an unkeyed hash). The export format, not the features: the manifest and checksum are unchanged |
| `event_time` | RFC 3339 UTC |
| `source` | delivery path kind (`aws_stream`, `cloudtrail_poll`, `trail_backfill`, ...), `guardduty`, or `unavailable` (evidence gone) |
| `policy_version` | the decision's policy (`tracking/2`, ...) |
| `baseline` | the stored disposition: for comparison only, never a feature |
| `sampling` | `all` |
| `historical`, `test` | the decision's marks |
| `x` | the 44 features, `null` = not established |
| `label`, `label_source` | export-time label (below), `""` when none |

Labels are derived at export time and never stored: an alert citing the event
(its evidence's `event_id`) resolved `true_positive` -> `suspicious`,
`benign` -> `notable`, `false_positive` -> `routine`; several -> the highest.
`duplicate`, `not_recorded` and the system outcomes (`integration_removed`,
`subject_deleted`) never label. TEST rows are never labelled. `label_source`
is `alert_outcome` when labelled.

A failure after the first line ends the stream with
`{"error":{"code":"export_incomplete","rows":N}}`; a stream without it ended
complete.
