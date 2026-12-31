# Reconciliation: `tracking_features/1` and `aws_event/1`

Q11 of Aditya's round-2 decisions (2026-12-21, AS-348). This document compares
the two feature contracts. **It changes neither.** `tracking_features/1` stays
exactly as in `docs/tracking-features-v1.md` (44 features, checksum
`91637159fd86aacab3050754105ee65659706ac50ad6a46ba74839fc1b43baf5`), and
`aws_event/1` stays as in Aman's spec (`wt/SPEC-aws-event-1-features.md`,
copied from `SPEC-aws-event-triage.md` §5.1-5.2, status "proposed"). Agreeing a
shared contract is a decision for Aditya and Aman. Section 8 lists what would
have to be decided.

Sources: `services/agent_tracking_export.go` (`TrackingFeatureNames`,
`trackingFeatureMap`) for `tracking_features/1`, and the spec table for
`aws_event/1`. `aws_event/1` is not implemented in this repository: its
`Observe`/`Complete` code, `detect.EvalContext` and the `API(e)` key are not
here under those names. Its rows below are read from the spec only, and
nothing about it was run.

## 1. Summary

| | `tracking_features/1` | `aws_event/1` |
|---|---|---|
| Features | 44 | 65 |
| In both, same meaning (equivalent) | 14 | 14 |
| In both, different definition (mapped, needs a transform or is lossy) | 10 | 10 |
| Only in this contract | 20 | 41 |
| Order | who, action, outcome, target/sensitivity, privilege, live outcome, link/history/test | who, act, out, new, base, rate, res, rule, ctx |
| Value type | JSON number (float64), `null` | `[]float32`, NaN, written as JSON `null` |
| Unknown | `null` = not established | NaN = unknown / not read |
| Computed | at **export time**, from the stored decision and evidence record (a pure function) | **live**: 0-49 before `detect.EvaluateCtx`, 50-64 after it |
| Name checksum | SHA-256 of the names joined with `\n`, in the meta line | none in the spec (proposed: `53a4e7d3525f3823af0402a4932f48e9624c58a884029c5c8e0c5374a6ae1c0f`, same convention) |
| Row refs | HMAC-SHA256 under a Vault key, derived per workspace (Q10) | `event_id_hash` = first 12 hex of a plain SHA-256 of the raw ids; `principal` = `subject_name` |
| Sampling | every decided event (`sampling: all`) | kept rows: not `record`, a finding, denied, AI subject, or a 2% sample (`kept_because`) |
| Labels | alert outcome at export time; never on TEST rows | same mapping; the spec does not mention TEST rows |

24 pairs are in both: 14 equivalent and 10 mapped.

## 2. Features in both

"Equivalent" means the same event yields the same value wherever both are
defined. The `null`/NaN column says where they differ on unknowns. Index =
`aws_event/1` index (0-based); # = `tracking_features/1` position (1-based).

| aws i | `aws_event/1` | # | `tracking_features/1` | Relation | Differences |
|---|---|---|---|---|---|
| 0 | `who.role` | 1 | `pk_assumed_role` | equivalent | tracking `null` without an evidence record or principal kind; aws never NaN |
| 1 | `who.user` | 2 | `pk_iam_user` | equivalent | as above |
| 2 | `who.root` | 3 | `pk_root` | equivalent | as above |
| 3 | `who.aws_service` | 4 | `pk_aws_service` | equivalent | as above |
| 4 | `who.federated` | 5 | `pk_federated` | **mapped (lossy)** | aws also counts an `AssumedRole` with `WebIDProvider != ""`, which tracking does not. Tracking also counts `IdentityCenterUser`, which aws does not |
| 5 | `who.unresolved` | 9 | `actor_unresolved` | equivalent (unverified) | tracking: the decision's `actor.class` (subject label `unresolved`). aws: `x.Unresolved`. The two sources are expected to agree but were not compared. Tracking is `null` when the class is not recorded |
| 8 | `who.ai_level` | 10 | `ai_label_level` | **mapped (incompatible ordinal)** | aws: "" 0, possible_ai_workload 1, ai_workload 2, suggested_agent 3, agent 4. tracking: identity 0, suggested_agent 1, ai_workload 2, agent 3; `possible_ai_workload` has no value (`null`); `null` on historical rows. The order of suggested_agent and ai_workload is reversed: you must map from the label string, never from the number |
| 12 | `who.console` | 8 | `from_console` | equivalent | tracking `null` without a record |
| 18 | `who.via_service` | 7 | `invoked_by_aws_service` | equivalent | tracking `null` without a record |
| 20 | `who.automation_declared` | 11 | `automation_declared` | **mapped (different meaning)** | aws: the event matches a declared automation identity (`DeclaredAny`), whatever the findings. tracking: a live finding of the event fell under a declaration; `null` when there is no live finding |
| 21 | `act.read` | 20 | `read_only` | **mapped** | aws: `detect.IsReadCall(e)` (a rule). tracking: the record's `readOnly` only; `null` when the record does not state it |
| 26 | `act.model_call` | 21 | `model_call` | equivalent | tracking `null` without an action |
| 27 | `act.secret_read` | 22 | `secret_read` | equivalent | both `detect.SecretRead`; tracking `null` without a record |
| 29 | `act.changes_iam` | 23 | `iam_change` | **mapped** | aws: `detect.ChangesIAM(e)`. tracking: service iam and not read-only (the record's flag, else the operation name). Calls that change nothing but are not read-only (e.g. `SimulatePrincipalPolicy`, excluded by name) may differ |
| 30 | `act.weakens_logging` | 24 | `logging_change` | **mapped (broader)** | aws: logging is weakened (`WeakensLogging`). tracking: any non-read-only cloudtrail call, including ones that strengthen logging |
| 35 | `out.denied` | 25 | `outcome_denied` | equivalent | tracking `null` for a GuardDuty report (outcome `reported`) |
| 36 | `out.error` | 26 | `outcome_error` | equivalent | as above |
| 37 | `new.action` | 12 | `actor_action_familiar` | **mapped (inverse, lossy)** | tracking = 1 - `new.action` when the baseline is not learning; `null` while learning or unknown. aws is never NaN. The baseline key may differ: tracking uses `actionOf` (`ssm:GetParameter`), and aws uses `API(e)`, which is not in this repository |
| 48 | `res.crown_jewel` | 30 | `sens_crown_jewel_at_event` | **mapped (different time)** | aws: any candidate ARN is in the crown-jewel set as read when `Observe` runs; NaN when the set is unavailable or there is no ARN. tracking: the single target was a crown jewel **by a classification observed at or before the event** (Q10); `0` when unknown, never `null`, with `sens_unknown_at_event` beside it. On an imported historical event, aws reads a later set |
| 50 | `rule.count` | 36 | `live_finding_count` | **mapped (clamp)** | aws clamps to [0, 10]; tracking does not clamp |
| 51 | `rule.max_severity` | 37 | `live_max_severity_rank` | **mapped** | aws: `SeverityRank` over findings (low 1, medium 2, high 3; `detect` has no critical). tracking: none 0 … critical 4, computed after the workspace's severity settings |
| 53 | `rule.suppressed` | 38 | `live_suppressed` | equivalent | |
| 54 | `rule.quiet` | 39 | `live_quiet` | equivalent | |
| 64 | `ctx.historical` | 43 | `historical` | equivalent | tracking: the decision's `historical` mark (before monitoring started) |

## 3. Only in `aws_event/1` (41)

| i | Name | Can it be rebuilt from what tracking stores? |
|---|---|---|
| 6 | `who.authsec_own` | no (EvalContext, not stored) |
| 7 | `who.authsec_actuator` | no (EvalContext) |
| 9 | `who.dormant_ai` | no (Subject, not stored) |
| 10 | `who.compute` | no (EvalContext) |
| 11 | `who.shared_role` | no (Subject) |
| 13 | `who.long_term_key` | yes, from the evidence record's `access_key_id` prefix |
| 14 | `who.age_days` | **no: baseline before the event** |
| 15 | `who.learning` | yes for decisions written after migration 475 (`actor.before.learning`) |
| 16 | `who.cross_account` | yes, from the record (`principal_account_id`, `account_id`) |
| 17 | `who.anonymous` | yes, from the record |
| 19 | `who.automation_seen` | yes, from the record (`RecognizeAutomation(e)`; the user agent is in the record) |
| 22-25 | `act.class_permissions`, `act.class_credentials`, `act.class_delete`, `act.class_write` | yes, from the action name |
| 28 | `act.creates_credentials` | yes, from the record |
| 31 | `act.assume_role` | yes, from the action name |
| 32 | `act.data_event` | yes, from the record (`event_category`) |
| 33 | `act.log_search` | yes, from the record |
| 34 | `act.service_event` | yes, from the record (`event_type`) |
| 38 | `new.service` | **no: baseline before the event** |
| 39 | `new.resource` | **no: baseline** |
| 40 | `new.dest` | **no: baseline** |
| 41 | `new.net` | **no: baseline** |
| 42 | `new.ua` | **no: baseline** |
| 43 | `base.actions_known` | **no: baseline** |
| 44 | `base.resources_known` | **no: baseline** |
| 45 | `rate.denied_15m` | **no: baseline** (`DeniedInWindow`). Recomputing it from stored evidence approximates it, but only where retention kept every event |
| 46 | `res.secret_or_param` | yes, from the record's facts |
| 47 | `res.sensitive_name` | yes, from the record. Tracking deliberately leaves it out: a name regex is not a classification (Q10) |
| 49 | `res.other_account` | yes, from the record |
| 52 | `rule.harmful_success` | yes, from the stored live detections plus the record |
| 55-63 | `rule.secret`, `rule.credentials`, `rule.iam`, `rule.logging`, `rule.denials`, `rule.model`, `rule.reach`, `rule.pattern`, `rule.intel` | yes, from the stored live detection ids (`observed.detections[].detection`) |

The features 0-49 that read the identity's baseline as it was BEFORE the
event (14, 38-45, and 37 except for its stored bit) cannot be rebuilt
afterwards: evaluating the event teaches the baseline. To train on them, the
values must be written when the event is processed live. They cannot be
recomputed from stored decisions or at export time. The EvalContext and
Subject features (6, 7, 9, 10, 11) have the same problem.

## 4. Only in `tracking_features/1` (20)

| # | Name | Note |
|---|---|---|
| 6 | `pk_other` | derivable in aws as "none of 0-4" |
| 13-19 | `svc_iam`, `svc_ssm`, `svc_secretsmanager`, `svc_s3`, `svc_sts`, `svc_bedrock`, `svc_other` | aws keeps `event_source` in the row, outside `x` |
| 27 | `target_known` | the one target tracking recovers (`Event.Target`) |
| 28 | `target_basis_level` | how the target was established |
| 29 | `sens_verified_at_event` | Q10 temporal sensitivity |
| 31 | `sens_unknown_at_event` | Q10: unknown is a value, never "not sensitive" |
| 32-35 | `priv_change`, `priv_admin_level`, `priv_potential_exposure`, `priv_set_as_default` | tracking/2 privilege change as the request stated it |
| 40-41 | `live_explained_count`, `live_unexplained_count` | S06 expected-operation explanation |
| 42 | `link_strength_level` | Q6 run-link grading |
| 44 | `test` | GuardDuty samples (aws has no TEST mark) |

## 5. Null and unknown

- Both write unknown as JSON `null`, and both say unknown is not zero.
- aws marks most features "never NaN". It computes them from the live event,
  which always exists. Tracking computes from stored rows, so any
  record-derived feature is `null` when the evidence record has expired or was
  never stored. A model trained on one must not assume the other's null
  pattern.
- Sensitivity: aws `res.crown_jewel` is NaN when the set is unavailable.
  Tracking writes `0` with `sens_unknown_at_event = 1`. Mapping between them
  needs both tracking columns.

## 6. Export format and checksum

| | tracking | aws |
|---|---|---|
| meta | `v`, `features_version`, `names`, `checksum`, `classes`, `from`, `to`, `labels_available`, `ref_scheme`, `ref_key_version` | `v`, `features_version`, `names`, `classes`, `from`, `to` |
| row ids | `ws`, `ident`, `event_ref`: keyed HMAC refs (Q10) | `ws`, `ident`, `event_id_hash` (plain SHA-256 prefix), **`principal` = subject_name (a raw name)** |
| row context | `event_time`, `source`, `policy_version`, `baseline`, `sampling`, `historical`, `test` | `event_time`, `event_source`, `event_name`, `bucket`, `level`, `attention`, `scorer`, `model_id`, `features_version`, `alert_detections`, `kept_because`, `historical` |
| features | `x` (44) | `x` (65) |
| labels | `label`, `label_source` | `label`, `label_source` |
| failure | trailing `{"error":{"code":"export_incomplete"}}` | not specified |

Q10 conflicts with the aws row format as specified: `event_id_hash` is an
unkeyed hash of a raw id, and `principal` exports a raw name. Before an
`aws_event/1` export ships, both have to move to the keyed refs (or be
dropped).

Checksum validation: tracking's importer checks
`sha256("\n".join(meta.names)) == meta.checksum` and the pinned value. The
aws spec relies on `features_version` alone. The proposed aws checksum above
uses the same convention, so one importer could check both.

## 7. Training and inference compatibility

- **Where features are computed.** aws computes features where the model will
  run: live, at evaluation, and the export reads them back. That matches
  inference by construction. Tracking computes them at export time from stored
  rows (a pure function, pinned by `agent_tracking_export_test.go`). At
  inference time, the same function would need the event's decision context,
  which exists only after `trackingDecide`. A tracking model is therefore an
  after-detection scorer, like aws features 50-64 (`Complete`).
- **Leakage.** Tracking forbids decision outputs and today's inventory in `x`
  (`trackingFeatureInput` has no field for them). In aws, `res.crown_jewel`
  reads the set as it stands when `Observe` runs. That is right for a live
  event, but it is a later classification for an imported historical event.
  Under Q10 that is leakage. An aws export should treat it as NaN on
  historical rows, as tracking does with `ai_label_level`.
- **Rebuild.** Section 3 marks the 10 baseline features (14, 37-45) and the 5
  context features (6, 7, 9, 10, 11) that cannot be rebuilt from stored
  decisions. Everything else can be rebuilt from the evidence record or the
  stored live detections while they are retained.
- **Ordinal mismatch.** `who.ai_level` and `ai_label_level` order
  suggested_agent and ai_workload differently. A model trained on one and
  served with the other would read an agent's label wrongly.
- **Clamping and scale.** Count features need aws's clamp at inference, and
  severity needs one scale (aws has no critical).

## 8. What a shared contract would need decided (not done here)

1. One AI-label ordinal (the string mapping above), with `possible_ai_workload` placed.
2. Crown jewel: valid at the event's time (tracking/Q10), or as read at processing (aws).
3. `automation_declared`: the event matches a declaration (aws), or a finding fell under one (tracking).
4. `who.federated` membership (web identity roles; Identity Center users).
5. Row identifiers: the Q10 keyed refs for every id, and no `principal` name.
6. Whether the baseline features (14, 37-45) are written at processing time, so that they can be exported.
7. A checksum in the meta line for every version.
8. Sampling: all decided events, or aws's `kept_because`.
