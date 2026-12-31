# aws_event/1: feature availability and the export

Contract: Aman's `SPEC-aws-event-triage.md` §5.1-5.2, §6.1, §6.2, §6.6, §9.3
(copied to `wt/SPEC-aws-event-1-features.md`), the conformance pack
`conformance-aws_event-1` (`features.json`, `validate_dataset.py`) and Aditya's
decisions of 2026-12-22. Issues AS-360..364. Migration 525.

## 1. Where the features are computed

`internal/agentruntime/awsevent` is the ONE computation, for the training
export now and runtime inference later (a scorer calls the same `Observe` /
`Complete` at the same place; nothing else computes these features).

| Step | When | Code |
|---|---|---|
| `Observe` (features 0-49) and `Bucket` | in the alert sink's identity loop, right where the tracking decision reads the baseline, BEFORE `detect.EvaluateCtx` teaches it the event | `services/agent_runtime_alerts.go` (`processIdentity`), `trackingObserveAWSEvent` |
| `Complete` (50-64) | right AFTER `detect.EvaluateCtx`, from that event's findings as the live pipeline acts on them (merged per detection, after the workspace's severities) | `trackingCompleteAWSEvent` |
| `res.crown_jewel` (48) | in the shadow decision writer's own workspace transaction (it needs the inventory; the alert transaction gets no new statement) | `trackingFillCrownJewels` -> `awsevent.CrownJewelValue` |
| level, attention (rules-1 §6.2), kept_because | at export, a pure function of the stored `x` and bucket | `awsevent.Rules1`, `awsevent.KeptBecause` |

Capture is in memory and recovers its own panics: a failure leaves the event
without a vector and never touches alerting (shadow). Stored on the event's
`agent_tracking_decision` row: `features_aws_event real[]` (NULL element =
NaN), `features_version`, `features_bucket`. A decision written before 525
has no vector and never gets a recomputed one: the baseline features cannot
be rebuilt afterwards.

Events with no principal (an AWS service's own events) get a vector over an
empty baseline: AuthSec keeps no baseline for them (learning 1, a present key
new, nothing known, age NaN) and raises no finding for them. GuardDuty
findings are not API events and get no vector.

## 2. Event-time correctness

No feature reads information from after the event:

- `res.crown_jewel`: 1 only when a candidate ARN's crown-jewel classification
  was established at or before the event (customer classification:
  `classified_at`; AWS tag / provider metadata: `classification_observed_at`);
  NaN when it is a crown jewel today but that time is later or unrecorded.
  **Deviation from the spec text**, which reads the crown-jewel set as it
  stands when `Observe` runs. AuthSec keeps no classification history, so a
  resource untagged after the event reads 0.
- `rule.suppressed`: only a suppression in force at processing that had
  started by the event's time.
- `who.learning`, `who.age_days`: as the spec defines them (the identity's
  first observation and the learning period at processing time; the baseline
  is read before the event).

## 3. Availability (65 features)

Classes: **available** (computed live from the event, the detection context,
the subject and the baseline before the event), **derivable** (from a stored
lookup, with the event-time rule), **needs instrumentation**, **unavailable**.
NaN is written only where the contract allows it (`nan_ok`: 13, 14, 16, 32,
38-42, 47-49), never 0 for unknown.

| i | Feature | Class | How |
|---|---|---|---|
| 0-4 | who.role, user, root, aws_service, federated | available | `PrincipalType`; federated also `WebIDProvider` (parsed, not yet seen in a lab record) |
| 5-7 | who.unresolved, authsec_own, authsec_actuator | available | `EvalContext` |
| 8-9 | who.ai_level, dormant_ai | available | `Subject.Label` (""0, possible 1, ai_workload 2, suggested 3, agent 4), `DormantAI` |
| 10-12 | who.compute, shared_role, console | available | `x.Compute`, `Subject.SharedRole`, `FromConsole` |
| 13 | who.long_term_key | available | AKIA prefix; NaN without a key |
| 14-15 | who.age_days, learning | available | baseline `ObservedSince`, `Learning`; age NaN with no observation (no principal) |
| 16-20 | who.cross_account, anonymous, via_service, automation_seen, automation_declared | available | record fields; `detect.IsAnonymous`, `RecognizeAutomation`, `DeclaredAny` (new thin wrapper) |
| 21-34 | act.* | available | `detect.IsReadCall`, `ClassOf` (wrappers), `SecretRead`, `CreatesCredentials`, `ChangesIAM`, `WeakensLogging`, `IsLogSearch`, record fields |
| 35-36 | out.denied, out.error | available | record |
| 37-42 | new.* | available | baseline before the event: `API`, `SeenService`, `ResourceKey` (wrappers), dest, `NetworkOf`, `UAFamily` |
| 43-45 | base.actions_known, resources_known, rate.denied_15m | available | `SeenCount`, `DeniedInWindow` (wrappers; the baseline loads every seen key and 25 h of denial buckets) |
| 46 | res.secret_or_param | available | facts |
| 47 | res.sensitive_name | available (instrumented) | contract regex on candidates; candidates now include the recovered target |
| 48 | res.crown_jewel | derivable | inventory crown jewels, event-time rule (§2); candidates include the recovered target |
| 49 | res.other_account | available (instrumented) | candidate ARN accounts; candidates include the recovered target |
| 50-63 | rule.* | available | the event's findings; groups as the contract |
| 64 | ctx.historical | available | before `monitoring_since` |

Counts: **available 64** (2 of them instrumented in this change), **derivable
1**, **needs instrumentation 0**, **unavailable 0**. The 29 features with no
`tracking_features/1` equivalent that may not be null (`nan_ok` false) are all
computed live and never null.

Instrumentation (AS-361): the recovered target (`Event.Target`,
`agentruntime/target.go`, validated from the event's own record) is a `res.*`
candidate. Without it, a parameter read by name or a denial (which lists no
resources[]) has no ARN, and `res.crown_jewel` / `res.other_account` are NaN on
exactly the denied reads they exist for (the pack's "target recovery is not
reaching it" warning).

Limits worth knowing:

- `rule.intel` (63) is 1 only through R-INDICATOR on CloudTrail events:
  R-GUARDDUTY fires on GuardDuty findings, which have no vector.
- `res.other_account` is 1 for an AWS managed policy ARN
  (`arn:aws:iam::aws:policy/...`, account field `aws`), as the contract
  defines it.

## 4. The export (`features=aws_event/1`)

`GET /api/iga/v1/agent-runtime/tracking/export?features=aws_event/1&from=&to=`
(`discovery:admin`, UTC, at most 31 days; `features` defaults to
`tracking_features/1`). 503 `features_unavailable` without migration 525,
`export_ref_key_unavailable` without the reference key.

- Line 1 `{"meta":{v, features_version, names, names_sha256, classes, from, to,
  ref_scheme, ref_key_version, sampling: "all", labels_available}}`.
  `names_sha256` = SHA-256 of the names joined with `\n` =
  `53a4e7d3525f3823af0402a4932f48e9624c58a884029c5c8e0c5374a6ae1c0f`
  (pinned by `internal/agentruntime/awsevent/awsevent_test.go`).
- Rows: `v, ws, ident, event_id_hash, event_time, event_source, event_name,
  bucket, level, attention, scorer ("rules"), model_id ("rules-1"),
  features_version, x, label, label_source, alert_detections, kept_because,
  historical, run_ref, test`. `x` has 65 numbers, `null` for NaN. No `principal`
  and no plain hash.
- Every event of the window with a stored vector is exported (`sampling:
  "all"`). `kept_because` is the first of `attention` (level != record),
  `finding`, `denied`, `ai_subject`, `sample` (the real `fnv32a(eventID) % 50
  == 0` hit); when none holds the row is there only because every event is:
  `full_inclusion`, never `sample`.
- `run_ref` is always JSON `null` until trusted execution attribution exists.
- Labels as `tracking_features/1`: analysts' alert outcomes (true_positive ->
  suspicious, benign -> notable, false_positive -> routine, the highest wins).
- `test` is false (TEST GuardDuty samples have no vector).

## 5. References (both exports, and `/export/refs`)

```
secret   Vault kv/data/secret/platform/tracking-export-ref {"version","key"} (>= 32 bytes)
k_ws     = HMAC-SHA256(secret, "authsec/tracking-export-ref/v1" 0x00 "workspace" 0x00 <workspace id>)
ref      = lowercase hex of HMAC-SHA256(k_ws, <kind> 0x00 <id>)   -- all 32 bytes, 64 characters
kinds    workspace (ws), identity (ident), event (event_id_hash / event_ref)
meta     ref_scheme "hmac-sha256.ws-derived.v2-full", ref_key_version <version>
```

One export uses exactly one key version: the key is read once, before the
first line is written. Refs are stable across exports of the same workspace
and key version, and differ in every workspace. **Deliberate change for
consumers (AS-363):** the `tracking_features/1` export and `/export/refs` now
also answer 64-hex refs and `ref_scheme` `hmac-sha256.ws-derived.v2-full`
(previously the first 12 hex, `hmac-sha256/ws-derived/v1`): Aditya decided
one format. A 12-hex ref is the prefix of the 64-hex one under the same key.
Development uses an isolated development key (a local Vault dev server path),
never production's.

`GET /agent-runtime/tracking/export/refs?event_id=...&principal=...` (0..100
each): `event_refs` and `idents` (principal -> ident refs of the identities it
names: an ARN, case-insensitive, or an identity's exact name in a current
integration; an unresolved ARN that a tracked decision carries; `[]` when the
workspace knows none). The workspace is the token's. This is how a lab builds
`principals.yaml` (aliases -> ident refs).

## 6. Conformance

`python validate_dataset.py <export>` in `wt/aman/conformance-aws_event-1`.
On the synthetic scratch export: every check passes except HEX12 (the
validator wants 12 hex; references are 64 by decision). A 12-hex copy made by
`wt/aman/debug_hex12.py` (debug only, temporary) gives `RESULT OK`.
Acceptance is the unmodified 64-hex export passing Aman's updated pack.
