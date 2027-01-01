package services

import (
	"encoding/json"
	"sort"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// The iga_gov_event vocabulary (T3.20; SPEC-iga-phase3-policy.md §7.8, §9.6):
// every event name a Phase 3 writer appends, its Logs category, and the
// object it is about. tests/integration/p3_events_test.go walks the Go
// source of package services and fails when a writer uses a name that is not
// listed here, or when a listed name has no writer.
//
// DECISION (T3.20, names): the spec defines no event names -- §9.6 names
// only the Logs categories -- so no existing name was renamed. The earlier
// writers use two styles ("evaluation_completed", "evidence_bundle_created"
// from T3.06/T3.06b; dotted "owners.set", "attempt.prepared",
// "enforcement_binding.bound" from T3.07-T3.09); renaming them would change
// rows already written and the tests that assert them, for no
// spec-defined target. New names (T3.12/T3.20) are dotted <object>.<verb>.

// Logs categories (§9.6). A category is "recorded" once a writer exists;
// the rest are listed so the Logs kind filter can show them as "Not recorded
// yet" (§9.6) instead of inventing samples.
const (
	GovCatOwnership         = "ownership"
	GovCatEvaluation        = "evaluation"
	GovCatEvidence          = "evidence"
	GovCatEnforcementSetup  = "enforcement_binding"
	GovCatDeploymentAttempt = "deployment_attempt"
	GovCatOwnerReview       = "owner_review"
	GovCatNotification      = "notification"
	GovCatSettings          = "settings"
	// Finding rules and finding exceptions (§7.1; review fix R1a P2).
	GovCatFinding = "finding"
	// Recorded by T3.11 / T3.13 (listed at integration, p3-wire).
	GovCatProposal     = "proposal"
	GovCatApproval     = "approval"
	GovCatAcceptance   = "acceptance"
	GovCatRevalidation = "revalidation"
	// Not recorded yet in this build (their tasks have not landed).
	GovCatRollout        = "rollout"
	GovCatVerification   = "verification"
	GovCatDrift          = "drift"
	GovCatUndo           = "undo"
	GovCatControlRemoval = "control_removal"
	// R2 (R2): temporary grants, session revocations and
	// time-bound retention notices.
	GovCatTimeBoundAccess = "time_bound_access"
	// R3 (R3): agent runtime controls. Listed by the Logs kind
	// filter only while the switch is on (GovEventCategories), so with it off
	// the filter is exactly R2's.
	GovCatRuntimeControls = "runtime_controls"
	// Agent runtime alerts (SPEC-agent-runtime-visibility.md §10 Q3,
	// agent_runtime_alerts.go): an alert opened and resolved.
	GovCatAgentAlert = "agent_alert"
	// Agent runtime cases (agent_runtime_cases.go): every case change.
	GovCatAgentCase = "agent_case"
	// Audit governance (SPEC-secops-backend-upgrade.md F7 / P18,
	// audit_governance*.go): retention, legal holds, the hash chain, write
	// failures, second-person changes and operator governance.
	GovCatAuditGovernance = "audit_governance"
)

// Event names written by T3.12 / T3.20.
const (
	GovEventReviewOpened    = "review.opened"
	GovEventReviewReopened  = "review.reopened"
	GovEventReviewResponded = "review.responded"
	GovEventReviewCompleted = "review.completed"
	GovEventReviewExcepted  = "review.excepted"
	GovEventReviewReminded  = "review.reminded"
	GovEventReviewCancelled = "review.cancelled"

	GovEventNotificationSent   = "notification.sent"
	GovEventNotificationFailed = "notification.failed"
	GovEventNotificationDead   = "notification.dead"

	GovEventSettingsUpdated = "settings.updated"
)

// GovEventKind is one vocabulary entry.
type GovEventKind struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	// Object is the object kind the event is about (the events API's
	// object_kind filter); "" when it is about the workspace.
	Object      string `json:"object"`
	Description string `json:"description"`
}

// GovEventVocabulary is every event name written today, by writer.
var GovEventVocabulary = []GovEventKind{
	// T3.07 ownership (iga_gov_ownership_service.go).
	{"owners.set", GovCatOwnership, GovObjWorkloadOrIdentity, "An object's manual owners were set or cleared."},
	{"owner.review_date_set", GovCatOwnership, GovObjOwner, "An owner's review date was set or cleared."},
	{"owner_rule.created", GovCatOwnership, GovObjOwnerRule, "An owner tag rule was created."},
	{"owner_rule.deleted", GovCatOwnership, GovObjOwnerRule, "An owner tag rule was deleted with the owners it assigned."},
	{"owner_rule.evaluated", GovCatOwnership, "", "Owner tag rules were applied (owners added and removed, unmatched tags)."},
	// §7.1 finding rules and exceptions (iga_gov_finding_rules.go).
	{GovEventFindingRuleCreated, GovCatFinding, GovObjFindingRule, "A finding rule (review date or unused window) was created."},
	{GovEventFindingRuleUpdated, GovCatFinding, GovObjFindingRule, "A finding rule's scope, parameters or enabled flag changed."},
	{GovEventFindingRuleDeleted, GovCatFinding, GovObjFindingRule, "A finding rule was deleted."},
	{GovEventFindingExcepted, GovCatFinding, GovObjFinding, "An exception was recorded on a finding until a date, with a reason."},
	{GovEventFindingExceptionCleared, GovCatFinding, GovObjFinding, "A finding's exception was cleared; the finding is open again."},
	// T3.06 evaluation (iga_gov_evaluator.go).
	{"evaluation_completed", GovCatEvaluation, "", "Findings were evaluated for a publication."},
	{"evaluation_failed", GovCatEvaluation, "", "A publication's finding evaluation failed."},
	{"evaluation_superseded", GovCatEvaluation, "", "A publication's evaluation was skipped: a newer one exists."},
	// T3.06b evidence (iga_gov_targets.go).
	{"evidence_bundle_created", GovCatEvidence, GovObjEvidenceBundle, "An evidence bundle was built for a role."},
	// T3.09 enforcement binding (cloud_enforcement_binding_service.go).
	{EventEnforcementSessionStarted, GovCatEnforcementSetup, GovObjBinding, "An enforcement Quick Create session was started."},
	{EventEnforcementBound, GovCatEnforcementSetup, GovObjBinding, "The enforcement role was bound."},
	{EventEnforcementBindFailed, GovCatEnforcementSetup, GovObjBinding, "Binding the enforcement role failed."},
	{EventEnforcementSelfTest, GovCatEnforcementSetup, GovObjBinding, "The enforcement self-test ran."},
	{EventEnforcementRevoked, GovCatEnforcementSetup, GovObjBinding, "The enforcement binding was revoked."},
	// T3.08 write-ahead attempts (iga_gov_attempt_log.go).
	{"attempt.prepared", GovCatDeploymentAttempt, GovObjDeployment, "A mutating AWS call was prepared (nothing sent)."},
	{"attempt.dispatched", GovCatDeploymentAttempt, GovObjDeployment, "A mutating AWS call is being sent."},
	{"attempt.completed", GovCatDeploymentAttempt, GovObjDeployment, "AWS answered a mutating call (outcome, request id)."},
	{"attempt.unknown", GovCatDeploymentAttempt, GovObjDeployment, "A dispatched call has no recorded answer; the role is held."},
	{"attempt.abandoned", GovCatDeploymentAttempt, GovObjDeployment, "A prepared call was never sent and was abandoned."},
	{"attempt.resolved", GovCatDeploymentAttempt, GovObjDeployment, "An unknown attempt was resolved as applied or not applied."},
	// T3.12 owner review (iga_gov_owner_review_service.go).
	{GovEventReviewOpened, GovCatOwnerReview, GovObjReview, "An owner review was opened for a version's compiled plans."},
	{GovEventReviewReopened, GovCatOwnerReview, GovObjReview, "An owner review was reopened: the impact changed or a new owner appeared."},
	{GovEventReviewResponded, GovCatOwnerReview, GovObjReview, "An owner acknowledged, retained a service or objected."},
	{GovEventReviewCompleted, GovCatOwnerReview, GovObjReview, "Every owner responded and nothing blocks the review."},
	{GovEventReviewExcepted, GovCatOwnerReview, GovObjReview, "An approver let the review proceed without a missing owner or response."},
	{GovEventReviewReminded, GovCatOwnerReview, GovObjReview, "Non-responders were notified again."},
	{GovEventReviewCancelled, GovCatOwnerReview, GovObjReview, "The review was cancelled (version withdrawn)."},
	// T3.12 notifications (iga_gov_notify.go).
	{GovEventNotificationSent, GovCatNotification, GovObjNotification, "A notification was delivered."},
	{GovEventNotificationFailed, GovCatNotification, GovObjNotification, "A notification attempt failed; it will be retried."},
	{GovEventNotificationDead, GovCatNotification, GovObjNotification, "A notification failed for good (5 attempts, or a permanent error)."},
	// T3.11 authoring and compiling (iga_gov_authoring_service.go,
	// iga_gov_compile_service.go) and T3.13 approval
	// (iga_gov_approval_service.go); names as their writers chose them
	// (p3-wire: listed at integration).
	{"proposal_created", GovCatProposal, GovObjPolicy, "A proposal opened a policy and its first version (from findings, a template or Discovery context)."},
	{"policy_created", GovCatProposal, GovObjPolicy, "A Phase 3 policy was created."},
	{"policy_updated", GovCatProposal, GovObjPolicy, "A policy's name, purpose or owner changed."},
	{"policy_paused", GovCatProposal, GovObjPolicy, "A policy was paused (with a reason)."},
	{"policy_resumed", GovCatProposal, GovObjPolicy, "A paused policy was resumed (with a reason)."},
	{"policy_archived", GovCatProposal, GovObjPolicy, "A policy was archived; its open versions were withdrawn."},
	{"version_created", GovCatProposal, GovObjVersion, "A new policy version was created."},
	{"version_proposed", GovCatProposal, GovObjVersion, "A version's plans were compiled and it went to review."},
	{"plans_recompiled", GovCatProposal, GovObjVersion, "An in-review version was recompiled against newer evidence."},
	{"impact_changed", GovCatProposal, GovObjVersion, "Who or what a target's change affects changed after the version was proposed."},
	{"version_withdrawn", GovCatProposal, GovObjVersion, "A version was withdrawn (by its author, a newer draft, or the policy's archive)."},
	{"version_approved", GovCatApproval, GovObjVersion, "A version was approved."},
	{"version_rejected", GovCatApproval, GovObjVersion, "A version was rejected (with a reason)."},
	{"version_superseded", GovCatApproval, GovObjVersion, "An approved version was superseded by the approval of a newer one."},
	{"acceptance_recorded", GovCatAcceptance, GovObjVersion, "An approver accepted an unanalysed form or evidence gap, item by item."},
	{"plan_revalidated", GovCatRevalidation, GovObjVersion, "An approved plan was revalidated against newer evidence (unchanged, material change or blocked)."},
	{"approval_revoked", GovCatRevalidation, GovObjVersion, "A version's approval was revoked by a material change."},
	// T3.20 settings (iga_gov_settings_service.go).
	{GovEventSettingsUpdated, GovCatSettings, "", "Workspace policy settings were changed (switching to enforce carries a reason)."},
	// T3.16 deployments, verification, drift, undo and control removal
	// (iga_gov_deploy_*.go).
	{GovEventDeploymentStarted, GovCatDeploymentAttempt, GovObjDeployment, "A deployment started (authority checked, binding fresh)."},
	{GovEventDeploymentBlocked, GovCatDeploymentAttempt, GovObjDeployment, "A deployment stopped as blocked (live state, approval or evidence changed)."},
	{GovEventDeploymentFailed, GovCatDeploymentAttempt, GovObjDeployment, "A deployment failed (a terminal AWS answer)."},
	{GovEventDeploymentApplied, GovCatDeploymentAttempt, GovObjDeployment, "Every op was done and the readback matched; awaiting verification."},
	{GovEventLedgerSettled, GovCatDeploymentAttempt, GovObjDeployment, "Intended ledger rows of a stopped deployment were settled."},
	{GovEventUnknownReading, GovCatDeploymentAttempt, GovObjDeployment, "A reading of an unknown outcome was taken after settle_after."},
	{GovEventDeploymentUnresolved, GovCatDeploymentAttempt, GovObjDeployment, "An unknown outcome could not be resolved; the role stays held for the operator."},
	{GovEventDeploymentResolveReq, GovCatDeploymentAttempt, GovObjDeployment, "An operator chose how to resolve an unresolved outcome or a stuck deployment."},
	{GovEventDeploymentRequeued, GovCatDeploymentAttempt, GovObjDeployment, "An in-flight deployment had no job to move it; its job was queued again."},
	{GovEventDeploymentRecovered, GovCatDeploymentAttempt, GovObjDeployment, "An unresolved deployment was handed over to its successor atomically."},
	{GovEventAcceptObservedOpened, GovCatDeploymentAttempt, GovObjDeployment, "A version accepting the observed state was proposed; the role stays held."},
	// T3.10's executor (iga_gov_aws_executor.go): its writes were in place
	// since 2026-10-08 but named only through a helper's parameter, so the
	// vocabulary scan did not see them until it read such arguments (AS-300).
	{"deployment.ledger_intended", GovCatDeploymentAttempt, GovObjDeployment, "The run wrote its first ledger rows (boundary policy and attachment) before the first op; once per run."},
	{"deployment.op_recognised", GovCatDeploymentAttempt, GovObjDeployment, "A read showed an op already done, so it was recorded as completed and not sent again."},
	{"deployment.op_not_needed", GovCatDeploymentAttempt, GovObjDeployment, "A selector op had nothing to do in the live state; nothing was sent."},
	{"deployment.readback", GovCatDeploymentAttempt, GovObjDeployment, "The run's two discovery reads settled the live state (state hash, boundary, ledger changes), after every op."},
	{GovEventVerificationRecorded, GovCatVerification, GovObjDeployment, "Verification dimensions were recorded."},
	{GovEventDeploymentVerified, GovCatVerification, GovObjDeployment, "The deployment was verified (artifact and graph)."},
	{GovEventDeploymentSuperseded, GovCatVerification, GovObjDeployment, "A newer deployment on the role replaced this one's artifact."},
	{GovEventPostureChanged, GovCatVerification, GovObjDeployment, "A service's current posture outcome changed."},
	{GovEventFindingPostureStatus, GovCatVerification, GovObjFinding, "A finding followed its service's posture (resolved, mitigated, reopened)."},
	{GovEventValidationDeclared, GovCatVerification, GovObjDeployment, "A validation session and its expected outcomes were declared."},
	{GovEventHealthReported, GovCatVerification, GovObjDeployment, "An owner reported a problem or that the workload works."},
	{GovEventDeploymentDrifted, GovCatDrift, GovObjDeployment, "The deployed artifact changed outside AuthSec (never auto-reconciled)."},
	{GovEventDriftAccepted, GovCatDrift, GovObjDeployment, "An operator accepted a drifted deployment; it is closed as drifted."},
	{GovEventReapplyRequested, GovCatDrift, GovObjDeployment, "An operator opened a new proposal to re-apply a drifted deployment's policy."},
	{GovEventDriftLateMutation, GovCatDrift, GovObjDeployment, "A change matching an earlier unknown request appeared after it."},
	{GovEventControlRoleGone, GovCatDrift, GovObjDeployment, "The controlled role was deleted or recreated; the control was retired."},
	{GovEventUndoRequested, GovCatUndo, GovObjDeployment, "An undo to the recorded before-state was requested."},
	{GovEventEmergencyUndo, GovCatUndo, GovObjDeployment, "An emergency undo was requested without an approval reference."},
	{GovEventDeploymentUndone, GovCatUndo, GovObjDeployment, "A deployment was undone (verified undo)."},
	{GovEventRoleOnlyRecoveryPlan, GovCatUndo, GovObjDeployment, "A role-only recovery plan was compiled for a blocked undo."},
	{GovEventRecoveryApproved, GovCatUndo, GovObjDeployment, "A role-only recovery plan was approved on its own."},
	{GovEventControlRemovalReq, GovCatControlRemoval, GovObjPolicy, "Removing AuthSec control was requested (review, or emergency)."},
	{GovEventControlRemoved, GovCatControlRemoval, GovObjPolicy, "AuthSec control of a role ended; the control is retired."},
	// T3.14 Slack app (slack_integration_service.go, slack_integration_interactions.go).
	// DECISION: §9.6 names no Slack category; they are notification events.
	{GovEventSlackInstalled, GovCatNotification, "", "The Slack app was installed (or reinstalled) for the workspace."},
	{GovEventSlackSettings, GovCatNotification, "", "The Slack approvals channel was changed."},
	{GovEventSlackDisconnected, GovCatNotification, "", "Slack was disconnected: token revoked, member links removed."},
	{GovEventSlackUserLinked, GovCatNotification, "", "A Slack user was linked to a member (verified email or console confirmation)."},
	{GovEventSlackActionReceived, GovCatNotification, GovObjNotification, "An authenticated Slack action was received on a notice (before authorization)."},
	// T3.17 IaC sources (iga_gov_iac_source_service.go): delivery setup.
	{GovEventIaCSourceCreated, GovCatEnforcementSetup, GovObjConnector, "An IaC source (repository directory) was mapped to an AWS account."},
	{GovEventIaCSourceDeleted, GovCatEnforcementSetup, GovObjConnector, "An IaC source was removed."},
	{GovEventIaCPermissionRequest, GovCatEnforcementSetup, GovObjConnector, "The GitHub App was asked for contents and pull-request write on the installation."},
	// T3.17 IaC and export delivery (iga_gov_iac_delivery.go).
	{GovEventExportReady, GovCatDeploymentAttempt, GovObjDeployment, "An export deployment is awaiting the customer's apply."},
	{GovEventIaCPROpened, GovCatDeploymentAttempt, GovObjDeployment, "A pull request was opened for an iac_pr deployment."},
	{GovEventIaCChangedReview, GovCatDeploymentAttempt, GovObjDeployment, "The pull request's head moved after AuthSec opened it."},
	{GovEventIaCReviewed, GovCatDeploymentAttempt, GovObjDeployment, "The pull request received its first approving review (reviewed SHA recorded)."},
	{GovEventIaCMerged, GovCatDeploymentAttempt, GovObjDeployment, "The pull request was merged; the deployment awaits the customer's apply."},
	{GovEventIaCClosed, GovCatDeploymentAttempt, GovObjDeployment, "The pull request was closed without merging; the deployment failed."},
	{GovEventIaCBlocked, GovCatDeploymentAttempt, GovObjDeployment, "Blocked before anything was proposed: the live state conflicts with the plan, or the mapped source no longer renders the approved change."},
	{GovEventIaCPRStep, GovCatDeploymentAttempt, GovObjDeployment, "The intent of the next GitHub write (commit, branch, pull request) was recorded before it was made."},
	{GovEventIaCPRUpdated, GovCatDeploymentAttempt, GovObjDeployment, "The open pull request was updated to the approved change on the current base branch."},
	{GovEventIaCPRSuperseded, GovCatDeploymentAttempt, GovObjDeployment, "AuthSec closed its pull request: the approved plan changed or the source no longer renders it."},
	{GovEventIaCOpenFailed, GovCatDeploymentAttempt, GovObjDeployment, "Opening the pull request could not be completed; the deployment failed instead of staying open forever."},
	{GovEventIaCApplyRun, GovCatDeploymentAttempt, GovObjDeployment, "The repository reported a check run or deployment for the merge commit."},
	{GovEventIaCApplyPending, GovCatVerification, GovObjDeployment, "The desired state is not (fully) visible in AWS yet, or became overdue."},
	{GovEventIaCAppliedOutside, GovCatVerification, GovObjDeployment, "Applied outside AuthSec, matched by role, attachment and document hash."},
	{GovEventIaCUnexpected, GovCatVerification, GovObjDeployment, "What was applied is not what was reviewed: failed with the diff."},
	// T3.15 rollout (iga_gov_rollout_service.go, iga_gov_rollout_jobs.go).
	{GovEventRolloutObservationStarted, GovCatRollout, GovObjVersion, "Observation of a version started (or restarted after it went back to draft)."},
	{GovEventRolloutObservationChecked, GovCatRollout, GovObjVersion, "A publication's activity evidence was read for an observing version."},
	{GovEventRolloutObservationCompleted, GovCatRollout, GovObjVersion, "Observation ended: observe_until passed and every target has a fresh report."},
	{GovEventRolloutReturnedToDraft, GovCatRollout, GovObjVersion, "A removed service was attempted during observation; the version went back to draft."},
	{GovEventRolloutCanaryStarted, GovCatRollout, GovObjDeployment, "The canary deployment of an approved, observed version was created."},
	{GovEventRolloutDeploymentCreated, GovCatRollout, GovObjDeployment, "The rollout created a deployment and queued it."},
	{GovEventRolloutDeploymentRefused, GovCatRollout, GovObjVersion, "The rollout could not create a target's deployment (approval, binding, mode or a change in flight)."},
	{GovEventRolloutGatesEvaluated, GovCatRollout, GovObjDeployment, "The canary's gates were evaluated."},
	{GovEventRolloutGateAccepted, GovCatAcceptance, GovObjDeployment, "An approver accepted a canary gate that could not be evaluated."},
	{GovEventRolloutPaused, GovCatRollout, GovObjVersion, "The rollout was paused (by a person, a failed gate or deployment, drift, or a return to draft)."},
	{GovEventRolloutResumed, GovCatRollout, GovObjVersion, "A paused rollout was resumed."},
	{GovEventRolloutExpanded, GovCatRollout, GovObjVersion, "The canary passed and the remaining targets' deployments were created."},
	{GovEventRolloutCompleted, GovCatRollout, GovObjVersion, "Every target of the rollout was verified."},
	{GovEventRolloutPartial, GovCatRollout, GovObjVersion, "The rollout finished with some targets failed or refused."},
	{GovEventRolloutUndone, GovCatRollout, GovObjVersion, "The rollout's applied change was undone."},
	{GovEventRolloutRefreshQueued, GovCatRollout, GovObjConnector, "A connector scan was queued so observation gets a fresh activity report."},
	{GovEventRolloutRemoveControlStarted, GovCatControlRemoval, GovObjVersion, "An approved remove_control version was started (no observation or canary)."},
	// R2 (R2, iga_gov_r2_grants.go, iga_gov_r2_timebound.go).
	{GovEventAccessCreated, GovCatTimeBoundAccess, GovObjPolicy, "An access policy was created (its rule, name and reason)."},
	{GovEventAccessApplied, GovCatTimeBoundAccess, GovObjPolicy, "An access policy version was applied by a workspace admin; its deployments were queued."},
	{GovEventAccessConfirmed, GovCatTimeBoundAccess, GovObjPolicy, "An access policy is attached to a role and verified by readback."},
	{GovEventAccessEdited, GovCatTimeBoundAccess, GovObjPolicy, "An access policy was edited: a new version replaces the current one once it is in place."},
	{GovEventAccessPaused, GovCatTimeBoundAccess, GovObjPolicy, "An access policy was paused: it is removed from AWS for every role."},
	{GovEventAccessResumed, GovCatTimeBoundAccess, GovObjPolicy, "A paused access policy was resumed: its current version is deployed again."},
	{GovEventAccessEnded, GovCatTimeBoundAccess, GovObjPolicy, "An access policy was ended: it is removed from AWS and kept as a record."},
	{GovEventAccessExpired, GovCatTimeBoundAccess, GovObjPolicy, "An access policy reached its end time and was removed from a role."},
	{GovEventAccessRemoved, GovCatTimeBoundAccess, GovObjPolicy, "An access policy was removed from a role (paused, ended or superseded)."},
	{GovEventAccessDrifted, GovCatTimeBoundAccess, GovObjPolicy, "An access policy was changed, detached or deleted outside AuthSec."},
	{GovEventAccessReapplied, GovCatTimeBoundAccess, GovObjPolicy, "AuthSec re-applied an access policy that was detached or deleted outside AuthSec."},
	{GovEventAccessFailed, GovCatTimeBoundAccess, GovObjPolicy, "An access policy could not be applied to a role, re-applied, or taken away again."},
	{GovEventAccessUnknown, GovCatTimeBoundAccess, GovObjPolicy, "An access policy's AWS write had no answer; it is held until settle_after."},
	{GovEventGrantRequested, GovCatTimeBoundAccess, GovObjTempGrant, "A temporary grant was requested (actions, resources, expiry)."},
	{GovEventGrantApproved, GovCatTimeBoundAccess, GovObjTempGrant, "A temporary grant was approved (governance:grant, not the requester)."},
	{GovEventGrantRejected, GovCatTimeBoundAccess, GovObjTempGrant, "A temporary grant was rejected."},
	{GovEventGrantCancelled, GovCatTimeBoundAccess, GovObjTempGrant, "A pending temporary grant was cancelled."},
	{GovEventGrantRevokeReq, GovCatTimeBoundAccess, GovObjTempGrant, "A temporary grant was revoked before its expiry."},
	{GovEventGrantActive, GovCatTimeBoundAccess, GovObjTempGrant, "A temporary grant's policy is attached and verified by readback."},
	{GovEventGrantEnded, GovCatTimeBoundAccess, GovObjTempGrant, "A temporary grant ended: its policy was detached and deleted (expired or revoked)."},
	{GovEventGrantFailed, GovCatTimeBoundAccess, GovObjTempGrant, "A temporary grant could not be deployed."},
	{GovEventGrantUnknown, GovCatTimeBoundAccess, GovObjTempGrant, "A temporary grant's AWS write had no answer; it is held until settle_after."},
	{GovEventGrantDrifted, GovCatTimeBoundAccess, GovObjTempGrant, "A temporary grant's policy changed outside AuthSec (never auto-reconciled)."},
	{GovEventRevocationReq, GovCatTimeBoundAccess, GovObjSessionRevocation, "A session revocation was requested."},
	{GovEventRevocationEmerg, GovCatTimeBoundAccess, GovObjSessionRevocation, "An emergency session revocation was made without approval (governance:emergency)."},
	{GovEventRevocationAppr, GovCatTimeBoundAccess, GovObjSessionRevocation, "A session revocation was approved; its cutoff was fixed."},
	{GovEventRevocationRej, GovCatTimeBoundAccess, GovObjSessionRevocation, "A session revocation was rejected."},
	{GovEventRevocationCancel, GovCatTimeBoundAccess, GovObjSessionRevocation, "A pending session revocation was cancelled."},
	{GovEventRevocationLift, GovCatTimeBoundAccess, GovObjSessionRevocation, "A session revocation was lifted before its automatic removal."},
	{GovEventRevocationActive, GovCatTimeBoundAccess, GovObjSessionRevocation, "Sessions issued before the cutoff are denied (policy attached and verified)."},
	{GovEventRevocationEnded, GovCatTimeBoundAccess, GovObjSessionRevocation, "A session revocation's deny was removed."},
	{GovEventRevocationFailed, GovCatTimeBoundAccess, GovObjSessionRevocation, "A session revocation could not be deployed."},
	{GovEventRevocationUnk, GovCatTimeBoundAccess, GovObjSessionRevocation, "A session revocation's AWS write had no answer; it is held until settle_after."},
	{GovEventRevocationDrift, GovCatTimeBoundAccess, GovObjSessionRevocation, "A session revocation's policy changed outside AuthSec (never auto-reconciled)."},
	{GovEventTimeBoundExpiring, GovCatTimeBoundAccess, GovObjDeployment, "A service or action kept until a date expires within 7 days."},
	{GovEventTimeBoundExpired, GovCatTimeBoundAccess, GovObjDeployment, "A service or action kept until a date expired; posture follows."},
	// R3 (R3, iga_gov_r3_policy.go, iga_gov_r3_runtime.go).
	{GovEventRuntimePolicyCreated, GovCatRuntimeControls, GovObjPolicy, "A runtime_controls policy was created with its first version in review."},
	{GovEventRuntimeVersionCreated, GovCatRuntimeControls, GovObjVersion, "A runtime_controls version was created in review."},
	{GovEventRuntimeVersionApproved, GovCatRuntimeControls, GovObjVersion, "A runtime_controls version was approved (governance:approve, not its author); the previous one was superseded."},
	{GovEventRuntimeVersionRejected, GovCatRuntimeControls, GovObjVersion, "A runtime_controls version was rejected."},
	{GovEventRuntimeVersionWithdrawn, GovCatRuntimeControls, GovObjPolicy, "A runtime_controls version in review was withdrawn or replaced."},
	{GovEventRuntimeSettingsUpdated, GovCatRuntimeControls, "", "Runtime settings (argument retention, redaction, decision TTL, hold timeout) changed."},
	{GovEventRoutingProofRecorded, GovCatRuntimeControls, "", "A gateway-only routing proof was recorded (asserted, not verified by AuthSec)."},
	{GovEventRoutingProofRevoked, GovCatRuntimeControls, "", "A routing proof was revoked; the gateway's controls are advisory again."},
	{GovEventAgentCorePushed, GovCatRuntimeControls, GovObjVersion, "The allow-list was pushed to an AgentCore policy engine and read back."},
	{GovEventAgentCorePushFailed, GovCatRuntimeControls, GovObjVersion, "Pushing the allow-list to an AgentCore policy engine failed."},
	{GovEventBrokerRoleBound, GovCatRuntimeControls, "", "A role was opted in to brokered AWS sessions."},
	{GovEventBrokerRoleDisabled, GovCatRuntimeControls, "", "A role was opted out of brokered AWS sessions."},
	{GovEventBrokerRoleTrustChecked, GovCatRuntimeControls, "", "A broker role's trust policy was read and classified for the first time (exclusive, non_exclusive, requirements_unmet or unverified)."},
	{GovEventBrokerRoleTrustDrift, GovCatRuntimeControls, "", "A broker role's trust policy changed state or document since its last check (flag only; a dedicated binding is suspended separately, broker_role.suspended)."},
	{GovEventBrokerRoleSuspended, GovCatRuntimeControls, "", "A dedicated broker role's trust was read no longer exclusive: new brokered sessions are refused until it verifies again; live sessions are listed, never revoked."},
	{GovEventBrokerRoleRestored, GovCatRuntimeControls, "", "A suspended dedicated broker role's trust was verified exclusive again: new brokered sessions are allowed."},
	{GovEventBrokerRoleConverted, GovCatRuntimeControls, "", "An administrator confirmed replacing a legacy or shared broker binding with a dedicated one (trust verified exclusive); the old binding is kept disabled."},
	{GovEventBrokerSessionRefused, GovCatRuntimeControls, "", "A brokered session was refused because its dedicated broker role is suspended (the decision was not spent)."},
	{GovEventRuntimeDecided, GovCatRuntimeControls, GovObjVersion, "AuthSec decided an agent's tool call (allow, deny or hold), bound to its arguments digest, version and expiry."},
	{GovEventRuntimeRedeemed, GovCatRuntimeControls, GovObjVersion, "An allow was redeemed (spent once) by the executing point."},
	{GovEventRuntimeOutcome, GovCatRuntimeControls, GovObjVersion, "The agent reported the tool / AWS outcome (agent-reported, apart from AuthSec's decision); budgets settled."},
	{GovEventRuntimeHoldOpened, GovCatRuntimeControls, GovObjVersion, "A designated tool call is held for human approval."},
	{GovEventRuntimeHoldApproved, GovCatRuntimeControls, GovObjVersion, "A held call was approved (governance:approve, not the initiating human)."},
	{GovEventRuntimeHoldRejected, GovCatRuntimeControls, GovObjVersion, "A held call was rejected."},
	{GovEventRuntimeHoldExpired, GovCatRuntimeControls, GovObjVersion, "A hold (or its approval) timed out."},
	{GovEventRuntimeHoldResumed, GovCatRuntimeControls, GovObjVersion, "An approved hold was resumed: exactly one decision was issued for it."},
	{GovEventRuntimeBudgetSwept, GovCatRuntimeControls, "", "Reservations of unredeemed or unreported allows were released or settled."},
	{GovEventRuntimeArgsPruned, GovCatRuntimeControls, "", "Retained (redacted) arguments past the retention period were deleted."},
	{GovEventBrokerSessionRequested, GovCatRuntimeControls, GovObjVersion, "A brokered AWS session was requested for an allow (the allow was spent)."},
	{GovEventBrokerSessionIssued, GovCatRuntimeControls, GovObjVersion, "sts:AssumeRole issued a brokered session (credentials returned once, never stored)."},
	{GovEventBrokerSessionFailed, GovCatRuntimeControls, GovObjVersion, "A brokered session could not be issued."},
	// Agent runtime alerts (agent_runtime_alerts.go).
	{GovEventAgentAlertOpened, GovCatAgentAlert, GovObjAgentAlert, "A detection opened an alert on an AI workload or agent (detection, severity, identity)."},
	{GovEventAgentAlertAcknowledged, GovCatAgentAlert, GovObjAgentAlert, "A workspace member acknowledged an alert (actor and reason kept per transition)."},
	{GovEventAgentAlertResolved, GovCatAgentAlert, GovObjAgentAlert, "An alert was resolved by a workspace member with an outcome code, by the system when its case closed itself (not_recorded), or by retention (with the reason given)."},
	{GovEventAgentAlertReopened, GovCatAgentAlert, GovObjAgentAlert, "A resolved alert was reopened by a workspace member, with a reason."},
	// Versioned detection rules (agent_runtime_alert_rules.go): before and after.
	{GovEventAgentAlertRulesApplied, GovCatAgentAlert, GovObjAgentAlertRule, "A detection rule change that only tightens was applied at once."},
	{GovEventAgentAlertRulesProposed, GovCatAgentAlert, GovObjAgentAlertRule, "A loosening detection rule change was proposed; it waits for a second person (tier 3)."},
	{GovEventAgentAlertRulesApproved, GovCatAgentAlert, GovObjAgentAlertRule, "A second person holding governance:approve approved a detection rule change."},
	{GovEventAgentAlertRulesRejected, GovCatAgentAlert, GovObjAgentAlertRule, "A proposed detection rule change was rejected or withdrawn."},
	{GovEventAgentAlertRulesBreakGlass, GovCatAgentAlert, GovObjAgentAlertRule, "The workspace's only approver applied a loosening rule change alone (break-glass); a review is due within 24 hours."},
	{GovEventAgentAlertRulesSuperseded, GovCatAgentAlert, GovObjAgentAlertRule, "A proposed rule change was superseded by a newer active version."},
	// Alert suppressions (agent_runtime_alert_suppression.go).
	{GovEventAgentAlertSuppressionRequested, GovCatAgentAlert, GovObjAgentAlertSuppression, "A suppression (or its renewal) was requested; it waits for a second person (tier 3)."},
	{GovEventAgentAlertSuppressionApproved, GovCatAgentAlert, GovObjAgentAlertSuppression, "A second person holding governance:approve brought a suppression into force."},
	{GovEventAgentAlertSuppressionRejected, GovCatAgentAlert, GovObjAgentAlertSuppression, "A suppression request was rejected or withdrawn."},
	{GovEventAgentAlertSuppressionBreakGlass, GovCatAgentAlert, GovObjAgentAlertSuppression, "The workspace's only approver brought a suppression into force alone (break-glass); a review is due within 24 hours."},
	{GovEventAgentAlertSuppressionEnded, GovCatAgentAlert, GovObjAgentAlertSuppression, "A suppression in force was ended early or replaced by its renewal."},
	{GovEventAgentAlertSuppressionExpired, GovCatAgentAlert, GovObjAgentAlertSuppression, "A suppression reached its end."},
	// Declared automation identities (agent_automation_identity.go, L2).
	{GovEventAgentAutomationRequested, GovCatAgentAlert, GovObjAgentAutomation, "An automation identity declaration was requested; it waits for a second person (tier 3, no break-glass)."},
	{GovEventAgentAutomationDeclared, GovCatAgentAlert, GovObjAgentAutomation, "A second person brought an automation identity declaration into force."},
	{GovEventAgentAutomationEnded, GovCatAgentAlert, GovObjAgentAutomation, "An automation identity declaration was ended."},
	// Declared policies (agent_declared_policy.go).
	{GovEventAgentDeclaredPolicyRequested, GovCatAgentAlert, GovObjAgentDeclaredPolicy, "A change that loosens an identity's declared policy was requested; it waits for a second person (tier 3, no break-glass)."},
	{GovEventAgentDeclaredPolicySet, GovCatAgentAlert, GovObjAgentDeclaredPolicy, "An identity's declared policy came into force; approved_by names the second person when it allows more than the one before."},
	{GovEventAgentDeclaredPolicyEnded, GovCatAgentAlert, GovObjAgentDeclaredPolicy, "An identity's declared policy was ended by a second person's approval."},
	{GovEventAgentAlertSIEMDelivered, GovCatAgentAlert, GovObjAgentAlert, "An alert was delivered to a SIEM endpoint."},
	{GovEventAgentAlertSIEMFailed, GovCatAgentAlert, GovObjAgentAlert, "An alert's delivery to a SIEM endpoint failed for good (the error carries no URL)."},
	// Workspace R-INDICATOR entries (agent_indicator_entries.go, N1).
	{GovEventAgentIndicatorAdded, GovCatAgentAlert, GovObjAgentIndicator, "A workspace member added an R-INDICATOR entry (an IP, CIDR or user-agent pattern) with its source and expiry."},
	{GovEventAgentIndicatorExpireRequested, GovCatAgentAlert, GovObjAgentIndicator, "An early end of an indicator entry was requested; it waits for a second person (tier 3)."},
	{GovEventAgentIndicatorExpired, GovCatAgentAlert, GovObjAgentIndicator, "An indicator entry was ended early (approved by a second person, or break-glass)."},
	// An analyst's correction of an identity's AI label (agent_label_override.go).
	{GovEventAILabelOverrideSet, GovCatAgentAlert, GovObjIdentityAccount, "An identity's AI label was set by hand (ai_workload or not_ai_workload), with a reason and an optional expiry; approved_by names the second person when it loosened detection."},
	{GovEventAILabelOverrideClear, GovCatAgentAlert, GovObjIdentityAccount, "A hand-set AI label was removed: the evidence decides the label again."},
	{GovEventAILabelOverrideRequested, GovCatAgentAlert, GovObjIdentityAccount, "A label change that hides the AI-only detections was requested; it waits for a second person (tier 3, no break-glass)."},
	// Agent runtime cases (agent_runtime_cases.go).
	{GovEventAgentCaseOpened, GovCatAgentCase, GovObjAgentCase, "A case was opened: by clustering (system) or by a member from alerts, or by a split."},
	{GovEventAgentCaseAlertAdded, GovCatAgentCase, GovObjAgentCase, "An alert joined a case (clustered, moved in, or with a new case)."},
	{GovEventAgentCaseAlertRemoved, GovCatAgentCase, GovObjAgentCase, "An alert left a case for another (move or split)."},
	{GovEventAgentCaseLinked, GovCatAgentCase, GovObjAgentCase, "Two cases were linked (duplicate_of, related, split_from); logged on both."},
	{GovEventAgentCaseAssigned, GovCatAgentCase, GovObjAgentCase, "A case's assignee was set or cleared."},
	{GovEventAgentCaseNoteAdded, GovCatAgentCase, GovObjAgentCase, "A note was added to a case (the body is in the note, not the log)."},
	{GovEventAgentCaseSplit, GovCatAgentCase, GovObjAgentCase, "Alerts of a case were split into a new case."},
	{GovEventAgentCaseSeverityRaised, GovCatAgentCase, GovObjAgentCase, "A member raised a case's severity."},
	{GovEventAgentCaseClosed, GovCatAgentCase, GovObjAgentCase, "A case was closed with an outcome (true_positive, benign, false_positive, duplicate), or by the system when its integration was removed (integration_removed) or every identity in it was deleted (subject_deleted)."},
	{GovEventAgentCaseReopened, GovCatAgentCase, GovObjAgentCase, "A closed case was reopened (the previous outcome is in the entry)."},
	{GovEventAgentCaseExported, GovCatAgentCase, GovObjAgentCase, "A case was exported as a bundle (its sha256 is in the entry)."},
	{GovEventAgentCaseLinkSuggested, GovCatAgentCase, GovObjAgentCase, "A medium indicator tied an alert to a case: a suggested link, never a join, until an operator accepts it."},
	{GovEventAgentCaseSuggestionDecided, GovCatAgentCase, GovObjAgentCase, "An operator accepted (the alert joined the case) or rejected (never suggested again) a suggested link."},
	// Audit governance (audit_governance*.go).
	{GovEventAuditRetentionChanged, GovCatAuditGovernance, "", "An audit retention was set to the same or a longer period (applied at once)."},
	{GovEventAuditChangeRequested, GovCatAuditGovernance, GovObjAuditChange, "A tier-3 audit change (shorter retention, hold release, unsuspend) awaits a second person."},
	{GovEventAuditChangeApplied, GovCatAuditGovernance, GovObjAuditChange, "A second person with governance:approve approved and applied a tier-3 audit change."},
	{GovEventAuditChangeRejected, GovCatAuditGovernance, GovObjAuditChange, "A tier-3 audit change was rejected, withdrawn or expired."},
	{GovEventAuditBreakGlass, GovCatAuditGovernance, GovObjAuditChange, "A tier-3 audit change was applied alone (no other approver in the workspace); a review is due within 24 hours."},
	{GovEventAuditBreakGlassReviewed, GovCatAuditGovernance, GovObjAuditChange, "Another person reviewed a break-glass audit change."},
	{GovEventAuditLegalHoldPlaced, GovCatAuditGovernance, "", "A legal hold was placed on a window of audit events."},
	{GovEventAuditAnchored, GovCatAuditGovernance, "", "The workspace's audit hash chain head was anchored (daily)."},
	{GovEventAuditRetentionPurged, GovCatAuditGovernance, "", "The retention job removed expired audit events (per record class, sparing legal holds); the chain records the gap."},
	{GovEventAuditWriteFailed, GovCatAuditGovernance, "", "An audit event could not be written on the request path; it is kept in audit_write_failure for replay."},
	{GovEventOperatorOutOfPattern, GovCatAuditGovernance, GovObjOperator, "An operator's hourly writes, elevated writes or exports exceeded max(10, 3 x their 14-day p95)."},
	{GovEventOperatorSuspended, GovCatAuditGovernance, GovObjOperator, "An operator was suspended in the workspace (governance:emergency)."},
	{GovEventOperatorUnsuspended, GovCatAuditGovernance, GovObjOperator, "An operator's suspension was lifted by a second person (or by break-glass)."},
}

func init() { GovEventVocabulary = append(GovEventVocabulary, agentLifecycleVocabulary...) }

// Object kinds the events API filters on.
const (
	GovObjPolicy             = "policy"
	GovObjVersion            = "version"
	GovObjDeployment         = "deployment"
	GovObjFinding            = "finding"
	GovObjReview             = "review"
	GovObjOwner              = "owner"
	GovObjOwnerRule          = "owner_rule"
	GovObjFindingRule        = "finding_rule"
	GovObjBinding            = "enforcement_binding"
	GovObjConnector          = "connector"
	GovObjEvidenceBundle     = "evidence_bundle"
	GovObjNotification       = "notification"
	GovObjWorkload           = "workload"
	GovObjIdentityAccount    = "identity_account"
	GovObjWorkloadOrIdentity = "workload|identity_account"
	// R2 objects (payload keys).
	GovObjTempGrant         = "temporary_grant"
	GovObjSessionRevocation = "session_revocation"
	// Agent runtime alerts (payload key alert_id).
	GovObjAgentAlert = "agent_alert"
	// Detection rule versions (payload key rule_version_id) and alert
	// suppressions (payload key suppression_id).
	GovObjAgentAlertRule        = "agent_alert_rule_version"
	GovObjAgentAlertSuppression = "agent_alert_suppression"
	// Declared automation identities (payload key automation_id).
	GovObjAgentAutomation = "agent_automation_identity"
	// Declared policies (payload key policy_id).
	GovObjAgentDeclaredPolicy = "agent_declared_policy"
	// Agent runtime cases (payload key case_id).
	GovObjAgentCase = "agent_case"
	// Audit governance (payload keys change_id, operator_id).
	GovObjAuditChange = "audit_change"
	GovObjOperator    = "operator"
	// Workspace indicator entries (payload key indicator_id).
	GovObjAgentIndicator = "agent_indicator_entry"
)

// govEventObjectFilters maps an object_kind to how an event names it: a
// column of iga_gov_event, or a payload key.
var govEventObjectFilters = map[string]struct{ column, payloadKey string }{
	GovObjPolicy:                {column: "policy_id"},
	GovObjVersion:               {column: "version_id"},
	GovObjDeployment:            {column: "deployment_id"},
	GovObjFinding:               {column: "finding_id"},
	GovObjReview:                {payloadKey: "review_id"},
	GovObjOwner:                 {payloadKey: "owner_id"},
	GovObjOwnerRule:             {payloadKey: "rule_id"},
	GovObjFindingRule:           {payloadKey: "finding_rule_id"},
	GovObjBinding:               {payloadKey: "binding_id"},
	GovObjConnector:             {payloadKey: "connector_id"},
	GovObjEvidenceBundle:        {payloadKey: "bundle_id"},
	GovObjNotification:          {payloadKey: "notification_id"},
	GovObjWorkload:              {payloadKey: "object_id"},
	GovObjIdentityAccount:       {payloadKey: "object_id"},
	GovObjTempGrant:             {payloadKey: "grant_id"},
	GovObjSessionRevocation:     {payloadKey: "revocation_id"},
	GovObjAgentAlert:            {payloadKey: "alert_id"},
	GovObjAgentAlertRule:        {payloadKey: "rule_version_id"},
	GovObjAgentAlertSuppression: {payloadKey: "suppression_id"},
	GovObjAgentAutomation:       {payloadKey: "automation_id"},
	GovObjAgentCase:             {payloadKey: "case_id"},
	GovObjAuditChange:           {payloadKey: "change_id"},
	GovObjOperator:              {payloadKey: "operator_id"},
	GovObjAgent:                 {payloadKey: "agent_id"},
	GovObjAgentIndicator:        {payloadKey: "indicator_id"},
}

// GovEventObjectKinds lists the object kinds the events API accepts.
func GovEventObjectKinds() []string {
	out := make([]string, 0, len(govEventObjectFilters))
	for k := range govEventObjectFilters {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// GovEventVocabularyServed is the vocabulary GET /events/kinds serves.
func GovEventVocabularyServed() []GovEventKind {
	return GovEventVocabulary
}

// GovEventCategory is the Logs category of an event name ("" when the name
// is not in the vocabulary).
func GovEventCategory(name string) string {
	for _, k := range GovEventVocabulary {
		if k.Name == name {
			return k.Category
		}
	}
	return ""
}

// GovEventCategoryView is one Logs kind-filter entry.
type GovEventCategoryView struct {
	Category string   `json:"category"`
	Recorded bool     `json:"recorded"`
	Events   []string `json:"events"`
	// Reason says why an unrecorded category has no events (§9.6 "Not
	// recorded yet").
	Reason string `json:"reason,omitempty"`
}

var govUnrecordedCategories = []string{GovCatProposal, GovCatApproval, GovCatAcceptance, GovCatRevalidation,
	GovCatRollout, GovCatVerification, GovCatDrift, GovCatUndo, GovCatControlRemoval}

// GovEventCategories is the Logs kind filter: every recorded category with
// its event names, then the categories with no writer in this build.
func GovEventCategories() []GovEventCategoryView {
	idx := map[string]int{}
	var out []GovEventCategoryView
	for _, k := range GovEventVocabulary {
		i, ok := idx[k.Category]
		if !ok {
			i = len(out)
			idx[k.Category] = i
			out = append(out, GovEventCategoryView{Category: k.Category, Recorded: true})
		}
		out[i].Events = append(out[i].Events, k.Name)
	}
	for _, c := range govUnrecordedCategories {
		if _, ok := idx[c]; ok {
			continue
		}
		out = append(out, GovEventCategoryView{Category: c, Recorded: false, Events: []string{},
			Reason: "Not recorded yet: the feature that writes these events is not in this build."})
	}
	return out
}

// govEventRefs are the event's object columns.
type govEventRefs struct {
	PolicyID, VersionID, DeploymentID, FindingID *uuid.UUID
}

// appendGovEvent appends one event in tx (the mutation's transaction).
func appendGovEvent(tx *gorm.DB, ws uuid.UUID, name, actorKind, actorID string, refs govEventRefs, payload map[string]any) error {
	if payload == nil {
		payload = map[string]any{}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return repositories.NewIGAGovEventRepository(tx).AppendTx(tx, &models.IGAGovEvent{
		WorkspaceID: ws, Event: name, ActorKind: actorKind, ActorID: actorID,
		PolicyID: refs.PolicyID, VersionID: refs.VersionID, DeploymentID: refs.DeploymentID, FindingID: refs.FindingID,
		Payload: raw,
	})
}

// RedactGovEventPayload is the read-side redaction of the events API and
// its export (§7.8 "redacted payloads"): models.RedactGovEventPayload, the
// SAME function the model applies before every insert (review fix R1a P2),
// so rows written before that fix are redacted on the way out too. An
// unparseable payload is returned as {"unreadable": true}.
func RedactGovEventPayload(payload json.RawMessage) json.RawMessage {
	return models.RedactGovEventPayload(payload)
}
