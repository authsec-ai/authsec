package services

import (
	"context"
	"log"
	"os"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

/* aws_onboarding_reconcile.go: the unified onboarding's reconcile job
   (DESIGN §6, contract §A.4). Every minute while a request is open and hourly
   for a week after it settled, it reads the root stack and its child stacks
   through the discovery role (DescribeStacks, DescribeStackResources), and
   decides the final ready | partially_ready | action_required from P1's
   readiness and the registrations -- never from what was selected. Draft and
   awaiting requests expire after 24 h (pending secret hash cleared,
   ExternalIds destroyed). Durable: it resumes from the database after a
   restart. Kill switch AUTHSEC_DISABLE_AWS_ONBOARDING_RECONCILE=true (a worker
   switch). */

// AWSOnboardingReconcileDisabledEnv turns the worker off on a replica.
const AWSOnboardingReconcileDisabledEnv = "AUTHSEC_DISABLE_AWS_ONBOARDING_RECONCILE"

// awsReqSettleGrace: after the root stack completed, capabilities still being
// provisioned are given this long before the request settles.
const awsReqSettleGrace = 15 * time.Minute

// liveOnboardingStackReader reads the root stack with the discovery role.
type liveOnboardingStackReader struct{ onboarding *AWSOnboardingService }

func (l *liveOnboardingStackReader) RootStack(ctx context.Context, ws, connectorID uuid.UUID, region, stackID string) (awsdiscovery.StackStatus, []awsdiscovery.StackResource, error) {
	cfg, _, err := l.onboarding.ConfigForConnector(ctx, ws, connectorID, region)
	if err != nil {
		return awsdiscovery.StackStatus{}, nil, err
	}
	st, err := awsdiscovery.DescribeStackByID(ctx, cfg, region, stackID)
	if err != nil || st.State == awsdiscovery.StackNotFound {
		return st, nil, err
	}
	res, err := awsdiscovery.DescribeStackResources(ctx, cfg, region, stackID)
	return st, res, err
}

// RunAWSOnboardingReconcileWorker runs the reconcile until ctx ends.
func RunAWSOnboardingReconcileWorker(ctx context.Context, s *AWSOnboardingRequestService) {
	if os.Getenv(AWSOnboardingReconcileDisabledEnv) == "true" {
		log.Printf("[aws-req] reconcile worker not started: %s=true", AWSOnboardingReconcileDisabledEnv)
		return
	}
	if s == nil {
		return
	}
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// TENANT-EXEMPT: not a statement here: the schema check reads the Postgres catalog only.
			if ok, _ := AWSUnifiedOnboardingSchema(s.db); !ok {
				continue
			}
			n, err := s.ReconcileDue(ctx, 50)
			if err != nil {
				log.Printf("[aws-req] reconcile: %v", err)
			} else if n > 0 {
				log.Printf("[aws-req] reconcile: %d requests", n)
			}
		}
	}
}

// ReconcileDue reconciles up to limit requests whose time has come.
func (s *AWSOnboardingRequestService) ReconcileDue(ctx context.Context, limit int) (int, error) {
	var due []struct {
		WorkspaceID uuid.UUID
		ID          uuid.UUID
	}
	// TENANT-EXEMPT: the reconcile queue spans workspaces (ids only); each request is then reconciled in its own workspace transaction.
	if err := s.db.WithContext(ctx).Table("aws_onboarding_request").Select("workspace_id, id").
		Where("next_reconcile_at IS NOT NULL AND next_reconcile_at <= ?", s.now().UTC()).
		Order("next_reconcile_at").Limit(limit).Scan(&due).Error; err != nil {
		return 0, err
	}
	for _, d := range due {
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		if err := s.Reconcile(rctx, d.WorkspaceID, d.ID); err != nil {
			log.Printf("[aws-req] reconcile request %s: %v", d.ID, err)
		}
		cancel()
	}
	return len(due), nil
}

// Reconcile settles one request from the database and AWS (the job; tests
// call it directly).
func (s *AWSOnboardingRequestService) Reconcile(ctx context.Context, ws, id uuid.UUID) error {
	r, err := s.load(ctx, ws, id)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	switch {
	case r.Status == AWSReqDraft || r.Status == AWSReqAwaiting:
		if r.ExpiresAt != nil && now.After(*r.ExpiresAt) {
			upd, err := s.mutate(ctx, ws, id, func(cur *awsOnbRequest) error {
				if (cur.Status == AWSReqDraft || cur.Status == AWSReqAwaiting) && cur.ExpiresAt != nil && now.After(*cur.ExpiresAt) {
					s.expire(cur)
				}
				return nil
			})
			if err == nil && upd.Status == AWSReqExpired {
				s.destroySecretsOnce(ctx, upd)
			}
			return err
		}
		return s.reschedule(ctx, r, r.ExpiresAt)
	case awsReqDead(r.Status):
		return s.reschedule(ctx, r, nil)
	case r.ConnectorID == nil:
		// deploying / verifying_account: the discovery callback decides.
		next := now.Add(awsReqOpenEvery)
		return s.reschedule(ctx, r, &next)
	}

	// The account is connected: read the stacks, then the capabilities.
	var (
		root     *awsdiscovery.StackStatus
		children []awsdiscovery.StackResource
		readErr  error
	)
	if s.stacks != nil && r.RootStackID != nil {
		st, res, err := s.stacks.RootStack(ctx, ws, *r.ConnectorID, r.DeploymentRegion, *r.RootStackID)
		if err != nil {
			readErr = err
		} else {
			root, children = &st, res
		}
	}
	stacksDone := root != nil && root.State == awsdiscovery.StackFound
	if stacksDone && r.StackCompletedAt == nil {
		// TENANT-EXEMPT: not a statement here: the provenance refresh opens its own workspace transactions.
		RefreshAWSManagedResourcesAfterScan(ctx, s.db, ws, *r.ConnectorID)
	}
	rolledBack := root != nil && !awsReqSettled(r.Status) &&
		(root.State == awsdiscovery.StackNotFound || root.State == awsdiscovery.StackFailed)

	ev := s.evaluate(ctx, r, children)
	upd, err := s.mutate(ctx, ws, id, func(cur *awsOnbRequest) error {
		if awsReqDead(cur.Status) || cur.ConnectorID == nil {
			return nil
		}
		if rolledBack {
			s.fail(cur, AWSReqCodeStackFailed, "The CloudFormation stack failed or was deleted ("+root.StackStatus+").")
			s.setCap(cur, CapDiscovery, CapFailed, AWSReqCodeStackFailed, "start_again", "The stack failed: "+root.StackStatus, nil)
			return nil
		}
		for _, c := range ev {
			s.setCap(cur, c.name, c.status, c.reason, c.action, c.message, c.mod)
		}
		t := s.now().UTC()
		cur.LastReconciledAt = &t
		if stacksDone && cur.StackCompletedAt == nil {
			cur.StackCompletedAt = &t
			cur.Version++
		}
		if readErr != nil && awsReqSettled(cur.Status) {
			// The final state stands; the next read decides again.
			next := t.Add(awsReqSettledEvery)
			cur.NextReconcileAt = &next
			cur.Version++
			return nil
		}
		if cur.StackCompletedAt == nil {
			if cur.Status != AWSReqProvisioning {
				s.transition(cur, AWSReqProvisioning)
			}
			next := t.Add(awsReqOpenEvery)
			cur.NextReconcileAt = &next
			cur.Version++
			return nil
		}
		if cur.Status == AWSReqProvisioning {
			s.transition(cur, AWSReqVerifyingCapabilities)
		}
		final, pendingLeft := finalStatus(cur)
		switch {
		case pendingLeft && t.Sub(*cur.StackCompletedAt) < awsReqSettleGrace && !awsReqSettled(cur.Status):
			s.transition(cur, AWSReqVerifyingCapabilities)
			next := t.Add(awsReqOpenEvery)
			cur.NextReconcileAt = &next
			cur.Version++
		default:
			if cur.Status != final {
				s.transition(cur, final)
			}
			next := t.Add(awsReqSettledEvery)
			if t.Sub(cur.CreatedAt) > awsReqSettledWatch {
				cur.NextReconcileAt = nil
			} else {
				cur.NextReconcileAt = &next
			}
			cur.Version++
		}
		return nil
	})
	if err != nil {
		return err
	}
	if rolledBack && upd.Status == AWSReqFailed && upd.ConnectorID != nil && s.onboarding != nil {
		// The rollback's Delete normally removed it already; a lost Delete is
		// caught here (the removal lifecycle, never a purge).
		if err := s.onboarding.RevokeConnector(ws, *upd.ConnectorID); err == nil {
			// TENANT-EXEMPT: not a statement here: the removal opens its own workspace transaction (tenancy.InWorkspace).
			if _, err := ArchiveAWSIntegration(ctx, s.db, ws, *upd.ConnectorID, upd.CreatorUserID, s.onboarding.SecretStore()); err != nil {
				log.Printf("[aws-req] request %s: removing connector after a failed stack: %v", upd.ID, err)
			}
		}
		s.destroySecretsOnce(ctx, upd)
	}
	return nil
}

func (s *AWSOnboardingRequestService) reschedule(ctx context.Context, r *awsOnbRequest, next *time.Time) error {
	if (next == nil && r.NextReconcileAt == nil) || (next != nil && r.NextReconcileAt != nil && next.Equal(*r.NextReconcileAt)) {
		return nil
	}
	return tenancy.InWorkspace(ctx, s.db, r.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Model(&awsOnbRequest{}).Where("workspace_id = ? AND id = ?", r.WorkspaceID, r.ID).
			Update("next_reconcile_at", next).Error
	})
}

// finalStatus decides the settled state from the requested capabilities, and
// whether any is still pending or provisioning.
func finalStatus(r *awsOnbRequest) (string, bool) {
	ready, blocked, pending := true, false, false
	for _, st := range r.capStates() {
		if st == nil || !st.Requested {
			continue
		}
		switch st.Status {
		case CapReady:
		case CapActionRequired, CapFailed:
			blocked, ready = true, false
		case CapPending, CapProvisioning:
			pending, ready = true, false
		default:
			ready = false
		}
	}
	switch {
	case blocked:
		return AWSReqActionRequired, pending
	case ready:
		return AWSReqReady, false
	default:
		return AWSReqPartiallyReady, pending
	}
}

// capEval is one capability's decided state.
type capEval struct {
	name, status, reason, action, message string
	mod                                   func(st *AWSReqCapState)
}

// evaluate decides every requested capability from evidence: the connector,
// P1's readiness (trails, rule, destination, delivery, GuardDuty), the child
// stacks and the bindings.
func (s *AWSOnboardingRequestService) evaluate(ctx context.Context, r *awsOnbRequest, children []awsdiscovery.StackResource) []capEval {
	caps := r.caps()
	var out []capEval
	childFailed := map[string]string{}
	for _, c := range children {
		if c.Type == "AWS::CloudFormation::Stack" && awsdiscovery.StackStateFor(c.Status) == awsdiscovery.StackFailed {
			childFailed[c.LogicalID] = c.Status
		}
	}

	// Discovery: the connector itself.
	var conn models.CloudConnector
	connErr := tenancy.InWorkspaceRead(ctx, s.db, r.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Where("workspace_id = ? AND id = ?", r.WorkspaceID, *r.ConnectorID).Take(&conn).Error
	})
	switch {
	case connErr != nil:
		out = append(out, capEval{name: CapDiscovery, status: CapUnable, reason: RRReadFailed, action: RARetry, message: "The connector could not be read."})
	case conn.Status == models.CloudConnectorActive:
		out = append(out, capEval{name: CapDiscovery, status: CapReady, message: "The discovery role is verified."})
	default:
		out = append(out, capEval{name: CapDiscovery, status: CapActionRequired, reason: "role_not_verified", action: RACheckDiscoveryRole,
			message: "AuthSec can no longer use the discovery role."})
	}

	if caps.LiveMonitoring {
		out = append(out, s.evaluateMonitoring(ctx, r, childFailed)...)
	}
	if caps.Enforcement {
		out = append(out, s.evaluateEnforcement(ctx, r, childFailed))
	}
	if caps.Remediation {
		out = append(out, s.evaluateRemediation(ctx, r, childFailed))
	}
	return out
}

// evaluateMonitoring maps P1's readiness onto live_monitoring, cloudtrail
// and guardduty.
func (s *AWSOnboardingRequestService) evaluateMonitoring(ctx context.Context, r *awsOnbRequest, childFailed map[string]string) []capEval {
	if st, ok := childFailed["Monitoring"]; ok {
		return []capEval{{name: CapLiveMonitoring, status: CapFailed, reason: RRStackFailed, action: RAUpdateEventStack,
			message: "The monitoring stack failed (" + st + ")."}}
	}
	// TENANT-EXEMPT: not a statement here: the ingest service reads in its own workspace transactions.
	ing := NewAgentRuntimeIngestService(s.db)
	if ok, _ := ing.Available(); !ok {
		return []capEval{{name: CapLiveMonitoring, status: CapUnable, reason: "delivery_state_unavailable", message: "The delivery state is not available."}}
	}
	view, err := ing.Get(ctx, r.WorkspaceID, *r.ConnectorID)
	if err != nil {
		return []capEval{{name: CapLiveMonitoring, status: CapUnable, reason: RRReadFailed, action: RARetry, message: "The event stream could not be read."}}
	}
	delivery, err := ing.Delivery(ctx, r.WorkspaceID, *r.ConnectorID)
	if err != nil {
		return []capEval{{name: CapLiveMonitoring, status: CapUnable, reason: RRReadFailed, action: RARetry, message: "The delivery state could not be read."}}
	}
	setup, readiness, _, err := ing.SetupAndReadiness(ctx, r.WorkspaceID, *r.ConnectorID, view, delivery, false)
	if err != nil {
		return []capEval{{name: CapLiveMonitoring, status: CapUnable, reason: RRReadFailed, action: RARetry, message: "The readiness could not be read."}}
	}
	var out []capEval

	// live_monitoring: the first monitoring stage not done.
	mon := capEval{name: CapLiveMonitoring, status: CapReady, message: "Live activity is delivered to AuthSec."}
stages:
	for _, st := range setup.Stages {
		switch st.Stage {
		case SetupStageStackLaunched, SetupStageTrailLogging, SetupStageRuleReady, SetupStageDestinationReady,
			SetupStageDeliveryHealthy, SetupStageEventsReceived:
		default:
			continue
		}
		if st.State == SetupDone {
			continue
		}
		reason, action := derefStr(st.ReasonCode), derefStr(st.Action)
		msg := derefStr(st.Reason)
		switch {
		case st.Stage == SetupStageEventsReceived && reason == RRAwaitingFirstEvent:
			mon = capEval{name: CapLiveMonitoring, status: CapReady, reason: reason, action: action,
				message: "Everything is verified; waiting for the first event."}
		case st.State == SetupFailed || st.State == SetupSilent:
			mon = capEval{name: CapLiveMonitoring, status: CapActionRequired, reason: reason, action: action, message: msg}
		case st.State == SetupUnknown:
			mon = capEval{name: CapLiveMonitoring, status: CapUnable, reason: reason, action: action, message: msg}
		case st.State == SetupBlocked:
			continue // the earlier stage is the one to report
		default:
			mon = capEval{name: CapLiveMonitoring, status: CapProvisioning, reason: reason, action: action, message: msg}
		}
		break stages
	}
	out = append(out, mon)

	// cloudtrail: P1's component (the decision stays as answered).
	ct := readiness.Components.CloudTrail
	out = append(out, capEval{name: CapCloudTrail, status: compToCap(ct.Status), reason: derefStr(ct.ReasonCode),
		action: derefStr(ct.Action), message: "CloudTrail " + ct.Status, mod: keepDecision})

	if r.caps().GuardDuty.Forward {
		out = append(out, guardDutyEval(r, readiness.GuardDuty))
	}
	return out
}

// keepDecision leaves the discovery answer's decision as it was.
func keepDecision(*AWSReqCapState) {}

func compToCap(status string) string {
	switch status {
	case CompReady:
		return CapReady
	case CompActionRequired:
		return CapActionRequired
	case CompUnable:
		return CapUnable
	case CompNotSelected:
		return CapActionRequired
	}
	return CapProvisioning
}

// guardDutyEval maps P1's GuardDuty state for the deployment region; other
// regions without GuardDuty are action_required in v1 (only the deployment
// region is enabled by the stack).
func guardDutyEval(r *awsOnbRequest, gd GuardDutyReadiness) capEval {
	var dep *GuardDutyRegion
	var others []string
	for i := range gd.Regions {
		g := &gd.Regions[i]
		if g.Region == r.DeploymentRegion {
			dep = g
		} else if g.State == GDNotEnabledInAWS {
			others = append(others, g.Region)
		}
	}
	state := gd.State
	reason, action := derefStr(gd.ReasonCode), derefStr(gd.Action)
	if dep != nil {
		state, reason, action = dep.State, derefStr(dep.ReasonCode), derefStr(dep.Action)
	}
	st := state
	ev := capEval{name: CapGuardDuty, reason: reason, action: action, message: "GuardDuty " + state,
		mod: func(c *AWSReqCapState) { c.GuardDutyState = &st }}
	switch state {
	case GDFindingsReceived, GDNoFindingsYet, GDForwardingConfigured:
		ev.status = CapReady
		if len(others) > 0 {
			o := sortedStrings(others)
			ev.status, ev.reason, ev.action = CapActionRequired, "other_regions_not_enabled", RAEnableGuardDuty
			ev.message = "GuardDuty is not enabled in some selected regions."
			ev.mod = func(c *AWSReqCapState) { c.GuardDutyState = &st; c.Regions = o }
		}
	case GDUnableToVerify:
		ev.status = CapUnable
	case GDNotSelected:
		ev.status, ev.reason, ev.action = CapActionRequired, "forwarding_missing", RAForwardGuardDuty
	default:
		ev.status = CapActionRequired
	}
	return ev
}

func (s *AWSOnboardingRequestService) evaluateEnforcement(ctx context.Context, r *awsOnbRequest, childFailed map[string]string) capEval {
	if st, ok := childFailed["Enforcement"]; ok {
		return capEval{name: CapEnforcement, status: CapFailed, reason: RRStackFailed, action: "check_enforcement_stack",
			message: "The enforcement stack failed (" + st + ")."}
	}
	if r.EnforcementBindingID == nil {
		return capEval{name: CapEnforcement, status: CapProvisioning}
	}
	var rows []models.CloudEnforcementBinding
	_ = tenancy.InWorkspaceRead(ctx, s.db, r.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Where("workspace_id = ? AND id = ?", r.WorkspaceID, *r.EnforcementBindingID).Limit(1).Find(&rows).Error
	})
	if len(rows) == 0 {
		return capEval{name: CapEnforcement, status: CapProvisioning, message: "Waiting for the enforcement stack to report back."}
	}
	switch b := rows[0]; b.State {
	case models.EnforcementBindingVerified:
		return capEval{name: CapEnforcement, status: CapReady, message: "Enforcement is bound and its self-test passed."}
	case models.EnforcementBindingPartial:
		return capEval{name: CapEnforcement, status: CapActionRequired, reason: "self_test_partial", action: "check_enforcement_stack",
			message: "The enforcement self-test passed only partly."}
	case models.EnforcementBindingError:
		return capEval{name: CapEnforcement, status: CapActionRequired, reason: "binding_failed", action: "check_enforcement_stack", message: b.LastError}
	case models.EnforcementBindingRevoked:
		return capEval{name: CapEnforcement, status: CapActionRequired, reason: "binding_revoked", action: "check_enforcement_stack"}
	default:
		return capEval{name: CapEnforcement, status: CapProvisioning, message: "The enforcement role is being verified."}
	}
}

func (s *AWSOnboardingRequestService) evaluateRemediation(ctx context.Context, r *awsOnbRequest, childFailed map[string]string) capEval {
	if st, ok := childFailed["Remediation"]; ok {
		return capEval{name: CapRemediation, status: CapFailed, reason: RRStackFailed, action: "check_remediation_stack",
			message: "The remediation stack failed (" + st + ")."}
	}
	if r.RemediationBindingID == nil {
		return capEval{name: CapRemediation, status: CapProvisioning}
	}
	var rows []RemediationBinding
	_ = tenancy.InWorkspaceRead(ctx, s.db, r.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT `+remediationBindingCols+` FROM cloud_remediation_binding WHERE workspace_id = ? AND id = ?`,
			r.WorkspaceID, *r.RemediationBindingID).Scan(&rows).Error
	})
	if len(rows) == 0 {
		return capEval{name: CapRemediation, status: CapProvisioning, message: "Waiting for the remediation stack to report back."}
	}
	switch b := rows[0]; b.State {
	case RemediationBindingVerified:
		return capEval{name: CapRemediation, status: CapReady, message: "The remediation role is verified."}
	case RemediationBindingError:
		return capEval{name: CapRemediation, status: CapActionRequired, reason: "assume_denied", action: "check_remediation_stack", message: b.LastError}
	case RemediationBindingRevoked:
		return capEval{name: CapRemediation, status: CapActionRequired, reason: "binding_revoked", action: "check_remediation_stack"}
	default:
		return capEval{name: CapRemediation, status: CapProvisioning}
	}
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
