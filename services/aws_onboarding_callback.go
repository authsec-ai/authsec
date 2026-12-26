package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

/* aws_onboarding_callback.go: the unified onboarding's CloudFormation
   registrations (wt/CONTRACT-aws-unified.md Part B).

   Trust model: the discovery Quick Create's. The callback topics accept
   publishes from any AWS account, so nothing a message carries is proof: a
   request is found by its RequestId (or the ExternalId's keyed hash), the
   ExternalId must equal what the request issued (constant time) and verify
   under the request's workspace (HMAC), and the account is proven by AWS
   (AssumeRole + GetCallerIdentity in Onboard) before anything is connected.
   Every later registration must name the request's verified account and
   connector. Each answer is stored on the request before it is sent and
   replayed on a duplicate delivery. The callback carries no workspace, so the
   request is read across workspaces by its id or hash (TENANT-EXEMPT) and
   every write then runs under row-level security for the request's own
   workspace. */

// awsReqReasons is what a customer reads in the stack events on FAILED.
var awsReqReasons = map[string]string{
	AWSReqCodeExpired:                 "This AuthSec setup request expired. Start again in AuthSec.",
	AWSReqCodeCancelled:               "This AuthSec setup request was cancelled. Start again in AuthSec.",
	AWSReqCodeFailed:                  "This AuthSec setup request already failed. Start again in AuthSec.",
	AWSOnbCodeUnknownLink:             "This AuthSec launch link is not valid, or the values AuthSec filled in were changed. Start again in AuthSec.",
	AWSOnbCodeWrongWorkspace:          "This AuthSec launch link is not valid. Start again in AuthSec.",
	AWSOnbCodeRegionMismatch:          "The stack was created in a different AWS Region than AuthSec expected. Start again in AuthSec without switching Regions.",
	AWSOnbCodeAccountMismatch:         "The stack, its roles and the account AuthSec verified are not the same AWS account.",
	AWSOnbCodeInvalidRequest:          "The stack sent AuthSec an invalid value. Start again in AuthSec.",
	AWSOnbCodeLinkUsed:                "This AuthSec launch link was already used for another stack or account. Start again in AuthSec.",
	AWSOnbCodeTooManyAttempts:         "Too many attempts for this AuthSec launch link. Start again in AuthSec.",
	AWSOnbCodeAssumeDenied:            "AuthSec could not assume the role. Check the trust policy and ExternalId were not changed.",
	AWSOnbCodeAuthSecUnavailable:      "AuthSec could not complete setup. Try again later.",
	AWSOnbCodeAccountAlreadyConnected: "This AWS account is already connected to your AuthSec workspace. Use Complete setup on its integration instead.",
	AWSOnbCodeOldStacksPresent:        "AuthSec stacks from an earlier connection are still in this account. Delete them (AuthSec lists them) and start again.",
}

func awsReqReason(code string, r *awsOnbRequest) string {
	msg := awsReqReasons[code]
	if msg == "" {
		msg = awsReqReasons[AWSOnbCodeAuthSecUnavailable]
	}
	if r != nil {
		msg += " AuthSec ref: " + r.ref()
	}
	return msg
}

type reqLog struct {
	stage, kind, request, ref, stack, cfnRequest, account, region, ext string
}

func (l reqLog) emit(outcome, code, msg string) {
	alert := ""
	if outcome == CallbackReject.String() || code == AWSOnbCodeAuthSecUnavailable {
		alert = "ALERT "
	}
	log.Printf("[aws-req] %sstage=%s kind=%s outcome=%s code=%s request=%s ref=%s stack=%s cfn_request=%s account=%s region=%s ext=%s msg=%q",
		alert, l.stage, l.kind, outcome, code, l.request, l.ref, l.stack, l.cfnRequest, l.account, l.region, l.ext, msg)
}

/* --------------------------------- lookups -------------------------------- */

// requestByID reads a request across workspaces by id (a callback's
// RequestId). Nil when absent.
func (s *AWSOnboardingRequestService) requestByID(ctx context.Context, id uuid.UUID) (*awsOnbRequest, error) {
	var rows []awsOnbRequest
	// TENANT-EXEMPT: a CloudFormation callback carries no workspace; the request is found by id and the ExternalId (hash + workspace HMAC) or the verified account proves it before anything is written.
	if err := s.db.WithContext(ctx).Where("id = ?", id).Limit(1).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

// requestsByHash reads the requests whose column holds hash.
func (s *AWSOnboardingRequestService) requestsByHash(ctx context.Context, column, hash string) ([]awsOnbRequest, error) {
	var rows []awsOnbRequest
	switch column {
	case "discovery_external_id_hash", "enforcement_external_id_hash", "remediation_external_id_hash":
	default:
		return nil, fmt.Errorf("unknown hash column %q", column)
	}
	// TENANT-EXEMPT: a CloudFormation callback carries no workspace; a keyed hash of the ExternalId finds the request, whose workspace the ExternalId's HMAC then proves.
	err := s.db.WithContext(ctx).Where(column+" = ?", hash).Order("created_at DESC").Limit(5).Find(&rows).Error
	return rows, err
}

// OwnsDiscovery reports whether a discovery registration belongs to a
// unified onboarding request: it names one (RequestId), or its ExternalId is
// one a request issued.
func (s *AWSOnboardingRequestService) OwnsDiscovery(ctx context.Context, props awsdiscovery.RegistrationProperties) bool {
	// TENANT-EXEMPT: not a statement: a nil check of the handle.
	if s == nil || s.db == nil {
		return false
	}
	if strings.TrimSpace(props.RequestID) != "" {
		return true
	}
	if awsdiscovery.ValidateExternalID(props.ExternalID) != nil {
		return false
	}
	// TENANT-EXEMPT: not a statement here: the schema check reads the Postgres catalog only.
	if ok, _ := AWSUnifiedOnboardingSchema(s.db); !ok {
		return false
	}
	rows, err := s.requestsByHash(ctx, "discovery_external_id_hash", AWSReqExternalIDHash(props.ExternalID))
	return err == nil && len(rows) > 0
}

// findForDiscovery finds the request a discovery registration names and
// authenticates the ExternalId against it. nil, nil: none (or not proven).
func (s *AWSOnboardingRequestService) findForDiscovery(ctx context.Context, props awsdiscovery.RegistrationProperties) (*awsOnbRequest, error) {
	if awsdiscovery.ValidateExternalID(props.ExternalID) != nil {
		return nil, nil
	}
	hash := AWSReqExternalIDHash(props.ExternalID)
	var candidates []awsOnbRequest
	if rid := strings.TrimSpace(props.RequestID); rid != "" {
		id, err := uuid.Parse(rid)
		if err != nil {
			return nil, nil
		}
		r, err := s.requestByID(ctx, id)
		if err != nil || r == nil {
			return nil, err
		}
		candidates = []awsOnbRequest{*r}
	} else {
		rows, err := s.requestsByHash(ctx, "discovery_external_id_hash", hash)
		if err != nil {
			return nil, err
		}
		candidates = rows
	}
	for i := range candidates {
		r := &candidates[i]
		if !awsReqHashEqual(hash, &r.DiscoveryExternalIDHash) {
			continue
		}
		if VerifyExternalIDBinding(r.WorkspaceID, props.ExternalID) != nil {
			continue
		}
		return r, nil
	}
	return nil, nil
}

/* ------------------------------ answer helper ----------------------------- */

// cfnAnswerer answers one CloudFormation request and logs the decision.
type cfnAnswerer struct {
	s      *AWSOnboardingRequestService
	ctx    context.Context
	req    *awsdiscovery.CFNRequest
	target *url.URL
	lg     reqLog
}

func (a cfnAnswerer) send(status, reason, physical string, data map[string]string, code, msg string) CallbackOutcome {
	resp := awsdiscovery.NewCFNResponse(a.req, status, reason, physical)
	if status == awsdiscovery.CFNStatusSuccess && len(data) > 0 {
		resp.Data = data
	}
	out, _ := deliverCFN(a.ctx, a.s.http, a.s.sleep, a.target, resp)
	a.lg.emit(out.String(), code, msg)
	return out
}

func resultKey(req *awsdiscovery.CFNRequest) string { return req.StackID + "|" + req.RequestID }

// storeResult records an answer on the request (before it is sent), within
// the attempt cap; a dead request keeps its earlier results only.
func (s *AWSOnboardingRequestService) storeResult(r *awsOnbRequest, key string, res awsReqStoredResult) {
	m := r.results()
	if len(m) >= 50 {
		return // bounded: forged repeats never grow the row
	}
	m[key] = res
	raw, _ := json.Marshal(m)
	r.CallbackResults = raw
	r.Version++
}

/* -------------------------------- discovery ------------------------------- */

// HandleDiscoveryCallback handles a request-bound discovery registration
// (contract §B.3, §B.4, §B.9).
func (s *AWSOnboardingRequestService) HandleDiscoveryCallback(ctx context.Context, env *awsdiscovery.SNSEnvelope,
	req *awsdiscovery.CFNRequest, stack awsdiscovery.StackRef, target *url.URL, lastChance bool) CallbackOutcome {
	props := req.ResourceProperties
	lg := reqLog{stage: "lookup", kind: "discovery", stack: req.StackID, cfnRequest: req.RequestID, account: stack.AccountID,
		region: stack.Region, ext: shortHash(props.ExternalID)}
	a := cfnAnswerer{s: s, ctx: ctx, req: req, target: target, lg: lg}
	unregistered := "authsec-unregistered-" + shortHash(req.StackID)
	physical := unregistered
	if req.PhysicalResourceID != "" {
		physical = req.PhysicalResourceID
	}
	deadline := env.Timestamp.Add(awsCallbackDeadline)

	r, err := s.findForDiscovery(ctx, props)
	if err != nil {
		if req.RequestType == awsdiscovery.CFNRequestDelete {
			// Never block a Delete on AuthSec's database.
			if !s.now().Before(deadline) || lastChance {
				return a.send(awsdiscovery.CFNStatusSuccess, "", physical, nil, "", "lookup failed; answered SUCCESS without changes")
			}
		}
		if !s.now().Before(deadline) || lastChance {
			return a.send(awsdiscovery.CFNStatusFailed, awsReqReason(AWSOnbCodeAuthSecUnavailable, nil), unregistered, nil,
				AWSOnbCodeAuthSecUnavailable, "final delivery: "+err.Error())
		}
		lg.emit(CallbackRetry.String(), "", "lookup: "+err.Error())
		return CallbackRetry
	}
	if r == nil {
		if req.RequestType != awsdiscovery.CFNRequestCreate {
			return a.send(awsdiscovery.CFNStatusSuccess, "", physical, awsdiscovery.SessionFlowData(), "", "no request; answered SUCCESS without changes")
		}
		return a.send(awsdiscovery.CFNStatusFailed, awsReqReason(AWSOnbCodeUnknownLink, nil), unregistered, nil,
			AWSOnbCodeUnknownLink, "no request for this RequestId and ExternalId")
	}
	a.lg.request, a.lg.ref = r.ID.String(), r.ref()
	physical = "authsec-request-" + r.ID.String()

	switch req.RequestType {
	case awsdiscovery.CFNRequestDelete:
		return s.discoveryDelete(ctx, a, r, req, physical)
	case awsdiscovery.CFNRequestUpdate:
		// An Update (a template upgrade, or its rollback) changes nothing: the
		// Data stored at Create is answered again (contract T-1).
		data := r.discoveryData()
		if len(data) == 0 || r.AccountID == nil || *r.AccountID != stack.AccountID {
			data = awsdiscovery.SessionFlowData()
		}
		return a.send(awsdiscovery.CFNStatusSuccess, "", physical, data, "", "update answered with the stored data")
	}
	return s.discoveryCreate(ctx, env, a, r, req, stack, physical, deadline, lastChance)
}

// discoveryCreate is the discovery registration's Create.
func (s *AWSOnboardingRequestService) discoveryCreate(ctx context.Context, env *awsdiscovery.SNSEnvelope, a cfnAnswerer,
	r *awsOnbRequest, req *awsdiscovery.CFNRequest, stack awsdiscovery.StackRef, physical string,
	deadline time.Time, lastChance bool) CallbackOutcome {
	props := req.ResourceProperties
	key := resultKey(req)
	a.lg.stage = "validate"

	// Duplicate delivery: the stored answer, never a second connection.
	if prev, ok := r.results()[key]; ok {
		return a.send(prev.Status, prev.Reason, physical, prev.Data, "", "replayed stored "+prev.Status)
	}

	// failRecorded answers FAILED and records it (and, when final, the
	// request's failure) on the request.
	var failDetail map[string]any
	failRecorded := func(code, msg string, final bool) CallbackOutcome {
		reason := awsReqReason(code, r)
		upd, err := s.mutate(ctx, r.WorkspaceID, r.ID, func(cur *awsOnbRequest) error {
			if _, ok := cur.results()[key]; ok {
				return nil
			}
			if !final {
				// A final failure follows the claim, which counted the attempt.
				cur.CallbackAttempts++
				cur.Version++
			}
			if cur.CallbackAttempts > awsCallbackMaxAttempts {
				return nil
			}
			s.storeResult(cur, key, awsReqStoredResult{Status: awsdiscovery.CFNStatusFailed, Reason: reason})
			if final && !awsReqDead(cur.Status) && !awsReqSettled(cur.Status) {
				s.failDetail(cur, code, msg, failDetail)
				action := "start_again"
				if code == AWSOnbCodeAccountAlreadyConnected {
					action = "complete_setup"
				}
				if code == AWSOnbCodeOldStacksPresent {
					action = "delete_old_stacks"
				}
				s.setCap(cur, CapDiscovery, CapFailed, code, action, awsReqReasons[code], nil)
			}
			return nil
		})
		if err != nil {
			log.Printf("[aws-req] request %s: recording FAILED: %v", r.ID, err)
		} else if awsReqDead(upd.Status) {
			s.destroySecretsOnce(ctx, upd)
		}
		return a.send(awsdiscovery.CFNStatusFailed, reason, physical, nil, code, msg)
	}

	// 1. One region end to end, one account, commercial.
	_, topicRegion, err := awsdiscovery.ParseTopicARN(env.TopicArn)
	if err != nil || topicRegion != stack.Region || stack.Region != r.DeploymentRegion {
		return failRecorded(AWSOnbCodeRegionMismatch, fmt.Sprintf("topic=%s stack=%s request=%s", topicRegion, stack.Region, r.DeploymentRegion), false)
	}
	partition, roleAccount, err := awsdiscovery.ParseRoleARN(props.RoleArn)
	if err != nil {
		return failRecorded(AWSOnbCodeInvalidRequest, "RoleArn: "+err.Error(), false)
	}
	if stack.Partition != awsdiscovery.PartitionAWS || partition != awsdiscovery.PartitionAWS || roleAccount != stack.AccountID ||
		(props.AccountID != "" && props.AccountID != stack.AccountID) {
		return failRecorded(AWSOnbCodeAccountMismatch, fmt.Sprintf("stack %s, role %s, AccountId %s", stack.AccountID, roleAccount, props.AccountID), false)
	}

	// 2. The request's state, under its lock: claim it for verification.
	a.lg.stage = "claim"
	var outcome string // "" claimed; else what to answer
	var stored *awsReqStoredResult
	claimed, err := s.mutate(ctx, r.WorkspaceID, r.ID, func(cur *awsOnbRequest) error {
		if prev, ok := cur.results()[key]; ok {
			outcome, stored = "replay", &prev
			return nil
		}
		now := s.now()
		switch cur.Status {
		case AWSReqDraft, AWSReqAwaiting:
			if cur.ExpiresAt != nil && now.After(*cur.ExpiresAt) {
				s.expire(cur)
				outcome = AWSReqCodeExpired
				return nil
			}
		case AWSReqDeploying:
		case AWSReqVerifyingAccount:
			if now.Sub(cur.UpdatedAt) < awsReqClaimStale {
				outcome = "busy"
				return nil
			}
		case AWSReqExpired:
			outcome = AWSReqCodeExpired
			return nil
		case AWSReqCancelled:
			outcome = AWSReqCodeCancelled
			return nil
		case AWSReqFailed:
			outcome = AWSReqCodeFailed
			return nil
		default: // connected already
			if cur.AccountID != nil && *cur.AccountID == stack.AccountID && cur.DiscoveryStackID != nil && *cur.DiscoveryStackID == req.StackID {
				outcome = "connected"
				return nil
			}
			outcome = AWSOnbCodeLinkUsed
			return nil
		}
		cur.CallbackAttempts++
		cur.Version++
		if cur.CallbackAttempts > awsCallbackMaxAttempts {
			outcome = AWSOnbCodeTooManyAttempts
			return nil
		}
		s.transition(cur, AWSReqDeploying)
		s.transition(cur, AWSReqVerifyingAccount)
		root := req.StackID
		if awsdiscovery.ValidStackID(props.RootStackID) {
			if ref, err := awsdiscovery.ParseStackID(props.RootStackID); err == nil && ref.AccountID == stack.AccountID && ref.Region == stack.Region {
				root = props.RootStackID
			}
		}
		stackID := req.StackID
		cur.RootStackID, cur.DiscoveryStackID = &root, &stackID
		s.setCap(cur, CapDiscovery, CapProvisioning, "", "", "AuthSec is verifying the discovery role.", nil)
		return nil
	})
	if err != nil {
		if !s.now().Before(deadline) || lastChance {
			return a.send(awsdiscovery.CFNStatusFailed, awsReqReason(AWSOnbCodeAuthSecUnavailable, r), physical, nil,
				AWSOnbCodeAuthSecUnavailable, "claim: "+err.Error())
		}
		a.lg.emit(CallbackRetry.String(), "", "claim: "+err.Error())
		return CallbackRetry
	}
	switch outcome {
	case "":
	case "replay":
		return a.send(stored.Status, stored.Reason, physical, stored.Data, "", "replayed stored "+stored.Status)
	case "busy":
		// Another worker is verifying and will answer this same request.
		a.lg.emit(CallbackRetry.String(), "", "request is being verified by another worker")
		return CallbackRetry
	case "connected":
		return a.send(awsdiscovery.CFNStatusSuccess, "", physical, claimed.discoveryData(), "", "request already connected by this stack")
	case AWSReqCodeExpired:
		s.destroySecretsOnce(ctx, claimed)
		return failRecorded(AWSReqCodeExpired, "request expired", false)
	case AWSOnbCodeTooManyAttempts:
		return a.send(awsdiscovery.CFNStatusFailed, awsReqReason(outcome, r), physical, nil, outcome, "attempt cap reached")
	default:
		return failRecorded(outcome, "request "+claimed.Status, false)
	}
	r = claimed

	// 3. Prove the role and connect: Onboard with the reserved id, the
	//    pending secret promoted in the same transaction.
	a.lg.stage = "onboard"
	tv := props.TemplateVersion
	caps := r.caps()
	historyDays := r.HistoryDays
	in := AWSOnboardInput{RoleARN: props.RoleArn, ExternalID: props.ExternalID, Regions: []string(r.Regions),
		HistoryDays: &historyDays, DisplayName: r.DisplayName, StackTemplateVersion: &tv, StackID: req.StackID,
		PreferredID: r.ReservedConnectorID, RefuseExisting: true,
		BeforeWrite: s.oldStacksGuard(r, req.StackID),
		AfterWrite: func(tx *gorm.DB, stored *models.CloudConnector) error {
			return s.promote(tx, r, stored, caps)
		}}
	if s.onboarding == nil {
		return failRecorded(AWSOnbCodeAuthSecUnavailable, "no onboarding service", true)
	}
	connector, err := runOnboardWithRetry(ctx, s.onboarding.Onboard, s.now, s.sleep, r.WorkspaceID, r.CreatedBy, in,
		"request="+r.ID.String()+" ref="+r.ref(), deadline)
	if err != nil {
		var oe *AWSOnbError
		if !errors.As(err, &oe) {
			oe = onbErr(AWSOnbCodeAuthSecUnavailable, "%v", err)
		}
		failDetail = oe.Detail
		return failRecorded(oe.Code, err.Error(), true)
	}

	// 4. Decide CloudTrail and GuardDuty with the new role (P1's readers),
	//    within what is left before the answer must go out.
	a.lg.stage = "inspect"
	data := s.decideMonitoring(ctx, r, connector, deadline)

	// 5. Store, then answer.
	a.lg.stage = "respond"
	upd, err := s.mutate(ctx, r.WorkspaceID, r.ID, func(cur *awsOnbRequest) error {
		s.storeResult(cur, key, awsReqStoredResult{Status: awsdiscovery.CFNStatusSuccess, Data: data})
		raw, _ := json.Marshal(data)
		cur.DiscoveryData = raw
		cur.LastErrorCode, cur.LastError = "", ""
		s.transition(cur, AWSReqProvisioning)
		s.applyDecisions(cur, data)
		return nil
	})
	if err != nil {
		// The connection is proven and written: answering FAILED would roll
		// the stack back and delete the role the connector points at.
		log.Printf("[aws-req] ALERT request %s: saving the discovery answer failed (answering SUCCESS anyway): %v", r.ID, err)
	} else {
		r = upd
		s.destroyDiscoveryCopy(ctx, r)
	}
	s.auditConnected(r, connector, stack)
	return a.send(awsdiscovery.CFNStatusSuccess, "", physical, data, "", "connected")
}

// promote runs inside Onboard's transaction (contract §A.7): the connector
// must carry the reserved id; the pending secret becomes the stream's.
func (s *AWSOnboardingRequestService) promote(tx *gorm.DB, r *awsOnbRequest, stored *models.CloudConnector, caps AWSReqCapabilities) error {
	if stored == nil || stored.ID != r.ReservedConnectorID {
		return accountAlreadyConnectedErr(uuid.Nil)
	}
	var cur awsOnbRequest
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("workspace_id = ? AND id = ?", r.WorkspaceID, r.ID).
		Take(&cur).Error; err != nil {
		return err
	}
	if cur.Status != AWSReqVerifyingAccount {
		return onbErr(AWSOnbCodeLinkUsed, "the request is %s", cur.Status)
	}
	now := s.now().UTC()
	updates := map[string]any{"connector_id": stored.ID, "account_id": stored.ScopeID, "updated_at": now,
		"version": gorm.Expr("version + 1")}
	if caps.LiveMonitoring {
		if cur.PendingSecretHash == nil || cur.PendingSecretPrefix == nil {
			return onbErr(AWSOnbCodeAuthSecUnavailable, "the pending event secret is gone")
		}
		res := tx.Exec(`INSERT INTO agent_event_stream (connector_id, workspace_id, secret_hash, secret_prefix, created_by)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT (connector_id) DO NOTHING`,
			stored.ID, r.WorkspaceID, *cur.PendingSecretHash, *cur.PendingSecretPrefix, strings.TrimSpace(cur.CreatedBy))
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return onbErr(AWSOnbCodeAccountAlreadyConnected, "the connector already has an event stream")
		}
		updates["pending_secret_hash"] = nil
		updates["secret_promoted_at"] = now
	}
	return tx.Model(&awsOnbRequest{}).Where("workspace_id = ? AND id = ?", r.WorkspaceID, r.ID).Updates(updates).Error
}

// destroyDiscoveryCopy deletes the request's copy of the discovery ExternalId
// once the connector holds its own (Onboard wrote it at the connector's path).
func (s *AWSOnboardingRequestService) destroyDiscoveryCopy(ctx context.Context, r *awsOnbRequest) {
	if s.vault == nil {
		return
	}
	if err := secretDestroy(s.vault, r.ExternalIDRef+"/"+awsReqExtDiscovery); err != nil {
		log.Printf("[aws-req] request %s: destroying the discovery external id copy failed (%T)", r.ID, err)
	}
}

// discoveryDelete is a request-bound discovery registration's Delete
// (contract §B.9): a rollback while the request is being set up fails the
// request and removes the connector it created (the removal lifecycle, never
// a purge). Always SUCCESS.
func (s *AWSOnboardingRequestService) discoveryDelete(ctx context.Context, a cfnAnswerer, r *awsOnbRequest,
	req *awsdiscovery.CFNRequest, physical string) CallbackOutcome {
	a.lg.stage = "delete"
	if r.DiscoveryStackID == nil || *r.DiscoveryStackID != req.StackID {
		return a.send(awsdiscovery.CFNStatusSuccess, "", physical, nil, "", "not this request's discovery stack; no changes")
	}
	var connector *uuid.UUID
	upd, err := s.mutate(ctx, r.WorkspaceID, r.ID, func(cur *awsOnbRequest) error {
		switch cur.Status {
		case AWSReqDeploying, AWSReqVerifyingAccount, AWSReqProvisioning, AWSReqVerifyingCapabilities:
			connector = cur.ConnectorID
			s.fail(cur, AWSReqCodeRolledBack, "The CloudFormation stack was rolled back; nothing was kept.")
			s.setCap(cur, CapDiscovery, CapFailed, AWSReqCodeRolledBack, "start_again", "The stack was rolled back.", nil)
		}
		return nil
	})
	if err != nil {
		log.Printf("[aws-req] request %s: recording the rollback failed: %v", r.ID, err)
		return a.send(awsdiscovery.CFNStatusSuccess, "", physical, nil, "", "rollback not recorded: "+err.Error())
	}
	if connector != nil && s.onboarding != nil {
		if err := s.onboarding.RevokeConnector(upd.WorkspaceID, *connector); err != nil {
			log.Printf("[aws-req] ALERT request %s: revoking connector %s after rollback failed: %v", r.ID, *connector, err)
			// TENANT-EXEMPT: not a statement here: the removal opens its own workspace transaction (tenancy.InWorkspace).
		} else if _, err := ArchiveAWSIntegration(ctx, s.db, upd.WorkspaceID, *connector, upd.CreatorUserID, s.onboarding.SecretStore()); err != nil {
			log.Printf("[aws-req] ALERT request %s: removing connector %s after rollback failed (the removal worker finishes it): %v", r.ID, *connector, err)
		}
	}
	if awsReqDead(upd.Status) {
		s.destroySecretsOnce(ctx, upd)
	}
	return a.send(awsdiscovery.CFNStatusSuccess, "", physical, nil, "", "request "+upd.Status)
}

/* ------------------------- CloudTrail and GuardDuty ------------------------ */

// awsReqInspectBudget bounds the reads inside the discovery callback.
const awsReqInspectBudget = 45 * time.Second

// decideMonitoring reads trails and GuardDuty through the connector's new
// discovery role and decides the Data (contract §B.4), applying the request's
// consents. A read that fails decides "none" with the reason.
func (s *AWSOnboardingRequestService) decideMonitoring(ctx context.Context, r *awsOnbRequest, c *models.CloudConnector, deadline time.Time) map[string]string {
	caps := r.caps()
	data := map[string]string{
		awsdiscovery.DataTrailAction: awsdiscovery.TrailActionNone, awsdiscovery.DataCreateTrail: "false",
		awsdiscovery.DataTrailReason: "not_selected", awsdiscovery.DataGuardDutyAction: awsdiscovery.GuardDutyActionNone,
		awsdiscovery.DataEnableGuardDutyDetector: "false", awsdiscovery.DataGuardDutyReason: "not_selected",
		awsdiscovery.DataConnectorID: c.ID.String(), awsdiscovery.DataAccountID: c.ScopeID,
	}
	if !caps.LiveMonitoring {
		return data
	}
	if !caps.GuardDuty.Forward {
		data[awsdiscovery.DataGuardDutyReason] = "not_selected"
	}
	until := deadline.Add(-awsAnswerReserve)
	if b := s.now().Add(awsReqInspectBudget); b.Before(until) {
		until = b
	}
	ictx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	var api awsdiscovery.MonitoringAPI
	var err error
	if s.monitoringAPI == nil {
		err = errors.New("no monitoring reader")
	} else {
		api, err = s.monitoringAPI(ictx, r.WorkspaceID, c.ID)
	}
	if err != nil {
		data[awsdiscovery.DataTrailReason] = RRReadFailed
		if caps.GuardDuty.Forward {
			data[awsdiscovery.DataGuardDutyReason] = RRReadFailed
		}
		return data
	}
	trail, reason := decideTrailAction(awsdiscovery.ReadTrails(ictx, api, c.ScopeID, []string(r.Regions)), c.ScopeID, []string(r.Regions),
		caps.CloudTrail.CreateIfMissing)
	data[awsdiscovery.DataTrailAction], data[awsdiscovery.DataTrailReason] = trail, reason
	if trail == awsdiscovery.TrailActionCreate {
		data[awsdiscovery.DataCreateTrail] = "true"
	}
	if caps.GuardDuty.Forward {
		gd, gdReason := decideGuardDutyAction(awsdiscovery.ReadDetector(ictx, api, r.DeploymentRegion), caps.GuardDuty.EnableIfMissing)
		data[awsdiscovery.DataGuardDutyAction], data[awsdiscovery.DataGuardDutyReason] = gd, gdReason
		if gd == awsdiscovery.GuardDutyActionEnable {
			data[awsdiscovery.DataEnableGuardDutyDetector] = "true"
		}
	}
	return data
}

// decideTrailAction is §B.4's TrailAction: reuse when every region has a
// logging trail with management read and write; create only when no region
// has any trail and the customer consented; otherwise none, with the reason.
func decideTrailAction(facts map[string]awsdiscovery.TrailsFact, account string, regions []string, consent bool) (string, string) {
	ready, missing := 0, 0
	firstReason := ""
	for _, region := range regions {
		c, _, _ := decideTrail(region, account, facts[region], nil)
		switch {
		case c.Status == CompReady:
			ready++
		case c.ReasonCode == RRCloudTrailMissing:
			missing++
		default:
			if firstReason == "" {
				firstReason = c.ReasonCode
			}
		}
	}
	switch {
	case ready == len(regions):
		return awsdiscovery.TrailActionReuse, ""
	case missing == len(regions) && consent:
		return awsdiscovery.TrailActionCreate, RRCloudTrailMissing
	case missing == len(regions):
		return awsdiscovery.TrailActionNone, "not_consented"
	case firstReason != "":
		return awsdiscovery.TrailActionNone, firstReason
	default:
		// Some regions covered, the others without any trail: a new
		// multi-region trail would log the covered regions twice.
		return awsdiscovery.TrailActionNone, "trail_partial_coverage"
	}
}

// decideGuardDutyAction is §B.4's GuardDutyAction for the deployment region.
func decideGuardDutyAction(d awsdiscovery.DetectorFact, consent bool) (string, string) {
	switch {
	case d.Fault != nil && d.Fault.Denied:
		return awsdiscovery.GuardDutyActionNone, RRInsufficientPermissions
	case d.Fault != nil:
		return awsdiscovery.GuardDutyActionNone, RRReadFailed
	case d.Present && strings.EqualFold(d.Status, "ENABLED"):
		return awsdiscovery.GuardDutyActionReuse, ""
	case d.Present && d.AdminAccount != "":
		return awsdiscovery.GuardDutyActionOrgManaged, "detector_suspended"
	case d.Present:
		return awsdiscovery.GuardDutyActionNone, "detector_suspended"
	case consent:
		return awsdiscovery.GuardDutyActionEnable, "detector_missing"
	default:
		return awsdiscovery.GuardDutyActionNone, "detector_missing"
	}
}

// applyDecisions records the discovery answer on the capabilities.
func (s *AWSOnboardingRequestService) applyDecisions(r *awsOnbRequest, data map[string]string) {
	s.setCap(r, CapDiscovery, CapReady, "", "", "The discovery role is verified and the account is connected.", nil)
	caps := r.caps()
	if caps.LiveMonitoring {
		s.setCap(r, CapLiveMonitoring, CapProvisioning, "", "", "The monitoring stack is being created.", nil)
		trail, reason := data[awsdiscovery.DataTrailAction], data[awsdiscovery.DataTrailReason]
		d := trail
		switch {
		case trail == awsdiscovery.TrailActionReuse:
			s.setCap(r, CapCloudTrail, CapReady, "", "", "An existing trail logs management events in every region.", func(st *AWSReqCapState) { st.Decision = &d })
		case trail == awsdiscovery.TrailActionCreate:
			s.setCap(r, CapCloudTrail, CapProvisioning, "", "", "A trail is being created.", func(st *AWSReqCapState) { st.Decision = &d })
		case reason == RRInsufficientPermissions || reason == RRReadFailed:
			s.setCap(r, CapCloudTrail, CapUnable, reason, RAUpdateDiscoveryStack, "AuthSec could not read the trails.", func(st *AWSReqCapState) { st.Decision = &d })
		default:
			action := RAConfigureCloudTrail
			if reason == RRCloudTrailStopped {
				action = RAStartLogging
			}
			s.setCap(r, CapCloudTrail, CapActionRequired, reason, action, "No trail was created; the trails need attention.", func(st *AWSReqCapState) { st.Decision = &d })
		}
	}
	if caps.GuardDuty.Forward {
		gd, reason := data[awsdiscovery.DataGuardDutyAction], data[awsdiscovery.DataGuardDutyReason]
		d := gd
		set := func(status, reason, action, msg string) {
			s.setCap(r, CapGuardDuty, status, reason, action, msg, func(st *AWSReqCapState) { st.Decision = &d })
		}
		switch gd {
		case awsdiscovery.GuardDutyActionReuse:
			set(CapProvisioning, "", "", "GuardDuty is enabled; forwarding is being set up.")
		case awsdiscovery.GuardDutyActionEnable:
			set(CapProvisioning, "", "", "A GuardDuty detector is being enabled in "+r.DeploymentRegion+".")
		case awsdiscovery.GuardDutyActionOrgManaged:
			set(CapActionRequired, "org_managed", "", "GuardDuty is managed by the organization's delegated administrator.")
		default:
			if reason == RRInsufficientPermissions || reason == RRReadFailed {
				set(CapUnable, reason, RAUpdateDiscoveryStack, "AuthSec could not read GuardDuty.")
			} else {
				set(CapActionRequired, reason, "enable_guardduty", "GuardDuty is not enabled in "+r.DeploymentRegion+".")
			}
		}
	}
	if caps.Enforcement {
		s.setCap(r, CapEnforcement, CapProvisioning, "", "", "The enforcement stack is being created.", nil)
	}
	if caps.Remediation {
		s.setCap(r, CapRemediation, CapProvisioning, "", "", "The remediation stack is being created.", nil)
	}
}

// auditConnected records the connection as the Quick Create session does;
// the payload never carries a secret.
func (s *AWSOnboardingRequestService) auditConnected(r *awsOnbRequest, c *models.CloudConnector, stack awsdiscovery.StackRef) {
	if config.AuditLogger == nil {
		return
	}
	user := r.CreatedBy
	if r.CreatorUserID != nil {
		user = r.CreatorUserID.String()
	}
	config.AuditLogger.LogAdminAction(r.ID.String(), r.WorkspaceID.String(), user, "onboard", "cloud_connector", c.ID.String(),
		"CALLBACK", "aws-unified-onboarding/"+stack.Region+"/"+r.StackName, "", "aws-cloudformation", 200, 0, nil,
		map[string]any{"source": "unified_onboarding", "request_id": r.ID, "account_id": c.ScopeID,
			"regions": []string(r.Regions), "event_stream": r.caps().LiveMonitoring}, "")
}

/* ------------------------------- registrations ---------------------------- */

// regCommon is the shared front of the event stream and remediation
// registrations: parse, route checks, the request and its state.
type regCommon struct {
	req      *awsdiscovery.CFNRequest
	stack    awsdiscovery.StackRef
	target   *url.URL
	a        cfnAnswerer
	physical string
}

func (s *AWSOnboardingRequestService) regFront(ctx context.Context, env *awsdiscovery.SNSEnvelope, kind, logicalID, rtype string,
	props any) (*regCommon, CallbackOutcome, bool) {
	lg := reqLog{stage: "envelope", kind: kind}
	req, err := awsdiscovery.ParseRegistrationRequest(env.Message, logicalID, rtype, props)
	if err != nil {
		lg.emit(CallbackReject.String(), "", err.Error())
		return nil, CallbackReject, false
	}
	lg.stack, lg.cfnRequest = req.StackID, req.RequestID
	stack, err := awsdiscovery.ParseStackID(req.StackID)
	if err != nil {
		lg.emit(CallbackReject.String(), "", err.Error())
		return nil, CallbackReject, false
	}
	lg.account, lg.region = stack.AccountID, stack.Region
	if !awsdiscovery.IsKnownRegion(stack.Region) {
		lg.emit(CallbackReject.String(), "", "stack region is not a known AWS region")
		return nil, CallbackReject, false
	}
	target, err := awsdiscovery.ValidateResponseURL(req.ResponseURL, stack.Region)
	if err != nil {
		lg.emit(CallbackReject.String(), "", err.Error())
		return nil, CallbackReject, false
	}
	physical := req.PhysicalResourceID
	if physical == "" {
		physical = "authsec-" + kind + "-unregistered-" + shortHash(req.StackID)
	}
	rc := &regCommon{req: req, stack: stack, target: target, physical: physical,
		a: cfnAnswerer{s: s, ctx: ctx, req: req, target: target, lg: lg}}
	if req.RequestType == awsdiscovery.CFNRequestDelete {
		// Never destructive, never blocking: deleting the stack is the
		// customer's choice; the reconcile job reports what is gone.
		return rc, rc.a.send(awsdiscovery.CFNStatusSuccess, "", physical, nil, "", "answered SUCCESS without changes"), false
	}
	return rc, 0, true
}

// regRequest loads and checks the request a registration names: the
// verified account and region; a request that is not connected yet is
// retried (the discovery child finishes first), a dead one refused.
func (s *AWSOnboardingRequestService) regRequest(ctx context.Context, env *awsdiscovery.SNSEnvelope, rc *regCommon,
	requestID, accountProp string, lastChance bool) (*awsOnbRequest, CallbackOutcome, bool) {
	a := rc.a
	deadline := env.Timestamp.Add(awsCallbackDeadline)
	failNo := func(code, msg string, r *awsOnbRequest) (*awsOnbRequest, CallbackOutcome, bool) {
		return nil, a.send(awsdiscovery.CFNStatusFailed, awsReqReason(code, r), rc.physical, nil, code, msg), false
	}
	id, err := uuid.Parse(strings.TrimSpace(requestID))
	if err != nil {
		return failNo(AWSOnbCodeUnknownLink, "RequestId missing or malformed", nil)
	}
	r, err := s.requestByID(ctx, id)
	if err != nil {
		if !s.now().Before(deadline) || lastChance {
			return failNo(AWSOnbCodeAuthSecUnavailable, "lookup: "+err.Error(), nil)
		}
		a.lg.emit(CallbackRetry.String(), "", "lookup: "+err.Error())
		return nil, CallbackRetry, false
	}
	if r == nil {
		return failNo(AWSOnbCodeUnknownLink, "no request with this id", nil)
	}
	a.lg.request, a.lg.ref = r.ID.String(), r.ref()
	if _, topicRegion, err := awsdiscovery.ParseTopicARN(env.TopicArn); err != nil || topicRegion != rc.stack.Region || rc.stack.Region != r.DeploymentRegion {
		return failNo(AWSOnbCodeRegionMismatch, "topic, stack and request regions differ", r)
	}
	switch {
	case r.Status == AWSReqExpired:
		return failNo(AWSReqCodeExpired, "request expired", r)
	case r.Status == AWSReqCancelled:
		return failNo(AWSReqCodeCancelled, "request cancelled", r)
	case r.Status == AWSReqFailed:
		return failNo(AWSReqCodeFailed, "request failed", r)
	case r.ConnectorID == nil || r.AccountID == nil:
		// The discovery child answers first (every child DependsOn it); until
		// it has, wait.
		if !s.now().Before(deadline) || lastChance {
			return failNo(AWSOnbCodeUnknownLink, "the request's account is not verified", r)
		}
		a.lg.emit(CallbackRetry.String(), "", "the request is not connected yet")
		return nil, CallbackRetry, false
	}
	if rc.stack.Partition != awsdiscovery.PartitionAWS || rc.stack.AccountID != *r.AccountID ||
		(accountProp != "" && accountProp != *r.AccountID) {
		return failNo(AWSOnbCodeAccountMismatch, "the stack is not in the request's verified account", r)
	}
	if prev, ok := r.results()[resultKey(rc.req)]; ok {
		return nil, a.send(prev.Status, prev.Reason, rc.physical, prev.Data, "", "replayed stored "+prev.Status), false
	}
	return r, 0, true
}

// HandleEventStreamCallback handles Custom::AuthSecEventStreamRegistration
// (contract §B.5): provenance from the registration, and the monitoring
// capabilities move on.
func (s *AWSOnboardingRequestService) HandleEventStreamCallback(ctx context.Context, env *awsdiscovery.SNSEnvelope, lastChance bool) CallbackOutcome {
	var props awsdiscovery.EventStreamRegistrationProperties
	rc, out, cont := s.regFront(ctx, env, "event_stream", awsdiscovery.EventStreamRegistrationLogicalID,
		awsdiscovery.EventStreamRegistrationResourceType, &props)
	if !cont {
		return out
	}
	r, out, cont := s.regRequest(ctx, env, rc, props.RequestID, props.AccountID, lastChance)
	if !cont {
		return out
	}
	rc.physical = "authsec-eventstream-" + r.ID.String()
	if !strings.EqualFold(strings.TrimSpace(props.ConnectorID), r.ConnectorID.String()) {
		return rc.a.send(awsdiscovery.CFNStatusFailed, awsReqReason(AWSOnbCodeInvalidRequest, r), rc.physical, nil,
			AWSOnbCodeInvalidRequest, "ConnectorId is not the request's connector")
	}
	rows := registrationManagedRows(r, rc.req.StackID, rc.stack, props, env.Timestamp)
	key := resultKey(rc.req)
	_, err := s.mutate(ctx, r.WorkspaceID, r.ID, func(cur *awsOnbRequest) error {
		if err := s.recordRegistrationRows(ctx, cur.WorkspaceID, *cur.ConnectorID, rows); err != nil {
			return err
		}
		s.storeResult(cur, key, awsReqStoredResult{Status: awsdiscovery.CFNStatusSuccess})
		s.setCap(cur, CapLiveMonitoring, CapProvisioning, "", "",
			"The monitoring resources are created; AuthSec is verifying delivery.", func(st *AWSReqCapState) { st.Regions = sortedStrings(props.Regions) })
		if strings.TrimSpace(props.DetectorID) != "" {
			d := awsdiscovery.GuardDutyActionEnable
			s.setCap(cur, CapGuardDuty, CapProvisioning, "", "", "A GuardDuty detector was enabled; AuthSec is verifying forwarding.",
				func(st *AWSReqCapState) { st.Decision = &d })
		}
		return nil
	})
	if err != nil {
		deadline := env.Timestamp.Add(awsCallbackDeadline)
		if !s.now().Before(deadline) || lastChance {
			return rc.a.send(awsdiscovery.CFNStatusFailed, awsReqReason(AWSOnbCodeAuthSecUnavailable, r), rc.physical, nil,
				AWSOnbCodeAuthSecUnavailable, "record: "+err.Error())
		}
		rc.a.lg.emit(CallbackRetry.String(), "", "record: "+err.Error())
		return CallbackRetry
	}
	return rc.a.send(awsdiscovery.CFNStatusSuccess, "", rc.physical, nil, "", fmt.Sprintf("recorded %d resources", len(rows)))
}

// registrationManagedRows turns the registration's ARNs into provenance rows:
// only well-formed ARNs in the request's verified account (a global IAM ARN
// has no region). The window starts at the request's creation (no stack of
// it can be older) and ends at the registration.
func registrationManagedRows(r *awsOnbRequest, stackID string, stack awsdiscovery.StackRef,
	p awsdiscovery.EventStreamRegistrationProperties, at time.Time) []awsManagedResource {
	account := *r.AccountID
	type item struct{ kind, logical, arn string }
	var items []item
	add := func(kind, logical string, arns ...string) {
		for _, a := range arns {
			if a = strings.TrimSpace(a); a != "" {
				items = append(items, item{kind, logical, a})
			}
		}
	}
	// RuleArns: the selection rule, then the forward-all rule when there is one.
	for i, arn := range p.RuleArns {
		logical := "AuthSecEventRule"
		if i > 0 {
			logical = "AuthSecEventRuleAll"
		}
		add(awsdiscovery.ManagedEventRule, logical, arn)
	}
	add(awsdiscovery.ManagedGuardDutyRule, "AuthSecGuardDutyRule", p.GuardDutyRuleArns...)
	add(awsdiscovery.ManagedAPIDestination, "AuthSecEventApiDestination", p.APIDestinationArns...)
	add(awsdiscovery.ManagedEventConnection, "AuthSecEventConnection", p.ConnectionArns...)
	add(awsdiscovery.ManagedEventInvokeRole, "AuthSecEventInvokeRole", p.InvokeRoleArns...)
	add(awsdiscovery.ManagedTrail, "AuthSecTrail", p.TrailArn)
	add(awsdiscovery.ManagedStackSet, "AuthSecEventStreamStackSet", p.StackSetArn)
	add(awsdiscovery.ManagedStackSetAdminRole, "AuthSecStackSetAdministrationRole", p.AdminRoleArn)
	add(awsdiscovery.ManagedStackSetExecRole, "AuthSecStackSetExecutionRole", p.ExecutionRoleArn)
	add(awsdiscovery.ManagedRegionPlanRole, "AuthSecStreamRegionPlanRole", p.RegionPlanRoleArn)
	if id := strings.TrimSpace(p.DetectorID); id != "" && detectorIDPattern(id) {
		add(awsdiscovery.ManagedGuardDutyDetector, "AuthSecGuardDutyDetector",
			"arn:aws:guardduty:"+stack.Region+":"+account+":detector/"+id)
	}
	var out []awsManagedResource
	for _, it := range items {
		parts := strings.SplitN(it.arn, ":", 6)
		if len(parts) != 6 || parts[0] != "arn" || parts[1] != awsdiscovery.PartitionAWS || parts[4] != account || len(it.arn) > 2048 {
			continue
		}
		region := parts[3]
		exp, err := awsdiscovery.ManagedExpectedFor(it.kind)
		if err != nil {
			exp = awsdiscovery.ManagedExpected{}
		}
		raw, _ := json.Marshal(exp)
		updated := at.UTC()
		out = append(out, awsManagedResource{ConnectorID: *r.ConnectorID, AccountID: account, Region: region, Kind: it.kind,
			PhysicalARN: it.arn, StackID: stackID, LogicalID: it.logical, StackCreatedAt: r.CreatedAt.UTC(),
			StackUpdatedAt: &updated, TemplateVersion: "", Expected: raw})
	}
	return out
}

func detectorIDPattern(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// recordRegistrationRows writes provenance with source 'registration'; a row
// a stack read recorded (exact windows) is never overwritten by one.
func (s *AWSOnboardingRequestService) recordRegistrationRows(ctx context.Context, ws, connectorID uuid.UUID, rows []awsManagedResource) error {
	if len(rows) == 0 {
		return nil
	}
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		for _, r := range rows {
			if err := tx.Exec(`INSERT INTO aws_managed_resource (workspace_id, connector_id, account_id, region, kind, physical_arn,
			                    stack_id, logical_id, stack_created_at, stack_updated_at, template_version, expected,
			                    created_by_authsec, source, recorded_at)
			                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, true, ?, now())
			                ON CONFLICT (workspace_id, physical_arn) DO UPDATE SET
			                    stack_updated_at = EXCLUDED.stack_updated_at, recorded_at = EXCLUDED.recorded_at
			                 WHERE aws_managed_resource.connector_id = EXCLUDED.connector_id
			                   AND aws_managed_resource.source = EXCLUDED.source`,
				ws, connectorID, r.AccountID, r.Region, r.Kind, r.PhysicalARN, r.StackID, r.LogicalID, r.StackCreatedAt,
				r.StackUpdatedAt, r.TemplateVersion, string(r.Expected), AWSManagedSourceRegistration).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// HandleRemediationCallback handles Custom::AuthSecRemediationRegistration
// (contract §B.7): the request's remediation binding is created with its
// reserved id and verified by the existing assume check.
func (s *AWSOnboardingRequestService) HandleRemediationCallback(ctx context.Context, env *awsdiscovery.SNSEnvelope, lastChance bool) CallbackOutcome {
	var props awsdiscovery.RemediationRegistrationProperties
	rc, out, cont := s.regFront(ctx, env, "remediation", awsdiscovery.RemediationRegistrationLogicalID,
		awsdiscovery.RemediationRegistrationResourceType, &props)
	if !cont {
		return out
	}
	r, out, cont := s.regRequest(ctx, env, rc, props.RequestID, props.AccountID, lastChance)
	if !cont {
		return out
	}
	rc.physical = "authsec-remediation-" + r.ID.String()
	a := rc.a
	fail := func(code, msg string) CallbackOutcome {
		return a.send(awsdiscovery.CFNStatusFailed, awsReqReason(code, r), rc.physical, nil, code, msg)
	}
	if awsdiscovery.ValidateExternalID(props.ExternalID) != nil || !awsReqHashEqual(AWSReqExternalIDHash(props.ExternalID), r.RemediationExternalIDHash) ||
		VerifyRemediationExternalID(r.WorkspaceID, props.ExternalID) != nil || r.RemediationBindingID == nil {
		return fail(AWSOnbCodeUnknownLink, "the remediation ExternalId is not the request's")
	}
	if _, roleAccount, err := awsdiscovery.ParseRoleARN(props.RoleArn); err != nil || roleAccount != *r.AccountID {
		return fail(AWSOnbCodeAccountMismatch, "the remediation role is not in the request's account")
	}
	bindingID := *r.RemediationBindingID
	consented := uuid.Nil
	if r.CreatorUserID != nil {
		consented = *r.CreatorUserID
	}
	err := tenancy.InWorkspace(ctx, s.db, r.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Exec(`INSERT INTO cloud_remediation_binding (id, workspace_id, connector_id, provider, account_ref, auth_ref,
		                    template_version, consented_by)
		                VALUES (?, ?, ?, 'aws', ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
			bindingID, r.WorkspaceID, *r.ConnectorID, *r.AccountID, r.ExternalIDRef+"/"+awsReqExtRemediation,
			truncate(props.TemplateVersion, 64), consented).Error
	})
	if err != nil {
		if isUniqueViolation(err, "uq_cloud_remediation_binding_live") {
			return fail(AWSOnbCodeLinkUsed, "the connector already has a remediation binding")
		}
		return fail(AWSOnbCodeAuthSecUnavailable, "binding: "+err.Error())
	}
	// TENANT-EXEMPT: not a statement here: the binding verification opens its own workspace transactions.
	_, verr := VerifyRemediationBinding(ctx, s.db, r.WorkspaceID, bindingID, consented, props.RoleArn)
	code, status, reason, action, msg := "", CapReady, "", "", "The remediation role is verified."
	if verr != nil {
		var ge *GovError
		switch {
		case errors.As(verr, &ge) && ge.Code == RemCodeAssumeFailed:
			code, status, reason, action, msg = AWSOnbCodeAssumeDenied, CapActionRequired, "assume_denied", "check_remediation_stack", ge.Message
		case errors.As(verr, &ge) && ge.Status < 500:
			code, status, reason, action, msg = AWSOnbCodeInvalidRequest, CapActionRequired, ge.Code, "check_remediation_stack", ge.Message
		default:
			code, status, reason, msg = AWSOnbCodeAuthSecUnavailable, CapFailed, "remediation_unavailable", verr.Error()
		}
	}
	key := resultKey(rc.req)
	res := awsReqStoredResult{Status: awsdiscovery.CFNStatusSuccess}
	if code != "" {
		res = awsReqStoredResult{Status: awsdiscovery.CFNStatusFailed, Reason: awsReqReason(code, r)}
	}
	if _, err := s.mutate(ctx, r.WorkspaceID, r.ID, func(cur *awsOnbRequest) error {
		s.storeResult(cur, key, res)
		s.setCap(cur, CapRemediation, status, reason, action, msg, nil)
		return nil
	}); err != nil {
		log.Printf("[aws-req] request %s: recording the remediation answer failed: %v", r.ID, err)
	}
	if code != "" {
		return fail(code, msg)
	}
	return a.send(awsdiscovery.CFNStatusSuccess, "", rc.physical, nil, "", "remediation verified")
}

/* ------------------------------- enforcement ------------------------------ */

// EnforcementBindingForRequest is the enforcement callback's fallback
// (contract §B.6): the request of this account that issued externalID gets
// its binding (the reserved id, the request's connector, the request's Vault
// path), created when absent. nil when no connected request issued it.
func (s *AWSOnboardingRequestService) EnforcementBindingForRequest(ctx context.Context, accountID, externalID string) (*models.CloudEnforcementBinding, error) {
	// TENANT-EXEMPT: not a statement: a nil check of the handle.
	if s == nil || s.db == nil || awsdiscovery.ValidateExternalID(externalID) != nil {
		return nil, nil
	}
	// TENANT-EXEMPT: not a statement here: the schema check reads the Postgres catalog only.
	if ok, _ := AWSUnifiedOnboardingSchema(s.db); !ok {
		return nil, nil
	}
	hash := AWSReqExternalIDHash(externalID)
	rows, err := s.requestsByHash(ctx, "enforcement_external_id_hash", hash)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		r := &rows[i]
		if !awsReqHashEqual(hash, r.EnforcementExternalIDHash) || VerifyEnforcementExternalID(r.WorkspaceID, externalID) != nil ||
			r.AccountID == nil || *r.AccountID != accountID || r.ConnectorID == nil || r.EnforcementBindingID == nil ||
			awsReqDead(r.Status) {
			continue
		}
		consented := uuid.Nil
		if r.CreatorUserID != nil {
			consented = *r.CreatorUserID
		}
		var b models.CloudEnforcementBinding
		err := tenancy.InWorkspace(ctx, s.db, r.WorkspaceID, func(tx *gorm.DB) error {
			nb := models.CloudEnforcementBinding{ID: *r.EnforcementBindingID, WorkspaceID: r.WorkspaceID, ConnectorID: *r.ConnectorID,
				AccountID: accountID, AuthRef: r.ExternalIDRef + "/" + awsReqExtEnforcement, State: models.EnforcementBindingPending,
				Capabilities: json.RawMessage(`{}`), ConsentedBy: consented}
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&nb).Error; err != nil {
				return err
			}
			return tx.Where("workspace_id = ? AND id = ?", r.WorkspaceID, *r.EnforcementBindingID).Take(&b).Error
		})
		if err != nil {
			return nil, err
		}
		return &b, nil
	}
	return nil, nil
}
