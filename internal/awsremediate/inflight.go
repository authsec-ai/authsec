package awsremediate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/smithy-go"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsenforce"
)

// Writes whose outcome is unknown (PR #114 review §1.5; plan §5.4.1, §7.2).
//
// Before each write the runner records the step in_flight with its Intent
// (PrepareIntent): what the call is about to do and the idempotency tokens it
// carries. A step found in_flight later -- the process died, the lease
// lapsed, the call gave no definitive answer -- is NEVER written again
// blindly: Reconcile reads AWS and says
//
//	applied      the end state is there (for the token-carrying ops: the
//	             version our token created is there): record the readback
//	             and go on
//	not_applied  the before-state is still there: only then may the write
//	             be sent again
//	unknown      neither (someone else changed it, or the evidence
//	             contradicts itself): stop, needs_attention, ask a person
//	undelivered  rotate_access_key only: a new key exists and its handover
//	             is not in the handover secret. Its secret is gone, so it
//	             can never be delivered: propose removing it (a person
//	             approves, tier 4 with a second person); never create a
//	             third key
//
// A read that fails is an error: the step stays in_flight and nothing is
// written until a later reconcile can read.

// Reconcile results.
const (
	ReconcileApplied     = "applied"
	ReconcileNotApplied  = "not_applied"
	ReconcileUnknown     = "unknown"
	ReconcileUndelivered = "undelivered"
)

// ProposedRemoveUndeliveredKey is the proposed action for an undelivered key.
const ProposedRemoveUndeliveredKey = "remove_undelivered_key"

// CodeUndelivered: a new access key exists that nobody received.
const CodeUndelivered = "key_undelivered"

// Intent is what a write is about to do, recorded before the call (step
// intent, migration 341). Never a secret.
type Intent map[string]any

func (in Intent) str(k string) string {
	if in == nil {
		return ""
	}
	s, _ := in[k].(string)
	return s
}

func (in Intent) strs(k string) []string {
	if in == nil {
		return nil
	}
	var out []string
	switch v := in[k].(type) {
	case []string:
		out = v
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// Reconciled is what a reconcile established.
type Reconciled struct {
	Result string `json:"result"`
	// After is merged into the step's after-state when applied (a version
	// id, a new key id).
	After    map[string]any `json:"after,omitempty"`
	Observed map[string]any `json:"observed"`
	Detail   string         `json:"detail"`
	// Proposed is the safe action a person may approve (undelivered key).
	Proposed map[string]any `json:"proposed,omitempty"`
}

// Definitive reports whether an AWS error is a definitive answer that the
// write was NOT applied: a refusal (AccessDenied), a missing target, or any
// client-fault API error (validation, limit, throttling, conflict). Anything
// else -- no API error at all (timeout, connection reset, cancelled context),
// a server fault -- leaves the outcome unknown.
func Definitive(err error) bool {
	if err == nil {
		return true
	}
	if awsenforce.IsAccessDenied(err) || IsNotFound(err) {
		return true
	}
	var ae smithy.APIError
	if errors.As(err, &ae) {
		switch ae.ErrorFault() {
		case smithy.FaultClient:
			return true
		case smithy.FaultServer:
			return false
		}
		switch ae.ErrorCode() {
		case "ValidationError", "ValidationException", "InvalidInput", "MalformedPolicyDocument", "LimitExceeded",
			"LimitExceededException", "EntityAlreadyExists", "DeleteConflict", "InvalidRequestException",
			"InvalidParameterException", "InvalidParameterValue", "ResourceExistsException", "Throttling",
			"ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded", "ConcurrentModification",
			"ConcurrentModificationException", "UnmodifiableEntity", "PreconditionFailed":
			return true
		}
	}
	return false
}

// OutcomeUnknown reports whether a step error leaves the write's outcome
// unknown (never a definitive refusal).
func OutcomeUnknown(err error) bool {
	if err == nil {
		return false
	}
	var se *StepError
	if errors.As(err, &se) {
		return se.Unknown
	}
	return !Definitive(err)
}

// PrepareIntent is the intent recorded before the step's write: op, target,
// the expected end state, the attempt and start time, and per op what its
// reconcile needs (tokens, the keys before a rotation, the secret's version
// before). It reads AWS (through the discovery role) and writes nothing.
func (e *Engine) PrepareIntent(ctx context.Context, st *Step, attempt int, now time.Time) (Intent, error) {
	in := Intent{"op": st.Op, "target": st.Target, "event_name": st.EventName, "expected": st.After,
		"attempt": attempt, "started_at": now.UTC().Format(time.RFC3339Nano)}
	switch st.Op {
	case OpRotateSecret:
		info, err := e.A.DescribeSecret(ctx, st.Target)
		if err != nil {
			return nil, writeErr("describe secret", err)
		}
		in["client_token"] = uuid.NewString()
		in["current_version_before"], in["pending_version_before"] = info.CurrentVersion, info.PendingVersion
		if info.LastRotated != nil {
			in["last_rotated_before"] = info.LastRotated.UTC().Format(time.RFC3339Nano)
		}
	case OpRotateAccessKey:
		p := principalOf(st.Before)
		keys, err := e.A.ListAccessKeys(ctx, p.Name)
		if err != nil {
			return nil, writeErr("list access keys", err)
		}
		ids := make([]any, 0, len(keys))
		for _, k := range keys {
			ids = append(ids, k.ID)
		}
		in["keys_before"] = ids
		in["handover_token"] = uuid.NewString()
		in["handover_secret_arn"] = str(st.After, "handover_secret_arn")
	}
	return in, nil
}

// rotateKey is rotate_access_key: CreateAccessKey (no idempotency token in
// IAM, so it is sent once per intent), the new key's id checkpointed, then
// the handover with the intent's token, retried on a lost answer (same
// token and value: a no-op if it had landed).
func (e *Engine) rotateKey(ctx context.Context, st *Step, p Principal, in Intent, checkpoint func(Intent) error) (map[string]any, error) {
	a := st.After
	key, err := e.A.CreateAccessKey(ctx, p.Name)
	if err != nil {
		return nil, writeErr("CreateAccessKey", err)
	}
	if in != nil {
		in["new_key_id"] = key.ID
		if checkpoint != nil {
			_ = checkpoint(in)
		}
	}
	token := in.str("handover_token")
	var ver string
	for i := 0; i < 3; i++ {
		ver, err = e.A.PutSecretValue(ctx, str(a, "handover_secret_arn"), key.HandoverValue(), token)
		if err == nil || Definitive(err) || token == "" {
			break
		}
	}
	if err == nil {
		return map[string]any{"new_key_id": key.ID, "handover_version_id": ver}, nil
	}
	if !Definitive(err) {
		// The handover may or may not have landed and the secret is about
		// to be forgotten: the reconcile decides (its version is the token).
		return map[string]any{"new_key_id": key.ID}, &StepError{Code: CodeHandover, Unknown: true,
			Message: "the handover of new key " + key.ID + " got no answer (" + awsenforce.ErrorCode(err) + "); reconciling before anything else"}
	}
	// Refused: the new key can never be handed over. Delete it, so no key
	// exists that nobody can use.
	derr := e.A.DeleteAccessKey(ctx, p.Name, key.ID)
	if derr == nil || IsNotFound(derr) {
		return map[string]any{"new_key_id": key.ID, "new_key_deleted": true},
			stepErr(CodeHandover, "the new key could not be written to the handover secret (%s); it was deleted again", awsenforce.ErrorCode(err))
	}
	// Still there, nobody has it: a person must remove it (L3).
	return map[string]any{"new_key_id": key.ID, "new_key_deleted": false}, &StepError{Code: CodeUndelivered, Unknown: true,
		Message: "the new key " + key.ID + " could not be handed over (" + awsenforce.ErrorCode(err) + ") and deleting it failed (" +
			awsenforce.ErrorCode(derr) + "): it is live and nobody received it"}
}

// Reconcile decides, by reading AWS, whether an in_flight step's write was
// applied (see the package comment above). in is the step's recorded intent.
func (e *Engine) Reconcile(ctx context.Context, st *Step, in Intent) (*Reconciled, error) {
	b, a := st.Before, st.After
	p := principalOf(b)
	rec := &Reconciled{Observed: map[string]any{"read_at": time.Now().UTC().Format(time.RFC3339)}}
	decide := func(applied, notApplied bool, what string) (*Reconciled, error) {
		switch {
		case applied:
			rec.Result, rec.Detail = ReconcileApplied, what+" shows the intended end state"
		case notApplied:
			rec.Result, rec.Detail = ReconcileNotApplied, what+" still shows the state before the write"
		default:
			rec.Result, rec.Detail = ReconcileUnknown, what+" shows neither the state before the write nor the intended one (changed outside AuthSec?)"
		}
		return rec, nil
	}
	switch st.Op {
	case OpDetachPolicy, OpAttachPolicy:
		got, err := e.A.ListAttachedPolicies(ctx, p)
		if err != nil {
			return nil, err
		}
		attached := contains(got, str(a, "policy_arn"))
		rec.Observed["attached"] = attached
		return decide(attached == (a["attached"] == true), attached == (b["attached"] == true), "the attachment")
	case OpCreatePolicy:
		ok, err := e.A.PolicyExists(ctx, st.Target)
		if err != nil {
			return nil, err
		}
		rec.Observed["exists"] = ok
		if !ok {
			return decide(false, true, "the policy")
		}
		_, doc, err := e.A.GetDefaultPolicyVersion(ctx, st.Target)
		if err != nil {
			return nil, err
		}
		if SameDocument(doc, str(a, "document")) {
			rec.After = map[string]any{"policy_arn": st.Target}
		}
		return decide(SameDocument(doc, str(a, "document")), false, "the policy")
	case OpPutInlinePolicy, OpDeleteInlinePolicy:
		doc, found, err := e.A.GetInlinePolicy(ctx, p, str(a, "policy_name"))
		if err != nil {
			return nil, err
		}
		rec.Observed["exists"] = found
		applied := !found
		if a["exists"] == true {
			applied = found && SameDocument(doc, str(a, "document"))
		}
		notApplied := !found && b["exists"] != true
		if b["exists"] == true {
			notApplied = found && SameDocument(doc, str(b, "document"))
		}
		return decide(applied, notApplied, "the inline policy")
	case OpCreatePolicyVersion:
		v, doc, err := e.A.GetDefaultPolicyVersion(ctx, st.Target)
		if err != nil {
			return nil, err
		}
		rec.Observed["default_version"] = v
		if SameDocument(doc, str(a, "document")) {
			rec.After = map[string]any{"version_id": v}
		}
		return decide(SameDocument(doc, str(a, "document")),
			v == str(b, "default_version") && SameDocument(doc, str(b, "document")), "the policy's default version")
	case OpDeletePolicyVersion:
		vs, err := e.A.ListPolicyVersions(ctx, st.Target)
		if err != nil {
			return nil, err
		}
		exists, isDefault := false, false
		for _, v := range vs {
			if v.ID == str(a, "version_id") {
				exists, isDefault = true, v.IsDefault
			}
		}
		rec.Observed["exists"] = exists
		return decide(!exists, exists && !isDefault, "the policy version")
	case OpDeactivateAccessKey:
		keys, err := e.A.ListAccessKeys(ctx, p.Name)
		if err != nil {
			return nil, err
		}
		found, active := false, false
		for _, k := range keys {
			if k.ID == str(a, "key_id") {
				found, active = true, k.Active
			}
		}
		rec.Observed["found"], rec.Observed["active"] = found, active
		// A key deleted meanwhile is not usable either.
		return decide(!found || !active, found && active, "the key's status")
	case OpDeleteAccessKey:
		// F1's held delete of a rotation's old key: applied when the key is
		// gone; not applied only while it is still there and Inactive (an
		// Active key means someone else changed it: unknown).
		keys, err := e.A.ListAccessKeys(ctx, p.Name)
		if err != nil {
			return nil, err
		}
		found, active := false, false
		for _, k := range keys {
			if k.ID == str(a, "key_id") {
				found, active = true, k.Active
			}
		}
		rec.Observed["found"], rec.Observed["active"] = found, active
		return decide(!found, found && !active, "the key's existence")
	case OpRotateSecret:
		return e.reconcileRotateSecret(ctx, st, in, rec)
	case OpRotateAccessKey:
		return e.reconcileRotateKey(ctx, st, in, rec)
	}
	if IsExposureOp(st.Op) {
		return e.reconcileExposure(ctx, st, rec, decide)
	}
	return nil, fmt.Errorf("awsremediate: unknown op %q", st.Op)
}

// reconcileRotateSecret: applied when the version our ClientRequestToken
// created exists (staged AWSPENDING or AWSCURRENT or past it); not applied
// when it does not and nothing rotated since the intent was recorded; any
// other rotation since (a schedule, a person) is unknown -- never "rotation
// is enabled", which says nothing about our call (review §1.5).
func (e *Engine) reconcileRotateSecret(ctx context.Context, st *Step, in Intent, rec *Reconciled) (*Reconciled, error) {
	info, err := e.A.DescribeSecret(ctx, st.Target)
	if err != nil {
		return nil, err
	}
	token := in.str("client_token")
	rec.Observed["current_version"], rec.Observed["pending_version"] = info.CurrentVersion, info.PendingVersion
	if info.LastRotated != nil {
		rec.Observed["last_rotated"] = info.LastRotated.UTC().Format(time.RFC3339Nano)
	}
	if token != "" {
		if _, ok := info.Versions[token]; ok || info.CurrentVersion == token || info.PendingVersion == token {
			rec.Result, rec.Detail = ReconcileApplied, "the version our request created ("+token+") exists"
			rec.After = map[string]any{"version_id": token}
			return rec, nil
		}
	}
	started, _ := time.Parse(time.RFC3339Nano, in.str("started_at"))
	rotatedSince := info.LastRotated != nil && !started.IsZero() && info.LastRotated.After(started)
	moved := info.CurrentVersion != in.str("current_version_before") || (info.PendingVersion != "" && info.PendingVersion != in.str("pending_version_before"))
	rec.Observed["rotated_since_intent"], rec.Observed["version_moved"] = rotatedSince, moved
	if token != "" && !rotatedSince && !moved {
		rec.Result, rec.Detail = ReconcileNotApplied, "no version of our request exists and the secret did not rotate since"
		return rec, nil
	}
	rec.Result, rec.Detail = ReconcileUnknown, "the secret rotated or its versions moved since the intent, but not by a version of our request"
	return rec, nil
}

// reconcileRotateKey: the keys now against the keys before the intent, and
// the handover secret's versions against the intent's handover token.
func (e *Engine) reconcileRotateKey(ctx context.Context, st *Step, in Intent, rec *Reconciled) (*Reconciled, error) {
	p := principalOf(st.Before)
	keys, err := e.A.ListAccessKeys(ctx, p.Name)
	if err != nil {
		return nil, err
	}
	before := map[string]bool{}
	for _, id := range in.strs("keys_before") {
		before[id] = true
	}
	var fresh []AccessKey
	ids := make([]any, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, map[string]any{"id": k.ID, "active": k.Active})
		if !before[k.ID] {
			fresh = append(fresh, k)
		}
	}
	rec.Observed["keys"] = ids
	delivered := false
	if arn, token := nonEmpty(in.str("handover_secret_arn"), str(st.After, "handover_secret_arn")), in.str("handover_token"); token != "" {
		info, err := e.A.DescribeSecret(ctx, arn)
		if err != nil {
			return nil, err
		}
		_, delivered = info.Versions[token]
		delivered = delivered || info.CurrentVersion == token
	}
	rec.Observed["handover_delivered"] = delivered
	recorded := in.str("new_key_id")
	switch {
	case len(fresh) == 0 && !delivered:
		rec.Result, rec.Detail = ReconcileNotApplied, "no new access key exists and nothing was handed over"
	case len(fresh) == 0:
		rec.Result, rec.Detail = ReconcileUnknown, "a handover was written but its key no longer exists"
	case len(fresh) > 1 || (recorded != "" && fresh[0].ID != recorded):
		rec.Result, rec.Detail = ReconcileUnknown, "the user's keys changed since the intent beyond our one new key"
	case delivered:
		rec.Result, rec.Detail = ReconcileApplied, "the new key exists and its handover is in the handover secret"
		rec.After = map[string]any{"new_key_id": fresh[0].ID, "handover_version_id": in.str("handover_token")}
	default:
		k := fresh[0]
		rec.Result = ReconcileUndelivered
		rec.Detail = "new key " + k.ID + " exists (active: " + fmt.Sprint(k.Active) + ") and nobody received it: its handover is not in the handover secret"
		rec.After = map[string]any{"new_key_id": k.ID, "undelivered_key_id": k.ID}
		rec.Proposed = map[string]any{"action": ProposedRemoveUndeliveredKey, "user_name": p.Name, "key_id": k.ID,
			"tier": 4, "second_person": true,
			"cli": []string{
				fmt.Sprintf("aws iam update-access-key --user-name %s --access-key-id %s --status Inactive", shq(p.Name), shq(k.ID)),
				fmt.Sprintf("aws iam delete-access-key --user-name %s --access-key-id %s", shq(p.Name), shq(k.ID)),
			},
			"description": "Deactivate and delete the undelivered key " + k.ID + " (the old key stays active). Apply the fix again to approve it; a second person decides as for any fix."}
	}
	return rec, nil
}

func (e *Engine) reconcileExposure(ctx context.Context, st *Step, rec *Reconciled,
	decide func(applied, notApplied bool, what string) (*Reconciled, error)) (*Reconciled, error) {
	x, err := exposureReaderOf(e.A)
	if err != nil {
		return nil, err
	}
	b, a := st.Before, st.After
	switch st.Op {
	case OpCognitoAdminOnlySignUp:
		c, err := x.DescribeUserPoolConfig(ctx, st.Target)
		if err != nil {
			return nil, err
		}
		rec.Observed["allow_admin_create_user_only"] = c.AdminCreateUserOnly
		return decide(c.AdminCreateUserOnly, c.AdminCreateUserOnly == boolOf(b, "allow_admin_create_user_only"), "the user pool's sign-up setting")
	case OpCognitoDisableUnauth, OpCognitoSetRoles:
		c, err := x.DescribeIdentityPoolConfig(ctx, st.Target)
		if err != nil {
			return nil, err
		}
		rec.Observed["allow_unauthenticated"], rec.Observed["roles"] = c.AllowUnauthenticated, rolesAny(c.Roles)
		if st.Op == OpCognitoDisableUnauth {
			return decide(!c.AllowUnauthenticated, c.AllowUnauthenticated == boolOf(b, "allow_unauthenticated"), "the identity pool's guest setting")
		}
		return decide(sameRoles(c.Roles, rolesOf(a["roles"])), sameRoles(c.Roles, rolesOf(b["roles"])), "the identity pool's roles")
	case OpS3BlockPublicAccess:
		want := blockOf(a)
		c, err := x.GetBucketPublicAccessBlock(ctx, want.Bucket, want.Region)
		if err != nil {
			return nil, err
		}
		for k, v := range blockMap(*c) {
			rec.Observed[k] = v
		}
		return decide(c.Configured && sameBlock(*c, want), sameBlock(*c, blockOf(b)), "the bucket's Block Public Access")
	case OpIAMDeleteUser:
		// Never written by AuthSec: nothing can be in flight.
		return decide(false, true, "the user")
	}
	return nil, fmt.Errorf("awsremediate: unknown op %q", st.Op)
}

// RemoveUndeliveredKey deactivates and deletes an access key nobody received
// (the proposed action of an undelivered rotation, approved by a person). It
// is idempotent: a key already gone is done.
func (e *Engine) RemoveUndeliveredKey(ctx context.Context, userName, keyID string) error {
	if !strings.HasPrefix(keyID, "AKIA") && !strings.HasPrefix(keyID, "ASIA") {
		return stepErr(CodeTargetChanged, "%q is not an access key id", keyID)
	}
	err := e.A.UpdateAccessKey(ctx, userName, keyID, false)
	if IsNotFound(err) {
		return nil
	}
	if err != nil {
		return writeErr("UpdateAccessKey", err)
	}
	if err := e.A.DeleteAccessKey(ctx, userName, keyID); err != nil && !IsNotFound(err) {
		return writeErr("DeleteAccessKey", err)
	}
	return nil
}

// KeyGone reports whether userName no longer holds keyID (the reconcile of
// RemoveUndeliveredKey).
func (e *Engine) KeyGone(ctx context.Context, userName, keyID string) (bool, error) {
	keys, err := e.A.ListAccessKeys(ctx, userName)
	if IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	for _, k := range keys {
		if k.ID == keyID {
			return false, nil
		}
	}
	return true, nil
}

// Op is the intent's operation.
func (in Intent) Op() string { return in.str("op") }
