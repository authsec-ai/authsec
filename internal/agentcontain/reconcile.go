package agentcontain

import (
	"context"
	"encoding/json"
	"fmt"
)

// Reconcile of a containment step whose write may have been sent (PR #114
// review §1.5 and §5; migration 342). The job records a step in flight
// (intent, in_flight_at) BEFORE its write; a step found in flight later --
// the worker died, its lease lapsed, the call gave no definitive answer -- is
// reconciled by reading AWS first:
//
//	applied      the change is there: recorded applied with what was read
//	not_applied  the before-state is there (or, for a policy step, the
//	             AuthSec policy exists unattached, which the write's own
//	             read-then-act loop completes): the write may be sent
//	unknown      neither (changed outside AuthSec): nothing more is written;
//	             the containment needs a person (release, or contain again)
//
// Never "the step is pending, so write it again".

// Reconcile results.
const (
	ReconcileApplied    = "applied"
	ReconcileNotApplied = "not_applied"
	ReconcileUnknown    = "unknown"
)

// Reconciler is a step runner that can reconcile a step in flight.
type Reconciler interface {
	Reconcile(ctx context.Context, st *Step) (result, detail string, err error)
}

// Reconcile implements Reconciler for the AWS engine. When applied, st.After
// is set to what was read (as Apply would have set it).
func (e *Engine) Reconcile(ctx context.Context, st *Step) (string, string, error) {
	switch st.Kind {
	case StepLambdaConcurrency:
		var b LambdaBefore
		_ = json.Unmarshal(st.Before, &b)
		n, err := e.AWS.GetFunctionConcurrency(ctx, st.Target)
		if err != nil {
			return "", "", err
		}
		switch {
		case n != nil && *n == 0:
			st.After, _ = json.Marshal(LambdaBefore{Reserved: n})
			return ReconcileApplied, "reserved concurrency is 0", nil
		case sameReserved(n, b.Reserved):
			return ReconcileNotApplied, "reserved concurrency is still " + fmtReserved(n), nil
		}
		return ReconcileUnknown, "reserved concurrency is " + fmtReserved(n) + ", neither 0 nor the recorded " + fmtReserved(b.Reserved), nil
	case StepECSDesired:
		var b ECSBefore
		_ = json.Unmarshal(st.Before, &b)
		cl := st.Cluster
		if cl == "" {
			cl = b.ClusterARN
		}
		s, err := e.AWS.DescribeService(ctx, cl, st.Target)
		if err != nil {
			return "", "", err
		}
		switch {
		case s == nil:
			return ReconcileNotApplied, "the service is gone (the write is refused if sent)", nil
		case s.DesiredCount == 0:
			st.After, _ = json.Marshal(ECSBefore{ClusterARN: cl, DesiredCount: 0})
			return ReconcileApplied, "desired count is 0", nil
		case s.DesiredCount == b.DesiredCount:
			return ReconcileNotApplied, fmt.Sprintf("desired count is still %d", s.DesiredCount), nil
		}
		return ReconcileUnknown, fmt.Sprintf("desired count is %d, neither 0 nor the recorded %d", s.DesiredCount, b.DesiredCount), nil
	case StepECSAutoscaling:
		var b ScalingBefore
		_ = json.Unmarshal(st.Before, &b)
		if !b.Registered {
			return ReconcileApplied, "no scalable target: nothing to write", nil
		}
		t, err := e.AWS.DescribeScalableTarget(ctx, st.Region, st.Target)
		if err != nil {
			return "", "", err
		}
		switch {
		case t == nil:
			return ReconcileNotApplied, "the scalable target is gone", nil
		case t.Suspended.All():
			st.After, _ = json.Marshal(ScalingBefore{Registered: true, Suspended: t.Suspended})
			return ReconcileApplied, "scaling is suspended", nil
		case t.Suspended == b.Suspended:
			return ReconcileNotApplied, "scaling is as recorded before", nil
		}
		return ReconcileUnknown, "scaling is partly suspended, neither as recorded nor fully", nil
	case StepIAMPolicy, StepSessionRevoke, StepAssumerPolicy:
		p := e.principalOf(st)
		_, hash, err := e.document(st)
		if err != nil {
			return "", "", err
		}
		r, err := e.AWS.ReadPolicy(ctx, st.Target, p)
		if err != nil {
			return "", "", err
		}
		switch {
		case r == nil || !r.Exists:
			return ReconcileNotApplied, st.Target + " does not exist", nil
		case !e.ours(r):
			return ReconcileUnknown, st.Target + " exists and is not this containment's policy", nil
		case r.DocumentHash != "" && r.DocumentHash != hash:
			return ReconcileUnknown, st.Target + " has a document AuthSec did not write", nil
		case r.AttachedToPrincipal:
			st.After, _ = json.Marshal(map[string]any{"policy_arn": st.Target, "attached": true, "document_hash": hash,
				"other_entities": r.OtherEntities})
			return ReconcileApplied, st.Target + " exists, is ours and is attached to " + p.Name, nil
		}
		// Created, not attached: the write reads first and only attaches.
		return ReconcileNotApplied, st.Target + " exists (ours) but is not attached to " + p.Name, nil
	case StepAccessKey:
		var b KeyBefore
		_ = json.Unmarshal(st.Before, &b)
		keys, err := e.AWS.ListAccessKeys(ctx, b.UserName)
		if err != nil {
			return "", "", err
		}
		for _, k := range keys {
			if k.ID == st.Target {
				if k.Active {
					return ReconcileNotApplied, "access key " + st.Target + " is still Active", nil
				}
				st.After, _ = json.Marshal(KeyBefore{UserName: b.UserName, Status: "Inactive"})
				return ReconcileApplied, "access key " + st.Target + " is Inactive", nil
			}
		}
		st.After, _ = json.Marshal(KeyBefore{UserName: b.UserName, Status: KeyStatusDeleted})
		return ReconcileApplied, "access key " + st.Target + " no longer exists (unusable)", nil
	}
	return "", "", fmt.Errorf("unknown step kind %q", st.Kind)
}

// Reconcile implements Reconciler for Entra (its writes set a value: an
// account disabled, a role assignment removed): in place is applied, anything
// else is not applied (sending it again sets the same value).
func (e *EntraEngine) Reconcile(ctx context.Context, st *Step) (string, string, error) {
	in, detail, err := e.Readback(ctx, st)
	if err != nil {
		return "", "", err
	}
	if in {
		return ReconcileApplied, detail, nil
	}
	return ReconcileNotApplied, detail, nil
}
