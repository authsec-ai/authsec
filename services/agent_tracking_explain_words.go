package services

import (
	"strconv"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

/* agent_tracking_explain_words.go: the words the explanation's sentences use
   for stored codes. A sentence never prints a code: the code stays in the
   statement's basis and facts. A code with no words here is left out of the
   sentence, never guessed. */

// trackingAssessmentWords says what the shadow rules recommend.
var trackingAssessmentWords = map[string]string{
	TrackingImmediate:      "alert immediately",
	TrackingUrgent:         "alert urgently",
	TrackingQueue:          "review it",
	TrackingTimeline:       "record it without an alert",
	TrackingUnmapped:       "no recommendation, because the rules don't cover this combination",
	TrackingQuietExplained: "stay quiet, because the call matches an approved deployment",
	TrackingTest:           "nothing, because this is test activity",
}

// trackingReasonWords says why, for the reasons an analyst can use.
var trackingReasonWords = map[string]string{
	"existing_finding":            "a live alert already cites this call",
	"denied":                      "AWS denied the call",
	"sensitive_target":            "its target was classified sensitive at the time",
	"target_unknown":              "its target wasn't matched to a resource",
	"sensitivity_not_verified":    "its target isn't verified as sensitive",
	"no_supporting_signal":        "nothing else about the call stood out",
	"attribution_missing":         "its caller isn't in the inventory",
	"expected_operation":          "it matches an approved deployment",
	"partly_explained":            "an approved deployment explains only part of it",
	"admin_grant_success":         "it granted administrator access",
	"admin_grant_denied":          "it tried to grant administrator access",
	"not_explained":               "no approved deployment explains it",
	"approved_intent":             "an approved deployment explains it",
	"approval_deviation":          "it differs from the approved deployment",
	"potential_exposure":          "it may have widened access",
	"unexpected_monitoring_loss":  "it reduced monitoring outside a planned change",
	"planned_coverage_change":     "it matches a planned monitoring change",
	"linked_run":                  "it is linked to one agent run",
	"out_of_scope":                "it is outside the agent's declared scope",
	"possible_run_link":           "it may belong to an agent run",
	"privilege_below_admin":       "the access it granted is below administrator",
	"privilege_change_unverified": "its effect on access couldn't be confirmed",
	"guardduty":                   "GuardDuty reported it",
	"guardduty_sample":            "GuardDuty marked it as a sample",
}

// trackingAssessmentSentence is "Shadow rules recommend: review it, at medium
// severity. Why: ...".
func trackingAssessmentSentence(disposition, severity string, reasons []string) string {
	s := "Shadow rules, which change nothing live, recommend: "
	if w := trackingAssessmentWords[disposition]; w != "" {
		s += w
	} else {
		s += "unknown"
	}
	if severity != "" && severity != "none" {
		s += ", at " + severity + " severity"
	}
	s += "."
	var why []string
	for _, r := range reasons {
		if w := trackingReasonWords[r]; w != "" {
			why = append(why, w)
		}
	}
	if len(why) > 0 {
		s += " Why: " + strings.Join(why, "; ") + "."
	}
	return s
}

// trackingTargetUnknownWords says why a call's target wasn't matched to a
// resource. The request may still name one, which is shown beside this (AS-476).
var trackingTargetUnknownWords = map[string]string{
	agentruntime.TargetReasonMissing:      "the record doesn't name one",
	agentruntime.TargetReasonAmbiguous:    "the record names more than one possible target",
	agentruntime.TargetReasonConflict:     "parts of the record name different targets",
	agentruntime.TargetReasonMalformed:    "the record names one in a form AuthSec can't read",
	agentruntime.TargetReasonTruncated:    "the record was cut short",
	agentruntime.TargetReasonMismatch:     "the target named is in another account or region than the call",
	agentruntime.TargetReasonNameOnly:     "the record gives a name but not the full ARN",
	agentruntime.TargetReasonCallerARN:    "the only ARN in the record is the caller's",
	agentruntime.TargetReasonActionDiffer: "the error names another operation than the call",
	agentruntime.TargetReasonNameNotInInventory: "the request names the secret only by name, and AuthSec's inventory holds no secret of that name" +
		" in this account and region",
	agentruntime.TargetReasonNameAmbiguous: "the request names the secret only by name, and AuthSec's inventory holds more than one secret of that name" +
		" in this account and region",
	"not_recorded": "this record was stored before AuthSec kept targets",
	"not_tracked":  "AuthSec does that for some operations only, and this isn't one",
}

// trackingSensitivityUnknownWords says why the target's sensitivity at the
// event's time isn't known.
var trackingSensitivityUnknownWords = map[string]string{
	"not_inventoried":          "the target isn't in the inventory",
	"no_target":                "the call's target wasn't matched to a resource",
	"observation_time_unknown": "AuthSec doesn't know when it was classified",
	"observed_after_event":     "it was classified after the call",
	"not_a_classification":     "nobody has classified it",
}

// trackingSensitivitySourceWords names who classified the target.
var trackingSensitivitySourceWords = map[string]string{
	"customer_classification": "by a person in your workspace",
	"aws_tag":                 "by its AWS tag",
	"provider_metadata":       "by AWS metadata",
	"heuristic_service":       "by its service type",
}

// trackingSensitivityWords are the stored values in words.
var trackingSensitivityWords = map[string]string{"high": "high", "med": "medium", "medium": "medium", "low": "low"}

// trackingCallerWords is what AuthSec had the caller as.
var trackingCallerWords = map[string]string{
	agentruntime.LabelAgent:              "an agent",
	agentruntime.LabelSuggestedAgent:     "a suggested agent",
	agentruntime.LabelAIWorkload:         "an AI workload",
	agentruntime.LabelPossibleAIWorkload: "a possible AI workload",
	AgentAlertLabelUnresolved:            "an identity outside the inventory",
}

// trackingFamiliarityWords says whether the caller had made the call before.
var trackingFamiliarityWords = map[string]string{
	"familiar": "It had made this kind of call before.",
	"new":      "AuthSec hadn't seen it make this kind of call before.",
	"learning": "AuthSec was still learning what it normally does.",
}

// trackingPrincipalWords are CloudTrail's principal types in words.
var trackingPrincipalWords = map[string]string{
	"AssumedRole": "a role session", "IAMUser": "an IAM user", "Root": "the account's root user",
	"FederatedUser": "a federated user", "AWSService": "an AWS service", "AWSAccount": "another AWS account",
	"SAMLUser": "a SAML user", "WebIdentityUser": "a web identity user", "IdentityCenterUser": "an IAM Identity Center user",
	"Role": "a role",
}

// trackingIdentityKindWords are inventory kinds in words.
var trackingIdentityKindWords = map[string]string{"iam_role": "IAM role", "iam_user": "IAM user"}

// trackingGapWords says what is missing in one region.
var trackingGapWords = map[string]string{
	"read_failed":           "reading CloudTrail failed",
	"not_read_yet":          "not read yet",
	"window_start_not_read": "the start of the window wasn't read",
	"partial_read":          "only partly read",
	"not_polled":            "CloudTrail isn't read there",
	"stream_never_seen":     "the event stream has never delivered",
	"stream_silent":         "the event stream went quiet",
}

// trackingCapabilityWords says how much access a change gives.
var trackingCapabilityWords = map[string]string{
	TrackingCapFullAdmin:      "The change gives full administrator access.",
	TrackingCapAdminPotential: "The change allows enough IAM actions to become administrator.",
	TrackingCapUnderCondition: "The change gives administrator access under a condition.",
	TrackingCapBelowAdmin:     "The change gives less than administrator access.",
	TrackingCapNotAdmin:       "The change doesn't give administrator access.",
	TrackingCapUnknown:        "How much access the change gives isn't known.",
}

// trackingEffectWords says whether that access is in force.
var trackingEffectWords = map[string]string{
	TrackingEffectConfirmed:  "It is in force.",
	TrackingEffectPotential:  "It appears to be in force, but not everything that could limit it was checked.",
	TrackingEffectConfigured: "It is configured; whether anything can use it isn't confirmed.",
	TrackingEffectNone:       "It isn't in force.",
	TrackingEffectRestricted: "A control AuthSec read limits it.",
}

// trackingControlWords names what could limit a grant.
var trackingControlWords = map[string]string{
	"permissions_boundary": "a permissions boundary",
	"scp":                  "the organization's service control policies",
	"explicit_deny":        "an explicit deny",
	"conditions":           "the policy's conditions",
	"controls":             "the controls that could limit it",
	"holders":              "who holds it",
	"admin_capability":     "how much access it gives",
}

// trackingUnconfirmedWords lists the controls behind "<control>:<reason>"
// codes, once each, in the order given.
func trackingUnconfirmedWords(codes []string) string {
	var out []string
	seen := map[string]bool{}
	for _, c := range codes {
		k, _, _ := strings.Cut(c, ":")
		if w := trackingControlWords[k]; w != "" && !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return strings.Join(out, ", ")
}

// trackingWhen is a time in a sentence.
func trackingWhen(t time.Time) string { return t.UTC().Format("2 Jan 2006, 15:04:05") + " UTC" }

// trackingWhenText is a stored RFC 3339 time in a sentence, or as stored.
func trackingWhenText(s string) string {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return trackingWhen(t)
	}
	return s
}

// trackingDetectionWords names an alert's rule.
func trackingDetectionWords(id string) string {
	if n := detect.Name(detect.ID(id)); n != "" {
		return n
	}
	return "Alert"
}

// trackingCount is "1 call", "3 calls".
func trackingCount(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
