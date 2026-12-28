package services

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/models"
)

// The words the explanation uses are a reader's: never a code of ours (its
// codes stay in basis and facts).
func TestTrackingExplainWordsHaveNoCodes(t *testing.T) {
	code := regexp.MustCompile(`[a-z0-9]+_[a-z0-9_]+|\bS\d{2}\b|tracking/\d|windows/\d`)
	for name, m := range map[string]any{
		"assessment": trackingAssessmentWords, "reason": trackingReasonWords, "target": trackingTargetUnknownWords,
		"sensitivity unknown": trackingSensitivityUnknownWords, "sensitivity source": trackingSensitivitySourceWords,
		"sensitivity": trackingSensitivityWords, "caller": trackingCallerWords, "familiarity": trackingFamiliarityWords,
		"principal": trackingPrincipalWords, "identity kind": trackingIdentityKindWords, "gap": trackingGapWords,
		"capability": trackingCapabilityWords, "effect": trackingEffectWords, "control": trackingControlWords,
	} {
		v := reflect.ValueOf(m)
		if v.Len() == 0 {
			t.Errorf("%s: no words", name)
		}
		for _, k := range v.MapKeys() {
			if said := v.MapIndex(k).String(); said == "" || code.MatchString(said) {
				t.Errorf("%s %v: %q", name, k, said)
			}
		}
	}
}

// A target with no match in the inventory can still be named by the request, and
// a console shows that name beside these sentences: none may call it unknown
// (AS-476).
func TestExplainNeverCallsAnUnmatchedTargetUnknown(t *testing.T) {
	for reason, why := range trackingTargetUnknownWords {
		in := trackingExplainInput{}
		in.row.Outcome = "denied"
		in.item.Target = TrackingTarget{Basis: "unknown", UnknownReason: reason}
		in.item.Sensitivity = TrackingSensitivity{Value: "unknown", Basis: "no_target", UnknownReason: "no_target"}
		in.item.Candidate.Disposition, in.item.Candidate.Reasons = TrackingTimeline, []string{"denied", "target_unknown"}
		said := map[string]bool{}
		for _, st := range trackingExplainStatements(in, nil, nil) {
			if strings.Contains(st.Statement, "target isn't known") {
				t.Errorf("%s: %q", reason, st.Statement)
			}
			said[st.Statement] = true
		}
		if want := "The target wasn't matched to a resource: " + why + "."; !said[want] {
			t.Errorf("%s: %q isn't said", reason, want)
		}
	}
}

// Events that arrived never prove the rest of the window was read, and a quiet
// stream is no gap when CloudTrail was read to the end.
func TestTrackingRegionState(t *testing.T) {
	for _, c := range []struct {
		events int64
		gaps   []string
		want   string
	}{
		{7, []string{"partial_read"}, "gap"},
		{7, []string{"not_read_yet", "stream_silent"}, "gap"},
		{7, []string{"not_polled"}, "gap"},
		{0, []string{"read_failed"}, "gap"},
		{7, []string{"stream_silent"}, "receiving"},
		{7, nil, "receiving"},
		{0, []string{"stream_never_seen"}, "read_empty"},
	} {
		if got := trackingRegionState(c.events, c.gaps); got != c.want {
			t.Errorf("%d events, gaps %v: %s, want %s", c.events, c.gaps, got, c.want)
		}
	}
}

// A guess is named as one; a real classification adds nothing.
func TestTrackingSensitivityGuess(t *testing.T) {
	guess := TrackingSensitivity{UnknownReason: "not_a_classification",
		Current: &TrackingClassification{Value: "low", Source: models.SensitivityFromHeuristic}}
	if got := trackingSensitivityGuess(guess); got != " Going by its service, AuthSec guesses low." {
		t.Fatal(got)
	}
	later := TrackingSensitivity{UnknownReason: "observed_after_event",
		Current: &TrackingClassification{Value: "high", Source: "customer_classification"}}
	if got := trackingSensitivityGuess(later); got != "" {
		t.Fatal(got)
	}
}
