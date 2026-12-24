package services

import (
	"reflect"
	"regexp"
	"testing"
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
