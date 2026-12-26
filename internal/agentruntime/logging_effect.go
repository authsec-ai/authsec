package agentruntime

import (
	"encoding/json"
	"strings"
)

// What a CloudTrail configuration call's request does to logging
// (FactLoggingEffect). D4 ("weakened logging") reads it so that a change that
// only strengthens logging -- turning on log file validation, making a trail
// multi-region, adding a CloudWatch Logs copy -- does not raise an alert.
const (
	// LoggingEffectStrengthens: every field the request sets turns logging
	// up or adds a copy; nothing narrows, removes or redirects it.
	LoggingEffectStrengthens = "strengthens"
	// LoggingEffectKeepsManagement: event selectors that still log every
	// management event, read and write, from every source (a data-event
	// selector may have been dropped, which the request alone cannot show),
	// or a trail's CloudWatch Logs copy set (added or moved: the request
	// cannot tell). D4 is low.
	LoggingEffectKeepsManagement = "keeps_management"
	// LoggingEffectWeakens: the request narrows, removes or redirects
	// logging (or sets a field this reader does not know).
	LoggingEffectWeakens = "weakens"
)

// LoggingChangeEffect judges an UpdateTrail, PutEventSelectors or
// PutAdvancedEventSelectors request. "" when the call is none of those or the
// request is empty (D4 then keeps its full severity). Pure.
func LoggingChangeEffect(eventName string, req map[string]json.RawMessage) string {
	if len(req) == 0 {
		return ""
	}
	switch eventName {
	case "UpdateTrail":
		return updateTrailEffect(req)
	case "PutEventSelectors":
		// PutEventSelectors takes either classic or advanced selectors.
		if len(req["advancedEventSelectors"]) > 0 && string(req["advancedEventSelectors"]) != "null" {
			return advancedSelectorsEffect(req["advancedEventSelectors"])
		}
		return eventSelectorsEffect(req["eventSelectors"])
	case "PutAdvancedEventSelectors":
		return advancedSelectorsEffect(req["advancedEventSelectors"])
	}
	return ""
}

func rawBool(v json.RawMessage) (b, ok bool) {
	if json.Unmarshal(v, &b) == nil {
		return b, true
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

// updateTrailEffect: UpdateTrail names the trail and the fields it changes.
// Turning a coverage switch on, or an SNS notification topic, strengthens.
// Setting the CloudWatch Logs copy keeps the trail's own delivery but may
// move a copy someone's alarms read (the request cannot tell adding from
// redirecting): low, like selectors that keep management events. Turning a
// switch off, moving the bucket or prefix, changing or removing the KMS key
// (a key whose policy refuses CloudTrail stops delivery) or removing the
// CloudWatch Logs copy weakens; so does any field not known here.
func updateTrailEffect(req map[string]json.RawMessage) string {
	set, effect := 0, LoggingEffectStrengthens
	for k, v := range req {
		switch k {
		case "name", "trailName":
			continue
		case "enableLogFileValidation", "isMultiRegionTrail", "includeGlobalServiceEvents", "isOrganizationTrail":
			on, ok := rawBool(v)
			if !ok || !on {
				return LoggingEffectWeakens
			}
		case "cloudWatchLogsLogGroupArn", "cloudWatchLogsRoleArn":
			if strings.TrimSpace(rawString(v)) == "" {
				return LoggingEffectWeakens
			}
			effect = LoggingEffectKeepsManagement
		case "snsTopicName":
			// A notification copy: neither narrows nor redirects the logs.
		default:
			// s3BucketName, s3KeyPrefix, kmsKeyId and anything new.
			return LoggingEffectWeakens
		}
		set++
	}
	if set == 0 {
		return ""
	}
	return effect
}

// eventSelectorsEffect: classic selectors keep management logging when at
// least one logs management events of every kind (read and write) with no
// excluded sources, and none excludes any.
func eventSelectorsEffect(raw json.RawMessage) string {
	var sels []struct {
		ReadWriteType                 string          `json:"readWriteType"`
		IncludeManagementEvents       json.RawMessage `json:"includeManagementEvents"`
		ExcludeManagementEventSources []string        `json:"excludeManagementEventSources"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &sels) != nil {
		return ""
	}
	full := false
	for _, s := range sels {
		if len(s.ExcludeManagementEventSources) > 0 {
			return LoggingEffectWeakens
		}
		include := true // CloudTrail's default
		if len(s.IncludeManagementEvents) > 0 {
			b, ok := rawBool(s.IncludeManagementEvents)
			if !ok {
				return LoggingEffectWeakens
			}
			include = b
		}
		rw := strings.TrimSpace(s.ReadWriteType)
		if include && (rw == "" || strings.EqualFold(rw, "All")) {
			full = true
		}
	}
	if !full {
		return LoggingEffectWeakens
	}
	return LoggingEffectKeepsManagement
}

// advancedSelectorsEffect: advanced selectors keep management logging when
// one selector selects eventCategory = Management with no other field
// filter (no readOnly, no eventSource exclusion).
func advancedSelectorsEffect(raw json.RawMessage) string {
	var sels []struct {
		FieldSelectors []struct {
			Field     string   `json:"field"`
			Equals    []string `json:"equals"`
			NotEquals []string `json:"notEquals"`
		} `json:"fieldSelectors"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &sels) != nil {
		return ""
	}
	full := false
	for _, s := range sels {
		management, other := false, false
		for _, f := range s.FieldSelectors {
			if strings.EqualFold(f.Field, "eventCategory") {
				for _, v := range f.Equals {
					if strings.EqualFold(v, "Management") {
						management = true
					}
				}
				continue
			}
			other = true
		}
		// A management selector filtered further (readOnly, eventSource
		// NotEquals, ...) narrows what is logged unless an unfiltered one
		// also exists (selectors add up).
		if management && !other {
			full = true
		}
	}
	if !full {
		return LoggingEffectWeakens
	}
	return LoggingEffectKeepsManagement
}
