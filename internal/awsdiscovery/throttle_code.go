package awsdiscovery

import (
	"maps"
	"slices"
)

// IsThrottleCode reports whether an AWS error code says the caller was
// throttled: asked more often than its quota allows. Bedrock uses one code for
// it, ThrottlingException. Other 429 and 5xx answers (ModelNotReadyException,
// ServiceUnavailableException, ModelTimeoutException) say the model or the
// service was not available, which is not a throttle.
func IsThrottleCode(code string) bool { return throttleCodes[code] }

// ThrottleCodes are the codes IsThrottleCode knows, sorted.
func ThrottleCodes() []string { return slices.Sorted(maps.Keys(throttleCodes)) }
