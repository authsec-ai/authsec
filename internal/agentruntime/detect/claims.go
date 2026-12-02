package detect

import "github.com/authsec-ai/authsec/internal/agentruntime"

// Claim boundaries in titles (SPEC-authsec-iga-backend §3; PR #114 review §2
// "Titles claim more than the evidence"). DECISION N1-6: a rule whose name
// states an outcome ("Anonymous S3 read", "Searched logs for secrets") is
// titled by what the cited call shows: refused -> "... attempted and
// refused", failed otherwise -> "... attempted"; only a call that succeeded
// keeps the plain name. D5 counts refusals only, so its name always says so
// (Name). An alert first titled by a refused call takes the plain name when
// a call that succeeded extends it (services' upsert).

// attemptBase is the outcome-neutral wording of the rules ClaimName
// qualifies.
var attemptBase = map[ID]string{
	RAnonS3:          "Anonymous S3 read",
	RLogSecretSearch: "Log search for secrets",
}

// Qualifiers ClaimName appends.
const (
	claimRefused   = " attempted and refused"
	claimAttempted = " attempted"
)

// ClaimName is id's title for a finding on e: Name(id), or the attempted
// wording when e did not succeed.
func ClaimName(id ID, e agentruntime.Event) string {
	base, ok := attemptBase[id]
	switch {
	case !ok:
	case e.AuthorizationDenied:
		return base + claimRefused
	case e.ErrorCode != "":
		return base + claimAttempted
	}
	return Name(id)
}

// AttemptNames are the attempted wordings ClaimName may give id (none for a
// rule it never qualifies).
func AttemptNames(id ID) []string {
	base, ok := attemptBase[id]
	if !ok {
		return nil
	}
	return []string{base + claimRefused, base + claimAttempted}
}
