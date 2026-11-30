package agentruntime

import (
	"regexp"
	"strings"
)

// Redaction (SPEC-authsec-iga-backend §5.1.2): every string the evidence
// record keeps passes through the redactor BEFORE the record is hashed and
// stored. Two strengths:
//
//   - RedactMarkers removes what is a credential wherever it appears:
//     private-key blocks, JWTs, provider API keys (sk-, sk-ant-, ghp_, xox?-,
//     AIza), "password=..." style pairs, and base64 runs of 80+ characters
//     (session tokens). It is safe on ARNs and ids: none of these shapes is a
//     valid ARN part.
//   - RedactFree is for attacker-chosen free text (user agents, session
//     names, S3 object keys, log group names): RedactMarkers plus any run of
//     exactly 40 base64 characters mixing upper case, lower case and digits
//     (the shape of an AWS secret access key).
//
// DECISION C4-1: the 40-character rule is not applied to ARNs, which can
// carry 40-character names; ARNs get RedactMarkers only, and the session-name
// segment of an assumed-role ARN gets RedactFree.

// Redacted replaces a redacted value.
const Redacted = "[redacted]"

var (
	redactPEM     = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	redactJWT     = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	redactAPIKeys = regexp.MustCompile(`\b(?:sk-(?:ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})`)
	// A pair needs "=" or ": " (or a quoted key) as separator, so an ARN's
	// ":secret:name" is not taken for one.
	redactPairs   = regexp.MustCompile(`(?i)\b(password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|session[_-]?token|authorization|credentials?)(\s*=\s*|\s*:\s+|"\s*:\s*|'\s*:\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)`)
	redactLongB64 = regexp.MustCompile(`[A-Za-z0-9/+]{80,}={0,2}`)
)

// RedactMarkers removes credentials from s (see the file comment).
func RedactMarkers(s string) string {
	if s == "" {
		return s
	}
	s = redactPEM.ReplaceAllString(s, Redacted)
	s = redactJWT.ReplaceAllString(s, Redacted)
	s = redactAPIKeys.ReplaceAllString(s, Redacted)
	s = redactPairs.ReplaceAllString(s, "${1}${2}"+Redacted)
	s = redactLongB64.ReplaceAllString(s, Redacted)
	return s
}

// RedactFree removes credentials from attacker-chosen free text: RedactMarkers
// plus 40-character secret-key-shaped runs.
func RedactFree(s string) string {
	if s == "" {
		return s
	}
	return redact40(RedactMarkers(s))
}

func isB64(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '/' || c == '+'
}

// redact40 replaces every 40-character secret-key-shaped token: within a run
// of base64 characters, a 40-character stretch mixing upper case, lower case
// and digits that starts at the run's start or after a "/" and ends at the
// run's end or before a "/" (a secret key can itself hold "/", and a path
// can carry one: "drop/<key>.txt").
func redact40(s string) string {
	var b strings.Builder
	i := 0
	changed := false
	for i < len(s) {
		if !isB64(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && isB64(s[j]) {
			j++
		}
		run := s[i:j]
		out, hit := redactRun40(run)
		if hit {
			changed = true
		}
		b.WriteString(out)
		i = j
	}
	if !changed {
		return s
	}
	return b.String()
}

func redactRun40(run string) (string, bool) {
	if len(run) < 40 {
		return run, false
	}
	isEnd := func(k int) bool { return k == len(run) || run[k] == '/' }
	var b strings.Builder
	hit := false
	k := 0
	for k < len(run) {
		if (k == 0 || run[k-1] == '/') && k+40 <= len(run) && isEnd(k+40) && mixedCase(run[k:k+40]) {
			b.WriteString(Redacted)
			k += 40
			hit = true
			continue
		}
		b.WriteByte(run[k])
		k++
	}
	return b.String(), hit
}

func mixedCase(s string) bool {
	var up, low, dig bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			up = true
		case c >= 'a' && c <= 'z':
			low = true
		case c >= '0' && c <= '9':
			dig = true
		}
	}
	return up && low && dig
}

// RedactPrincipalARN redacts an ARN: RedactMarkers on the whole and RedactFree
// on an assumed-role session name (its last segment), which the caller chose.
func RedactPrincipalARN(arn string) string {
	arn = RedactMarkers(arn)
	if strings.Contains(arn, ":assumed-role/") {
		if i := strings.LastIndex(arn, "/"); i >= 0 {
			return arn[:i+1] + RedactFree(arn[i+1:])
		}
	}
	return arn
}
