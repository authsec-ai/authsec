package agentruntime

import (
	"regexp"
	"strings"
)

// The class of a CloudWatch Logs search (FilterLogEvents filterPattern,
// StartQuery queryString ...), SPEC-authsec-iga-backend §5.1.3: one of
// credential_like, password_like, financial_like or other. It feeds
// R-LOG-SECRET-SEARCH and the "log group searched for secrets" exposure.
// The pattern itself is never kept: a search string can itself be a
// credential.
//
// DECISION F2-6 (tokens, not substrings): the pattern is split into tokens
// (runs of letters and digits; every other character separates) and each
// class is a curated list of TERMS matched against whole tokens:
//   - a term is one token ("iban") or a phrase of consecutive tokens
//     ("credit card", "secret access key": "secret_access_key",
//     "secret-access-key" and "Secret Access Key" are the same phrase);
//   - a few one-token terms also match as the END of a longer token
//     ("dbpassword", "clientsecret"), never inside one;
//   - a handful of credential prefixes are matched at a token boundary only
//     ("sk-" in "sk-proj...", never in "task-1"; "ghp_", "xoxb-" ...), and
//     AWS key ids by their shape (AKIA / ASIA, alone or followed by 16
//     upper-case letters and digits);
//   - financial digits: a Luhn-valid 13-19 digit card number (groups of four
//     may be separated by a space or a dash), an SSN shape (123-45-6789), or
//     a regex quantifier asking for 13-19 digits.
//
// So "task-1" is not "sk-", "discard" is not "card", "tokenizer" is not
// "token". Ordinary words alone (token, card, payment, bank, authorization)
// are not enough: they need their qualifier ("access token", "credit card",
// "bank account", "authorization: bearer"). A term negated by "-free" or
// "-less" ("credentials-free", "password-less") and the single token
// "passwordless" are not the term: they search for the absence of a secret.

// queryTerm is one term of a class: consecutive lower-case tokens; suffix:
// the (one-token) term may also end a longer token.
type queryTerm struct {
	words  []string
	suffix bool
}

func terms(suffix bool, ws ...string) []queryTerm {
	out := make([]queryTerm, 0, len(ws))
	for _, w := range ws {
		out = append(out, queryTerm{words: strings.Fields(w), suffix: suffix})
	}
	return out
}

// queryClassTerms are the classes in priority order (the first class with a
// matching term wins).
var queryClassTerms = []struct {
	class  string
	terms  []queryTerm
	prefix *regexp.Regexp
}{
	{class: QueryClassCredential,
		terms: append(append(terms(false,
			"akia", "aws secret", "secret access key", "access key", "access keys", "secret key", "secret keys",
			"api key", "api keys", "apikey", "apikeys", "accesskey", "accesskeyid", "secretkey", "secretaccesskey", "awssecretaccesskey",
			"private key", "privatekey", "client secret", "secret", "secrets", "credential", "credentials",
			"access token", "auth token", "refresh token", "session token", "security token", "api token", "bearer token", "id token",
			"accesstoken", "authtoken", "refreshtoken", "sessiontoken", "apitoken", "bearertoken",
			"bearer", "authorization bearer", "authorization basic", "ssh rsa", "ssh ed25519", "begin openssh", "begin rsa",
			"begin ec", "begin pgp private"),
			terms(true, "secret", "apikey", "accesskey", "secretkey", "privatekey", "accesstoken", "authtoken")...),
			queryTerm{words: []string{"x", "amz", "security", "token"}}),
		// Credential prefixes at a token boundary (never inside a word), and
		// a PEM header.
		prefix: regexp.MustCompile(`(?i)(^|[^a-z0-9])(sk-|sk_live_|sk_test_|rk_live_|ghp_|gho_|ghu_|ghs_|github_pat_|glpat-|xox[abprs]-)|-----begin`),
	},
	{class: QueryClassPassword,
		terms: append(terms(false, "password", "passwords", "passwd", "pwd", "passphrase", "passcode"),
			terms(true, "password", "passwd", "passphrase")...),
		prefix: regexp.MustCompile(`(?i)(^|[^a-z0-9])pass\s*[:=]`),
	},
	{class: QueryClassFinancial,
		terms: terms(false, "credit card", "debit card", "card number", "card numbers", "creditcard", "creditcards", "cardnumber",
			"payment card", "card cvv", "cvv", "cvv2", "cvc", "iban", "swift code", "swift bic", "sort code", "routing number",
			"routingnumber", "account number", "accountnumber", "bank account", "bank details", "ssn", "social security",
			"mastercard", "amex", "american express"),
		prefix: regexp.MustCompile(`\\d\{1[3-9]\}|\[0-9\]\{1[3-9]\}|(^|[^0-9-])\d{3}-\d{2}-\d{4}([^0-9-]|$)`),
	},
}

var (
	queryTokenRe = regexp.MustCompile(`[A-Za-z0-9]+`)
	// awsKeyID is an AWS access key id's shape (or its AKIA / ASIA prefix
	// alone, as a search names it).
	awsKeyID = regexp.MustCompile(`^(AKIA|ASIA)([A-Z0-9]{16})?$`)
	// cardDigits is a run of 13-19 digits, groups of four optionally
	// separated by one space or dash.
	cardDigits = regexp.MustCompile(`(^|[^0-9])((?:\d[ -]?){12,18}\d)([^0-9]|$)`)
)

// queryToken is one token: lower-case text, original text and where it ends
// and the next one starts (the separator between them).
type queryToken struct {
	lower, orig string
	sepAfter    string
}

func queryTokens(q string) []queryToken {
	idx := queryTokenRe.FindAllStringIndex(q, -1)
	out := make([]queryToken, 0, len(idx))
	for i, ix := range idx {
		t := queryToken{orig: q[ix[0]:ix[1]]}
		t.lower = strings.ToLower(t.orig)
		if i+1 < len(idx) {
			t.sepAfter = q[ix[1]:idx[i+1][0]]
		}
		out = append(out, t)
	}
	return out
}

// negatedAt reports a term ending at token j that is negated by a following
// "-free" / "-less" ("credentials-free", "password-less").
func negatedAt(toks []queryToken, j int) bool {
	if j+1 >= len(toks) || toks[j].sepAfter != "-" {
		return false
	}
	n := toks[j+1].lower
	return n == "free" || n == "less"
}

// matchTerm reports whether term occurs in toks.
func matchTerm(toks []queryToken, t queryTerm) bool {
	n := len(t.words)
	for i := 0; i+n <= len(toks); i++ {
		ok := true
		for k, w := range t.words {
			tok := toks[i+k].lower
			if tok == w {
				continue
			}
			if t.suffix && n == 1 && len(tok) > len(w) && strings.HasSuffix(tok, w) {
				continue
			}
			ok = false
			break
		}
		if ok && !negatedAt(toks, i+n-1) {
			return true
		}
	}
	return false
}

// luhn reports whether the digits pass the Luhn check.
func luhn(digits string) bool {
	sum, alt := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// hasCardNumber reports a Luhn-valid 13-19 digit number in q.
func hasCardNumber(q string) bool {
	for _, m := range cardDigits.FindAllStringSubmatch(q, -1) {
		d := strings.NewReplacer(" ", "", "-", "").Replace(m[2])
		if len(d) >= 13 && len(d) <= 19 && luhn(d) {
			return true
		}
	}
	return false
}

// ClassifyLogQuery is the class of a log search pattern or query
// (credential_like, password_like, financial_like, other), by whole tokens
// (DECISION F2-6). The pattern itself is never kept.
func ClassifyLogQuery(q string) string {
	if strings.TrimSpace(q) == "" {
		return QueryClassOther
	}
	toks := queryTokens(q)
	for _, c := range queryClassTerms {
		if c.class == QueryClassCredential {
			for j, t := range toks {
				if awsKeyID.MatchString(t.orig) && !negatedAt(toks, j) {
					return QueryClassCredential
				}
			}
		}
		for _, t := range c.terms {
			if matchTerm(toks, t) {
				return c.class
			}
		}
		if c.prefix != nil && c.prefix.MatchString(q) {
			return c.class
		}
		if c.class == QueryClassFinancial && hasCardNumber(q) {
			return c.class
		}
	}
	return QueryClassOther
}
