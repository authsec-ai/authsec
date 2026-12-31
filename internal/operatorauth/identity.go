package operatorauth

import (
	"context"
	"database/sql"
	"strings"

	"github.com/google/uuid"
)

// Console sign-in through an external identity provider (AS-516). Before any
// workspace is known, a verified provider identity is matched against
// eligible console operators only (EligibleUserSQL), never against every
// account with the email (end users and invited, suspended or removed
// members are not candidates):
//
//  1. an operator whose account is already linked to (provider, subject);
//  2. else an operator whose email the provider verified, whose account has
//     no link for this provider yet, in a workspace where the subject is not
//     linked to anyone else.
//
// A person who is an operator of several workspaces gets their most recently
// used one first, as the password step without a workspace domain takes the
// first account with the email. Check still runs on the chosen candidate.

// Candidate is an eligible console operator a provider identity matched.
type Candidate struct {
	WorkspaceID uuid.UUID
	UserID      uuid.UUID
	Email       string
	// Linked is true when the account is already linked to the identity.
	Linked bool
}

const candidateOrder = ` ORDER BY u.last_login DESC NULLS LAST, u.created_at ASC, u.workspace_id`

// FindByProviderIdentity returns the eligible operators whose accounts are
// linked to (provider, subject), most recently used first.
func FindByProviderIdentity(ctx context.Context, db *sql.DB, provider, subject string) ([]Candidate, error) {
	if db == nil || provider == "" || subject == "" {
		return nil, nil
	}
	// TENANT-EXEMPT: pre-auth console sign-in, no workspace is known yet; only eligible operators of their own workspace are read.
	rows, err := db.QueryContext(ctx, `
		SELECT u.workspace_id, u.id, u.email
		  FROM oidc_user_identities i
		  JOIN users u ON u.workspace_id = i.workspace_id AND u.id = i.user_id
		 WHERE i.provider_name = $1 AND i.provider_user_id = $2
		   AND `+EligibleUserSQL+candidateOrder, provider, subject)
	if err != nil {
		return nil, err
	}
	return scanCandidates(rows, true)
}

// FindByVerifiedEmail returns the eligible operators with email (which the
// provider verified) that may be linked to (provider, subject): their
// account has no link for provider, and no account of their workspace is
// linked to subject. Most recently used first.
func FindByVerifiedEmail(ctx context.Context, db *sql.DB, provider, subject, email string) ([]Candidate, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if db == nil || provider == "" || subject == "" || email == "" {
		return nil, nil
	}
	// TENANT-EXEMPT: pre-auth console sign-in, no workspace is known yet; only eligible operators of their own workspace are read.
	rows, err := db.QueryContext(ctx, `
		SELECT u.workspace_id, u.id, u.email
		  FROM users u
		 WHERE LOWER(u.email) = $1
		   AND NOT EXISTS (SELECT 1 FROM oidc_user_identities i -- TENANT-EXEMPT: bound to the user's own workspace
		                    WHERE i.workspace_id = u.workspace_id AND i.user_id = u.id AND i.provider_name = $2)
		   AND NOT EXISTS (SELECT 1 FROM oidc_user_identities i2 -- TENANT-EXEMPT: bound to the user's own workspace
		                    WHERE i2.workspace_id = u.workspace_id AND i2.provider_name = $2 AND i2.provider_user_id = $3)
		   AND `+EligibleUserSQL+candidateOrder, email, provider, subject)
	if err != nil {
		return nil, err
	}
	return scanCandidates(rows, false)
}

func scanCandidates(rows *sql.Rows, linked bool) ([]Candidate, error) {
	defer rows.Close()
	var out []Candidate
	for rows.Next() {
		c := Candidate{Linked: linked}
		if err := rows.Scan(&c.WorkspaceID, &c.UserID, &c.Email); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SecondFactors returns the verified second-factor methods of an account
// (primary first) and its default method, as the password step reads them.
func SecondFactors(ctx context.Context, db *sql.DB, userID, clientID uuid.UUID) ([]string, string, error) {
	// TENANT-EXEMPT: the signing-in person's own MFA methods, keyed by their verified user id.
	rows, err := db.QueryContext(ctx, `
		SELECT method_type, is_primary
		  FROM mfa_methods
		 WHERE user_id = $1 AND client_id = $2 AND verified = true
		 ORDER BY is_primary DESC, created_at ASC`, userID, clientID)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var (
		methods []string
		def     string
	)
	for rows.Next() {
		var m string
		var primary bool
		if err := rows.Scan(&m, &primary); err != nil {
			return nil, "", err
		}
		methods = append(methods, m)
		if def == "" || primary {
			def = m
		}
	}
	return methods, def, rows.Err()
}
