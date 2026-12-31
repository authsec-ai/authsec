package services

import (
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// setActorKind says who the identity was (agentruntime.ActorKindOf). An alert
// keeps the caller's CloudTrail type but not its account, and "AWSAccount" is
// both an anonymous caller and another account's principal. Its subject id is
// derived from the principal's key, so the account its name states is proved
// by deriving the id again: a name alone proves nothing.
func (i *AgentCaseIdentity) setActorKind(ws uuid.UUID) {
	if i.ActorKind != "" {
		return
	}
	account := agentruntime.AccountOfARN(i.PrincipalARN)
	if i.PrincipalType == "AWSAccount" && account == "" && i.SubjectLabel == AgentAlertLabelUnresolved {
		is := func(key string) bool { return unresolvedSubject(ws, uuid.Nil, key, "").IdentityID == i.IdentityID }
		if acct, ok := strings.CutPrefix(strings.TrimSuffix(i.SubjectName, ")"), "anonymous caller (account "); ok && is("anonymous:"+acct) {
			i.ActorKind = agentruntime.ActorAnonymous
			return
		}
		if rest, ok := strings.CutPrefix(i.SubjectName, "principal "); ok {
			if id, acct, ok := strings.Cut(rest, " of account "); ok && is("account:"+acct+":"+id) {
				account = acct
			}
		}
	}
	i.ActorKind = agentruntime.ActorKindOf(i.PrincipalType, account, "", i.resourceAccount)
	if i.ActorKind == agentruntime.ActorOtherAccount {
		i.AccountID = account
	}
}

// connectorAccounts is the AWS account each integration reads, where its calls
// were made: a caller of that same account isn't another one.
func connectorAccounts(tx *gorm.DB, ws uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]string, error) {
	out := map[uuid.UUID]string{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []struct {
		ID      uuid.UUID
		ScopeID string
	}
	if err := tx.Raw(`SELECT id, scope_id FROM cloud_connector WHERE workspace_id = ? AND provider = 'aws' AND id = ANY(?::uuid[])`,
		ws, uuidStrings(ids)).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.ID] = r.ScopeID
	}
	return out, nil
}

// setAgentAlertActorKinds is setActorKind for the caller each alert names.
func setAgentAlertActorKinds(tx *gorm.DB, ws uuid.UUID, rows []*AgentAlert) error {
	var conns []uuid.UUID
	for _, a := range rows {
		if a.PrincipalType == "AWSAccount" { // the only type whose kind depends on it
			conns = append(conns, a.ConnectorID)
		}
	}
	accounts, err := connectorAccounts(tx, ws, conns)
	if err != nil {
		return err
	}
	for _, a := range rows {
		if a.Detection == string(detect.USAGE03) {
			a.ActorKind = agentruntime.ActorWorkload
			continue
		}
		i := AgentCaseIdentity{IdentityID: a.IdentityID, SubjectName: a.SubjectName, SubjectLabel: a.SubjectLabel,
			PrincipalType: a.PrincipalType, PrincipalARN: a.PrincipalARN, resourceAccount: accounts[a.ConnectorID]}
		i.setActorKind(ws)
		a.ActorKind = i.ActorKind
	}
	return nil
}

// setActorKinds is setActorKind for every identity the case names, those of
// alerts by the account of the alert's integration.
func (a *AgentCaseAttribution) setActorKinds(tx *gorm.DB, ws uuid.UUID, alerts []AgentCaseAlert) error {
	conn := map[string]uuid.UUID{}
	var conns []uuid.UUID
	for _, al := range alerts {
		if k := agentCaseIdentityKey(al.IdentityID, al.PrincipalARN); al.PrincipalType == "AWSAccount" && conn[k] == uuid.Nil {
			conn[k] = al.ConnectorID
			conns = append(conns, al.ConnectorID)
		}
	}
	accounts, err := connectorAccounts(tx, ws, conns)
	if err != nil {
		return err
	}
	for n := range a.Identities {
		i := &a.Identities[n]
		i.resourceAccount = accounts[conn[agentCaseIdentityKey(i.IdentityID, i.PrincipalARN)]]
		i.setActorKind(ws)
	}
	return nil
}

// agentCaseIdentityKey is one identity under one principal.
func agentCaseIdentityKey(id uuid.UUID, arn string) string { return id.String() + "|" + arn }
