package services

// PURGE of a removed AWS integration (AS-231; requirement 3 of "AuthSec
// follows the account", 2026-12-14): delete every last bit of what was
// collected from or derived from the account, the cloud_connector row
// included, so the Integrations page can no longer show it and re-onboarding
// the account creates a fresh connector with no old data.
//
// DECISION PD-1: one workspace transaction. Either everything of the
// integration is deleted or nothing is; a failed purge leaves the integration
// removed-not-purged and the same purge can be run again.
//
// DECISION PD-2: the Vault secrets of the integration (its discovery,
// enforcement and remediation ExternalIds) are deleted BEFORE the transaction,
// read from the rows that name them. A Vault failure refuses the purge
// (502 secret_delete_failed) with nothing deleted in the database, so the
// rows that name the secrets survive to retry with; a Vault delete is
// idempotent, so a retry after a database failure deletes nothing twice.
//
// DECISION PD-3: only audit_events keeps the record (append-only, hash
// chained): the route writes one audit row with the connector id, the account
// id, the actor and the per-table counts. iga_gov_event rows that name the
// integration are REDACTED to {"purged": true, "connector_id": ...}
// (migration 425); the purge's own governance entry carries the connector id
// and the counts, never the account id.
//
// DECISION PD-4: the workspace's graph revisions stay (gap-free,
// iga_publication): a revision the integration's runs published keeps its
// number and loses its run (migration 426).
//
// DECISION PD-5: what belongs to the account and to another integration
// alike stays, minus the account's part: a case holding another
// integration's alerts keeps its notes and those alerts (this integration's
// alerts, their evidence pins and asks go); an agent with another source
// keeps that source (this integration's aliases go); a graph object another
// source still supports keeps that support.
//
// DECISION PD-6: workspace aggregates that cannot be split by account stay:
// iga_gov_metrics_hourly, operator activity, metric_value history snapshots,
// and exports already produced (they expire on their own).

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/integrationlifecycle"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// Purge answer codes (wt/CONTRACT-lifecycle.md §3).
const (
	// IntegrationCodeSecretDeleteFailed: a Vault secret of the integration
	// could not be deleted (502); the purge stays purging and is retried.
	IntegrationCodeSecretDeleteFailed = "secret_delete_failed"
	// IntegrationCodeSecretStoreUnavailable: secrets of the integration are
	// owed and no secret store is configured (503); the purge stays purging.
	IntegrationCodeSecretStoreUnavailable = "secret_store_unavailable"
	// IntegrationCodePurgeFailed: the database step failed (500); purging.
	IntegrationCodePurgeFailed = "purge_failed"
	// IntegrationCodePurgeInProgress: another request runs this purge (409).
	IntegrationCodePurgeInProgress = "purge_in_progress"
	// IntegrationCodeAccessPolicyLiveElsewhere: an AuthSec access policy
	// about the account's resources may be live in another account AuthSec
	// still manages (409); nothing is purged until it is ended.
	IntegrationCodeAccessPolicyLiveElsewhere = "access_policy_live_elsewhere"
)

// connectorPurgeFlag opens the append-only guards of migration 425 for this
// transaction only.
const connectorPurgeFlag = `SET LOCAL authsec.connector_purge = 'on'`

// IntegrationPurge is the purge's receipt: what it did, per table. It is
// built from what the purge did, never read back from the deleted row.
type IntegrationPurge struct {
	ConnectorID uuid.UUID `json:"connector_id"`
	AccountID   string    `json:"account_id"`
	PurgedAt    time.Time `json:"purged_at"`
	// Deleted counts the rows deleted, per table (cascaded rows are counted
	// under the table the purge deleted them from when it deletes them first).
	Deleted map[string]int64 `json:"deleted"`
	// Redacted counts rows kept with the account's data removed: governance
	// log entries, graph revisions, history days, settings.
	Redacted map[string]int64 `json:"redacted"`
	// Kept is empty: nothing of the account is kept. KeptWhy says what holds
	// the record that the purge happened.
	Kept    map[string]int64  `json:"kept"`
	KeptWhy map[string]string `json:"kept_why"`
	// SecretsDeleted counts the Vault secrets deleted.
	SecretsDeleted int `json:"secrets_deleted"`
	// LeftInAWS is what AuthSec wrote into AWS for the deleted records and
	// may still be there (in the removed account, or one AuthSec no longer
	// manages): the account owner removes it. Never null.
	LeftInAWS []IntegrationLeftInAWS `json:"left_in_aws"`
	// Archive is the archive the purge ran first.
	Archive *IntegrationArchive `json:"archive"`
	// AuditEventID is the purge's audit_events row, written in the purge's
	// own transaction.
	AuditEventID uint `json:"audit_event_id"`
}

// IntegrationLeftInAWS is one AWS write the purge leaves behind, and how the
// account owner removes it.
type IntegrationLeftInAWS struct {
	// The AuthSec write (access policy, grant, revocation, enforcement
	// control) when the item is one; nil for a setup stack or role.
	*igagraph.AWSWrite
	// Resource is what to delete: iam_policy, permissions_boundary,
	// cloudformation_stack or iam_role.
	Resource string `json:"resource"`
	// Name is the stack, role or policy name; Region a stack's region ("" for
	// IAM, which is global, and for a stack whose region AuthSec never
	// learned).
	Name   string `json:"name"`
	Region string `json:"region,omitempty"`
	// ConsoleURL opens it in the AWS console (the account owner signs in to
	// the account first).
	ConsoleURL  string `json:"console_url"`
	HowToRemove string `json:"how_to_remove"`
	// setupKind / setupAccount: a setup item's kind and account (no write).
	setupKind, setupAccount string
	// chargeable: AWS keeps charging for it (a retained trail bucket).
	chargeable bool
	// leftAsIs: the customer's own (a reused trail or detector, P3): listed
	// so the person knows AuthSec used it, never to be deleted.
	leftAsIs bool
}

// IntegrationPurgeOptions are one purge request's inputs.
type IntegrationPurgeOptions struct {
	// Actor is the person purging (nil: an automation client, the removal
	// worker or the reconcile command).
	Actor *uuid.UUID
	// Confirm must be the account id.
	Confirm string
	// Secrets deletes the integration's Vault secrets (nil: no secret store
	// configured on this server).
	Secrets SecretDeleter
	// Audit is the request the audit row records (empty for the system).
	Audit AuditActor
}

// secretObligations are the Vault paths a purge deletes, path -> kind:
// confirmed are named by a row as written (a connector's or binding's
// auth_ref, an owed deletion of such a path); derived are the account-keyed
// paths of earlier releases, deleted when a store is configured but never a
// reason to refuse when none is (a deployment that never had Vault).
type secretObligations struct {
	confirmed map[string]string
	derived   map[string]string
}

func (o secretObligations) all() []string {
	out := make([]string, 0, len(o.confirmed)+len(o.derived))
	for p := range o.confirmed {
		out = append(out, p)
	}
	for p := range o.derived {
		if _, ok := o.confirmed[p]; !ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func (o secretObligations) kind(p string) string {
	if k, ok := o.confirmed[p]; ok {
		return k
	}
	return o.derived[p]
}

// purgeSecretObligations reads the integration's Vault paths (above). An
// account-keyed path is left alone while another live connector of the same
// account uses it.
func purgeSecretObligations(tx *gorm.DB, ws, id uuid.UUID, account string) (secretObligations, error) {
	out := secretObligations{confirmed: map[string]string{}, derived: map[string]string{}}
	var refs []struct {
		Path string
		Kind string
	}
	if err := tx.Raw(`SELECT auth_ref AS path, ? AS kind FROM cloud_connector WHERE workspace_id = ? AND id = ? AND auth_ref <> ''
	                  UNION SELECT auth_ref, ? FROM cloud_enforcement_binding WHERE workspace_id = ? AND connector_id = ? AND auth_ref <> ''
	                  UNION SELECT auth_ref, ? FROM cloud_remediation_binding WHERE workspace_id = ? AND connector_id = ? AND auth_ref <> ''`,
		secretKindDiscovery, ws, id, secretKindEnforcement, ws, id, secretKindRemediation, ws, id).Scan(&refs).Error; err != nil {
		return out, err
	}
	accountPaths := map[string]string{
		awsExternalIDPath(ws, account):         secretKindDiscovery,
		EnforcementExternalIDPath(ws, account): secretKindEnforcement,
		RemediationExternalIDPath(ws, account): secretKindRemediation,
	}
	for _, r := range refs {
		out.confirmed[r.Path] = r.Kind
	}
	// The removal's owed deletions (migration 420): a path its worker has not
	// destroyed yet is destroyed here. An owed account-keyed discovery path is
	// the removal's derivation (it records it whatever was stored), so it is
	// derived unless a row names it.
	if ok, err := agentCaseTableExists(tx, "integration_secret_deletion"); err != nil {
		return out, err
	} else if ok {
		var owed []struct {
			Path string
			Kind string
		}
		if err := tx.Raw(`SELECT secret_path AS path, kind FROM integration_secret_deletion
		                  WHERE workspace_id = ? AND connector_id = ? AND done_at IS NULL`, ws, id).Scan(&owed).Error; err != nil {
			return out, err
		}
		for _, r := range owed {
			if _, ok := accountPaths[r.Path]; ok {
				if _, named := out.confirmed[r.Path]; !named {
					out.derived[r.Path] = r.Kind
				}
				continue
			}
			out.confirmed[r.Path] = r.Kind
		}
	}
	for p, k := range accountPaths {
		if _, ok := out.confirmed[p]; !ok {
			out.derived[p] = k
		}
	}
	var shared int64
	if err := tx.Raw(`SELECT count(*) FROM cloud_connector WHERE workspace_id = ? AND provider = ? AND scope_id = ? AND id <> ? AND status <> ?`,
		ws, models.CloudProviderAWS, account, id, models.CloudConnectorRevoked).Scan(&shared).Error; err != nil {
		return out, err
	}
	if shared > 0 {
		for p := range accountPaths {
			delete(out.confirmed, p)
			delete(out.derived, p)
		}
	}
	delete(out.confirmed, "")
	delete(out.derived, "")
	return out, nil
}

// purgeLockKey is the advisory-lock key of one connector's purge: one purge
// of a connector runs at a time (a double click, the worker and a retry).
func purgeLockKey(id uuid.UUID) string { return "authsec.connector_purge:" + id.String() }

// PurgeAWSIntegration deletes every last bit of a removed AWS connector's
// data (the header above), or resumes a purge that stopped (state purging,
// including a purge an older release marked and left unfinished). It is
// durable and resumable (wt/CONTRACT-lifecycle.md §3):
//
//  0. the row is locked, must be removed or purging, the confirm and the
//     AuthSec access policies still live elsewhere are checked, and
//     purge_started_at is COMMITTED: from here the integration reads
//     purging and connect, setup and scans are refused;
//  1. the Vault secrets are destroyed (confirmed obligations refuse the
//     purge with 503 when no store is configured);
//  2. one workspace transaction deletes everything, writes the audit row and
//     deletes the connector row last.
//
// A stop at 1 or 2 leaves it purging; the same call (a retry, the removal
// worker, cmd/purge-reconcile) finishes it. One purge of a connector runs at
// a time (advisory lock): another request answers 409 purge_in_progress.
func PurgeAWSIntegration(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, opts IntegrationPurgeOptions) (*IntegrationPurge, error) {
	graph, err := graphSchemaFor(db) // TENANT-EXEMPT: Postgres catalog only (to_regclass), no workspace rows.
	if err != nil {
		return nil, err
	}
	var out *IntegrationPurge
	err = tenancy.InWorkspace(ctx, db, ws, func(lk *gorm.DB) error {
		var held bool
		if err := lk.Raw(`SELECT pg_try_advisory_xact_lock(hashtextextended(?, 0))`, purgeLockKey(id)).Scan(&held).Error; err != nil {
			return err
		}
		if !held {
			return govErr(http.StatusConflict, IntegrationCodePurgeInProgress,
				"This integration's purge is already running; it finishes on its own. Its connection reads purging until it does.",
				map[string]any{"connector_id": id})
		}
		var perr error
		out, perr = purgeAWSIntegrationLocked(ctx, db, ws, id, graph, opts)
		return perr
	})
	if err != nil {
		notePurgeError(ctx, db, ws, id, err)
		return nil, err
	}
	return out, nil
}

// notePurgeError records on a purging row why its purge stopped (the
// lifecycle's purge.last_error), best effort.
func notePurgeError(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, err error) {
	code, msg := IntegrationCodePurgeFailed, "The purge did not finish; try again."
	var ge *GovError
	if errors.As(err, &ge) {
		switch ge.Code {
		case IntegrationCodeSecretStoreUnavailable, IntegrationCodeSecretDeleteFailed, IntegrationCodeAccessPolicyLiveElsewhere:
			code, msg = ge.Code, ge.Message
		default:
			return // a refusal of the request, not a stop of the purge
		}
	} else if errors.Is(err, repositories.ErrCloudConnectorNotFound) {
		return
	}
	if rerr := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Exec(`UPDATE cloud_connector SET purge_last_error = ?, purge_last_error_code = ?
		                 WHERE workspace_id = ? AND id = ? AND (purge_started_at IS NOT NULL OR purged_at IS NOT NULL)`,
			clipReason(msg, 1000), code, ws, id).Error
	}); rerr != nil {
		log.Printf("[integration] purge of connector %s: recording why it stopped failed: %v", id, rerr)
	}
}

// loadPurgeConnector reads the connector a purge works on (FOR UPDATE) and
// refuses one its lifecycle does not let purge (409), or one not there (404).
func loadPurgeConnector(tx *gorm.DB, ws, id uuid.UUID, confirm string) (*removedAWSConnector, error) {
	var rows []removedAWSConnector
	if err := tx.Raw(`SELECT id, scope_id, status, revoked_at, archived_at, purged_at, purge_started_at FROM cloud_connector
	                   WHERE workspace_id = ? AND id = ? AND provider = ? FOR UPDATE`, ws, id, models.CloudProviderAWS).
		Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, repositories.ErrCloudConnectorNotFound
	}
	c := &rows[0]
	if ge := LifecycleRefusal(c.lifecycle(), integrationlifecycle.ActionPurge, id); ge != nil {
		return nil, ge
	}
	if strings.TrimSpace(confirm) != c.ScopeID {
		return nil, govErr(http.StatusBadRequest, IntegrationCodeConfirmMismatch,
			"Type the integration's AWS account id to confirm the purge.", map[string]any{"field": "confirm"})
	}
	return c, nil
}

// purgeAWSWrites lists what AuthSec wrote into AWS for the records the
// purge deletes that may still be live, and refuses (409
// access_policy_live_elsewhere, nothing purged) while one is live in another
// account AuthSec still manages in ws: deleting its record would leave a
// policy in a watched account that nothing tracks any more. The rest (the
// removed account's, and an account AuthSec no longer manages) is returned
// for the receipt's left_in_aws.
func purgeAWSWrites(tx *gorm.DB, ws uuid.UUID, c *removedAWSConnector) ([]igagraph.AWSWrite, error) {
	writes, err := igagraph.PurgeAWSWrites(tx, ws, igagraph.PurgeInput{ConnectorID: c.ID, AccountID: c.ScopeID})
	if err != nil {
		return nil, fmt.Errorf("read AWS writes: %w", err)
	}
	if len(writes) == 0 {
		return nil, nil
	}
	var live []string
	if err := tx.Raw(`SELECT scope_id FROM cloud_connector WHERE workspace_id = ? AND provider = ? AND status <> ?
	                   AND purge_started_at IS NULL AND purged_at IS NULL`,
		ws, models.CloudProviderAWS, models.CloudConnectorRevoked).Scan(&live).Error; err != nil {
		return nil, err
	}
	managed := map[string]bool{}
	for _, a := range live {
		managed[a] = true
	}
	var elsewhere []igagraph.AWSWrite
	for _, w := range writes {
		if w.AccountID != c.ScopeID && managed[w.AccountID] {
			elsewhere = append(elsewhere, w)
		}
	}
	if len(elsewhere) > 0 {
		return nil, govErr(http.StatusConflict, IntegrationCodeAccessPolicyLiveElsewhere,
			fmt.Sprintf("%d AuthSec access polic%s about this account's resources may still be live in another AWS account AuthSec manages. "+
				"End them in AuthSec first (their deployments are removed from that account), then purge.",
				len(elsewhere), pick(len(elsewhere), "y", "ies")),
			map[string]any{"connector_id": c.ID, "access_policies": elsewhere})
	}
	return writes, nil
}

// pick is one when n is 1, else many (no number).
func pick(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// leftInAWS is the receipt's left_in_aws: each write and how the account
// owner removes it (AuthSec can no longer reach the account).
func leftInAWS(writes []igagraph.AWSWrite) []IntegrationLeftInAWS {
	out := make([]IntegrationLeftInAWS, 0, len(writes))
	for _, w := range writes {
		what := w.AWSPolicy
		if what == "" {
			what = "AuthSec's policy"
		}
		var how string
		switch w.Kind {
		case igagraph.AWSWriteSessionRevocation:
			how = fmt.Sprintf("In AWS account %s, detach the AuthSec session-revocation policy %s from role %s and delete it.", w.AccountID, what, w.RoleARN)
		case igagraph.AWSWriteEnforcement:
			how = fmt.Sprintf("In AWS account %s, remove the permissions boundary %s AuthSec set on role %s (restore the role's earlier boundary, if it had one).",
				w.AccountID, what, w.RoleARN)
		default:
			how = fmt.Sprintf("In AWS account %s, detach the AuthSec managed policy %s from role %s and delete the policy.", w.AccountID, what, w.RoleARN)
		}
		w := w
		resource, name, link := "iam_policy", w.AWSPolicy, awsConsoleIAMPolicy(w.AWSPolicy)
		if w.Kind == igagraph.AWSWriteEnforcement {
			resource = "permissions_boundary"
		}
		if w.AWSPolicy == "" {
			name, link = roleNameOf(w.RoleARN), awsConsoleIAMRole(w.RoleARN)
		}
		out = append(out, IntegrationLeftInAWS{AWSWrite: &w, Resource: resource, Name: name, ConsoleURL: link,
			HowToRemove: how + " AuthSec no longer manages the account, so this is the account owner's step."})
	}
	return out
}

// purgeAWSIntegrationLocked is the purge under its advisory lock (above).
func purgeAWSIntegrationLocked(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, graph bool, opts IntegrationPurgeOptions) (*IntegrationPurge, error) {
	out := &IntegrationPurge{ConnectorID: id, Deleted: map[string]int64{}, Redacted: map[string]int64{},
		Kept: map[string]int64{}, LeftInAWS: []IntegrationLeftInAWS{}, KeptWhy: map[string]string{
			"audit_events": "The audit log keeps the record that the integration was removed and purged (connector id, account id, actor, counts); it is append-only and hash-chained.",
		}}

	// 0. Purging, committed, before any secret is touched.
	var obl secretObligations
	if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		c, err := loadPurgeConnector(tx, ws, id, opts.Confirm)
		if err != nil {
			return err
		}
		if graph {
			if _, err := purgeAWSWrites(tx, ws, c); err != nil {
				return err
			}
		}
		if obl, err = purgeSecretObligations(tx, ws, id, c.ScopeID); err != nil {
			return err
		}
		return tx.Exec(`UPDATE cloud_connector SET purge_started_at = COALESCE(purge_started_at, now()),
		                       purge_last_error = '', purge_last_error_code = '', updated_at = now()
		                 WHERE workspace_id = ? AND id = ?`, ws, id).Error
	}); err != nil {
		return nil, err
	}

	// 1. The secrets, from the rows that name them (PD-2).
	if opts.Secrets == nil {
		if n := len(obl.confirmed); n > 0 {
			return nil, govErr(http.StatusServiceUnavailable, IntegrationCodeSecretStoreUnavailable,
				fmt.Sprintf("%d secret%s of the integration %s in the vault, and no secret store is configured on this server. "+
					"The purge waits (purging) until it can delete %s; try again once the vault is configured.",
					n, pick(n, "", "s"), pick(n, "is", "are"), pick(n, "it", "them")),
				map[string]any{"connector_id": id, "secrets_owed": n})
		}
	} else {
		paths := obl.all()
		for i, p := range paths {
			// Destroyed (every version and the metadata) when the client can;
			// DeleteSecret alone is a soft delete on KV v2. Destroying a
			// secret already destroyed is not an error.
			if err := secretDestroy(opts.Secrets, p); err != nil {
				log.Printf("[integration] purge of connector %s: deleting a Vault secret failed: %v", id, err)
				// What is still in the vault stays owed (integration_secret_
				// deletion), whether or not the purge is tried again.
				owed := map[string]string{}
				for _, q := range paths[i:] {
					owed[q] = obl.kind(q)
				}
				if rerr := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
					return recordSecretDeletions(tx, ws, id, owed)
				}); rerr != nil {
					log.Printf("[integration] purge of connector %s: recording the owed secret deletions failed: %v", id, rerr)
				}
				return nil, govErr(http.StatusBadGateway, IntegrationCodeSecretDeleteFailed,
					"A secret of the integration could not be deleted from the vault; the purge stopped and reads purging. Try again.",
					map[string]any{"connector_id": id})
			}
			out.SecretsDeleted++
		}
	}

	// 2. Everything else, in one transaction; the connector row last.
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		c, err := loadPurgeConnector(tx, ws, id, opts.Confirm)
		if err != nil {
			return err
		}
		out.AccountID = c.ScopeID
		if graph {
			writes, err := purgeAWSWrites(tx, ws, c)
			if err != nil {
				return err
			}
			out.LeftInAWS = leftInAWS(writes)
		}
		// The stacks and roles the account owner deployed for this
		// integration: AuthSec's roles there can only read, so deleting them
		// is the owner's step. Read before the rows that name them go; they
		// are only ever in this answer, never stored.
		setup, err := awsSetupLeftovers(tx, ws, id, c.ScopeID)
		if err != nil {
			return err
		}
		out.LeftInAWS = append(setup, out.LeftInAWS...)
		if err := tx.Exec(connectorPurgeFlag).Error; err != nil {
			return err
		}
		// The full archive first: whatever it closes is closed by the same
		// rules as a removal before it is deleted.
		archive := &IntegrationArchive{ConnectorID: id, CasesLeftOpen: []IntegrationCaseLeftOpen{}}
		if _, err := archiveAWSIntegrationTx(tx, ws, id, c, opts.Actor, graph, archive); err != nil {
			return fmt.Errorf("archive: %w", err)
		}
		out.Archive = archive
		if err := purgeIntegrationTx(tx, ws, id, c.ScopeID, graph, out); err != nil {
			return err
		}
		out.PurgedAt = time.Now().UTC()
		kind, by := models.GovActorSystem, "integration_purge"
		if opts.Actor != nil {
			kind, by = models.GovActorUser, opts.Actor.String()
		}
		// PD-3: the connector id and counts only.
		if err := appendGovEvent(tx, ws, GovEventIntegrationPurged, kind, by, govEventRefs{}, map[string]any{
			"connector_id": id, "deleted": out.Deleted, "redacted": out.Redacted, "secrets_deleted": out.SecretsDeleted,
			"left_in_aws": len(out.LeftInAWS),
		}); err != nil {
			return err
		}
		a := opts.Audit
		if opts.Actor != nil {
			a.UserID = *opts.Actor
		}
		out.AuditEventID, err = writeAuditEvent(tx, ws, a, "purge", "cloud_connector", id.String(), http.StatusOK, nil, map[string]any{
			"connector_id": id, "account_id": c.ScopeID, "deleted": out.Deleted, "redacted": out.Redacted,
			"secrets_deleted": out.SecretsDeleted, "left_in_aws": len(out.LeftInAWS),
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// purgeSet is what the purge reads before it deletes anything: the
// integration's rows and the records that hang off them, by id.
type purgeSet struct {
	p     map[string]any
	ids   []uuid.UUID
	plan  *purgeAgentPlan
	dagts []uuid.UUID
}

func (s *purgeSet) collect(tx *gorm.DB, key, sql string) error {
	var got []uuid.UUID
	if err := tx.Raw(sql, s.p).Scan(&got).Error; err != nil {
		return fmt.Errorf("collect %s: %w", key, err)
	}
	s.p[key] = uuidArrayParam(got)
	s.ids = append(s.ids, got...)
	return nil
}

// mentions is igagraph.MentionsSQL bound to the purge's parameters.
func mentions(text string) string { return igagraph.MentionsSQL(text) }

// purgeIntegrationTx deletes the integration's rows on tx, in an order that
// respects every key. Every statement is bound to the workspace (@ws, which
// tx's RLS enforces too).
func purgeIntegrationTx(tx *gorm.DB, ws, id uuid.UUID, account string, graph bool, out *IntegrationPurge) error {
	s := &purgeSet{p: map[string]any{"ws": ws, "conn": id, "acct": account, "arn": ":" + account + ":", "qacct": `"` + account + `"`}}
	collects := []struct{ key, sql string }{
		{"alerts", `SELECT id FROM agent_alert WHERE workspace_id = @ws AND connector_id = @conn`},
		{"identities", `SELECT id FROM cloud_identity WHERE workspace_id = @ws AND connector_id = @conn
		                UNION SELECT identity_id FROM agent_alert WHERE workspace_id = @ws AND connector_id = @conn AND identity_id IS NOT NULL`},
		// A case is wholly the integration's when every alert in it, and every
		// call a person pinned to it, is.
		{"cases", `SELECT c.id FROM agent_case c WHERE c.workspace_id = @ws
		           AND (EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
		                         WHERE ca.workspace_id = c.workspace_id AND ca.case_id = c.id AND a.connector_id = @conn)
		                OR EXISTS (SELECT 1 FROM ` + agentCasePinSQL + ` WHERE p.workspace_id = c.workspace_id AND p.case_id = c.id
		                            AND e.connector_id = @conn))
		           AND NOT EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
		                            WHERE ca.workspace_id = c.workspace_id AND ca.case_id = c.id AND a.connector_id IS DISTINCT FROM @conn)
		           AND NOT EXISTS (SELECT 1 FROM ` + agentCasePinSQL + ` WHERE p.workspace_id = c.workspace_id AND p.case_id = c.id
		                            AND e.connector_id IS DISTINCT FROM @conn)`},
		{"containments", `SELECT id FROM agent_containment WHERE workspace_id = @ws AND connector_id = @conn`},
		{"leaked", `SELECT id FROM agent_leaked_key WHERE workspace_id = @ws AND connector_id = @conn`},
		{"remediations", `SELECT id FROM agent_remediation WHERE workspace_id = @ws
		                  AND (connector_id = @conn OR case_id = ANY(CAST(@cases AS uuid[])) OR position(@arn in target_ref) > 0)`},
		{"exposures", `SELECT id FROM exposure WHERE workspace_id = @ws AND connector_id = @conn`},
		{"findings", `SELECT id FROM agent_finding WHERE workspace_id = @ws AND connector_id = @conn`},
		{"suggestions", `SELECT id FROM agent_suggestion WHERE workspace_id = @ws AND connector_id = @conn`},
		{"overrides", `SELECT id FROM agent_label_override WHERE workspace_id = @ws AND connector_id = @conn`},
		{"bindings", `SELECT id FROM cloud_enforcement_binding WHERE workspace_id = @ws AND connector_id = @conn
		              UNION SELECT id FROM cloud_remediation_binding WHERE workspace_id = @ws AND connector_id = @conn`},
		{"capstates", `SELECT id FROM agent_capability_state WHERE workspace_id = @ws
		               AND (connector_id = @conn OR (scope_kind = 'account' AND estate_scope = @acct))`},
		{"dagents", `SELECT id FROM discovered_agents WHERE workspace_id = @ws AND source = 'aws' AND metadata->>'connector_id' = CAST(@conn AS text)`},
	}
	for _, c := range collects {
		if err := s.collect(tx, c.key, c.sql); err != nil {
			return err
		}
	}
	var keys []string
	if err := tx.Raw(`SELECT k FROM (SELECT access_key_id AS k FROM agent_leaked_key WHERE workspace_id = @ws AND connector_id = @conn
	                    UNION SELECT unnest(access_key_ids) FROM agent_alert WHERE workspace_id = @ws AND connector_id = @conn
	                    UNION SELECT access_key_id FROM agent_alert WHERE workspace_id = @ws AND connector_id = @conn) x WHERE k <> ''`, s.p).
		Scan(&keys).Error; err != nil {
		return fmt.Errorf("collect keys: %w", err)
	}
	s.p["keys"] = pq.Array(keys)
	// The policy documents its collection read (content-addressed per
	// workspace: deleted once nothing else names them).
	var docs []string
	if err := tx.Raw(`SELECT o.document_hash FROM cloud_resource_policy_observation o
	                   JOIN cloud_scan_run r ON r.workspace_id = o.workspace_id AND r.id = o.scan_run_id
	                  WHERE o.workspace_id = @ws AND r.connector_id = @conn AND o.document_hash IS NOT NULL
	                  UNION SELECT document_hash FROM cloud_policy WHERE workspace_id = @ws AND connector_id = @conn AND document_hash IS NOT NULL`, s.p).
		Scan(&docs).Error; err != nil {
		return fmt.Errorf("collect documents: %w", err)
	}
	s.p["docs"] = pq.Array(docs)
	plan, err := planAgentPurge(tx, ws, id, account)
	if err != nil {
		return fmt.Errorf("plan agents: %w", err)
	}
	s.plan = plan
	s.ids = append(s.ids, plan.Only...)
	s.p["agents"] = uuidArrayParam(plan.Only)
	s.p["ids"] = idTextArray(id, s.ids)
	// Asks about any of it.
	if err := s.collect(tx, "asks", `SELECT id FROM agent_ask WHERE workspace_id = @ws
	     AND (agent_id = ANY(CAST(@agents AS uuid[])) OR case_id = ANY(CAST(@cases AS uuid[]))
	          OR about_id = ANY(CAST(@ids AS text[])) OR (about_kind = 'key' AND about_id = ANY(CAST(@keys AS text[])))
	          OR `+mentions(`dedupe_key || ' ' || context::text`)+`)`); err != nil {
		return err
	}
	var dagents []uuid.UUID
	if err := tx.Raw(`SELECT unnest(CAST(@dagents AS uuid[]))`, s.p).Scan(&dagents).Error; err != nil {
		return err
	}

	// The graph and governance (the IGA side names its own tables).
	if graph {
		res, err := igagraph.PurgeConnector(tx, ws, igagraph.PurgeInput{ConnectorID: id, AccountID: account,
			Agents: plan.Only, DiscoveredAgents: dagents})
		if err != nil {
			return err
		}
		addCounts(out.Deleted, res.Deleted)
		addCounts(out.Redacted, res.Redacted)
		s.ids = append(s.ids, res.IDs...)
	}
	s.p["ids"] = idTextArray(id, s.ids)

	count := func(table string, n int64) {
		if n > 0 {
			out.Deleted[table] += n
		}
	}
	run := func(steps []purgeStep) error {
		for _, st := range steps {
			if purgeMayLack[st.table] {
				if ok, err := repositories.HasRelation(tx, st.table); err != nil {
					return fmt.Errorf("purge %s: %w", st.table, err)
				} else if !ok {
					continue
				}
			}
			res := tx.Exec(st.sql, s.p)
			if res.Error != nil {
				return fmt.Errorf("purge %s: %w", st.table, res.Error)
			}
			if strings.HasSuffix(st.table, "+redacted") {
				if res.RowsAffected > 0 {
					out.Redacted[strings.TrimSuffix(st.table, "+redacted")] += res.RowsAffected
				}
				continue
			}
			count(st.table, res.RowsAffected)
		}
		return nil
	}
	if err := run(secopsPurgeSteps); err != nil {
		return err
	}
	if err := applyAgentPurge(tx, ws, plan, func(table string, n int64) {
		if table == "agent_merged_into_cleared" {
			if n > 0 {
				out.Redacted["agent"] += n
			}
			return
		}
		count(table, n)
	}); err != nil {
		return fmt.Errorf("purge agents: %w", err)
	}
	if err := run(cloudPurgeSteps); err != nil {
		return err
	}
	if graph {
		del, red, err := igagraph.PurgeRecordsMentioning(tx, ws, id, account, s.ids)
		if err != nil {
			return err
		}
		addCounts(out.Deleted, del)
		addCounts(out.Redacted, red)
	}
	res := tx.Exec(`DELETE FROM cloud_connector WHERE workspace_id = @ws AND id = @conn`, s.p)
	if res.Error != nil {
		return fmt.Errorf("purge cloud_connector: %w", res.Error)
	}
	count("cloud_connector", res.RowsAffected)
	for k, v := range out.Deleted {
		if v == 0 {
			delete(out.Deleted, k)
		}
	}
	return nil
}

// purgeStep is one statement of the purge: table is the count's key (a
// "+redacted" suffix counts it as redacted), sql the statement with named
// parameters (purgeIntegrationTx).
type purgeStep struct {
	table string
	sql   string
}

// purgeMayLack are tables a database may still be without: there is then
// nothing to delete, and the rest of the purge must still run.
var purgeMayLack = map[string]bool{"agent_tracking_work": true} // 556

// secopsPurgeSteps delete the agent-runtime records of the integration,
// children before parents. Asks, containments, fixes and leaked keys before
// cases and alerts; evidence pins before the evidence.
var secopsPurgeSteps = []purgeStep{
	// Evidence pins of the integration's alerts and events, in any case.
	{"agent_case_evidence", `DELETE FROM agent_case_evidence p WHERE p.workspace_id = @ws
	   AND (p.alert_id = ANY(CAST(@alerts AS uuid[])) OR p.case_id = ANY(CAST(@cases AS uuid[]))
	        OR EXISTS (SELECT 1 FROM agent_evidence_event e WHERE e.workspace_id = p.workspace_id AND e.connector_id = @conn
	                     AND e.source = p.source AND e.event_id = p.event_id))`},
	// Asks (events, with migration 425's flag, and external tickets cascade).
	{"agent_ask", `DELETE FROM agent_ask WHERE workspace_id = @ws AND id = ANY(CAST(@asks AS uuid[]))`},
	{"agent_ask_external", `DELETE FROM agent_ask_external WHERE workspace_id = @ws AND case_id = ANY(CAST(@cases AS uuid[]))`},
	{"agent_containment_release_request", `DELETE FROM agent_containment_release_request WHERE workspace_id = @ws
	   AND (containment_id = ANY(CAST(@containments AS uuid[])) OR case_id = ANY(CAST(@cases AS uuid[])))`},
	{"agent_containment_hold", `DELETE FROM agent_containment_hold WHERE workspace_id = @ws
	   AND (containment_id = ANY(CAST(@containments AS uuid[])) OR case_id = ANY(CAST(@cases AS uuid[])))`},
	{"agent_leaked_key_stop", `DELETE FROM agent_leaked_key_stop WHERE workspace_id = @ws
	   AND (leaked_key_id = ANY(CAST(@leaked AS uuid[])) OR containment_id = ANY(CAST(@containments AS uuid[])))`},
	{"agent_leaked_key", `DELETE FROM agent_leaked_key WHERE workspace_id = @ws AND id = ANY(CAST(@leaked AS uuid[]))`},
	{"agent_containment_step", `DELETE FROM agent_containment_step WHERE workspace_id = @ws AND containment_id = ANY(CAST(@containments AS uuid[]))`},
	{"agent_containment", `DELETE FROM agent_containment WHERE workspace_id = @ws AND id = ANY(CAST(@containments AS uuid[]))`},
	{"agent_remediation_step", `DELETE FROM agent_remediation_step WHERE workspace_id = @ws AND remediation_id = ANY(CAST(@remediations AS uuid[]))`},
	{"agent_remediation", `DELETE FROM agent_remediation WHERE workspace_id = @ws AND id = ANY(CAST(@remediations AS uuid[]))`},
	// Cases wholly the integration's (notes -- migration 425's flag --, links,
	// suggestions and holds cascade); a case with another integration's
	// alerts stays without this one's (PD-5).
	{"agent_case_note", `DELETE FROM agent_case_note WHERE workspace_id = @ws AND case_id = ANY(CAST(@cases AS uuid[]))`},
	{"agent_case_link", `DELETE FROM agent_case_link WHERE workspace_id = @ws
	   AND (case_id = ANY(CAST(@cases AS uuid[])) OR other_case_id = ANY(CAST(@cases AS uuid[])))`},
	{"agent_case_suggestion", `DELETE FROM agent_case_suggestion WHERE workspace_id = @ws
	   AND (alert_id = ANY(CAST(@alerts AS uuid[])) OR case_id = ANY(CAST(@cases AS uuid[])))`},
	{"agent_case_alert", `DELETE FROM agent_case_alert WHERE workspace_id = @ws
	   AND (alert_id = ANY(CAST(@alerts AS uuid[])) OR case_id = ANY(CAST(@cases AS uuid[])))`},
	{"agent_case", `DELETE FROM agent_case WHERE workspace_id = @ws AND id = ANY(CAST(@cases AS uuid[]))`},
	// Alerts and what hangs off them.
	{"agent_alert_transition", `DELETE FROM agent_alert_transition WHERE workspace_id = @ws AND alert_id = ANY(CAST(@alerts AS uuid[]))`},
	{"agent_alert_delivery", `DELETE FROM agent_alert_delivery WHERE workspace_id = @ws AND alert_id = ANY(CAST(@alerts AS uuid[]))`},
	{"agent_alert", `DELETE FROM agent_alert WHERE workspace_id = @ws AND id = ANY(CAST(@alerts AS uuid[]))`},
	// Detection state of its identities, keys and ARNs; suppressions and
	// declared automation scoped to it.
	{"agent_alert_baseline", `DELETE FROM agent_alert_baseline WHERE workspace_id = @ws AND identity_id = ANY(CAST(@identities AS uuid[]))`},
	{"agent_alert_event_seen", `DELETE FROM agent_alert_event_seen WHERE workspace_id = @ws AND identity_id = ANY(CAST(@identities AS uuid[]))`},
	{"agent_detect_state", `DELETE FROM agent_detect_state d WHERE d.workspace_id = @ws
	   AND (d.scope_id = ANY(CAST(@identities AS uuid[])) OR position(@arn in d.key) > 0
	        OR EXISTS (SELECT 1 FROM unnest(CAST(@keys AS text[])) k WHERE position(k in d.key) > 0))`},
	{"agent_alert_suppression", `DELETE FROM agent_alert_suppression WHERE workspace_id = @ws
	   AND (identity_id = ANY(CAST(@identities AS uuid[])) OR position(@arn in principal_pattern) > 0)`},
	{"agent_automation_identity", `DELETE FROM agent_automation_identity WHERE workspace_id = @ws AND position(@arn in principal_pattern) > 0`},
	{"agent_declared_policy", `DELETE FROM agent_declared_policy WHERE workspace_id = @ws AND identity_id = ANY(CAST(@identities AS uuid[]))`},
	// Runtime evidence, activity and their cursors.
	{"agent_evidence_event", `DELETE FROM agent_evidence_event WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_tracking_decision", `DELETE FROM agent_tracking_decision WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_tracking_work", `DELETE FROM agent_tracking_work WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_activity_event", `DELETE FROM agent_activity_event WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_activity_cursor", `DELETE FROM agent_activity_cursor WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_dns_lookup", `DELETE FROM agent_dns_lookup WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_flow_summary", `DELETE FROM agent_flow_summary WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_guardduty_finding", `DELETE FROM agent_guardduty_finding WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_event_seen", `DELETE FROM agent_event_seen WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_live_event_seen", `DELETE FROM agent_live_event_seen WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_trail_backfill", `DELETE FROM agent_trail_backfill WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_capability_declaration", `DELETE FROM agent_capability_declaration WHERE workspace_id = @ws
	   AND capability_state_id = ANY(CAST(@capstates AS uuid[]))`},
	{"agent_capability_state", `DELETE FROM agent_capability_state WHERE workspace_id = @ws AND id = ANY(CAST(@capstates AS uuid[]))`},
	{"source_heartbeat", `DELETE FROM source_heartbeat WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_poll_exclusion", `DELETE FROM agent_poll_exclusion WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_poll_pending_event", `DELETE FROM agent_poll_pending_event WHERE workspace_id = @ws AND connector_id = @conn`},
	// Who decides for the account; hygiene findings about its keys.
	{"responder_group_scope", `DELETE FROM responder_group_scope WHERE workspace_id = @ws AND scope_kind = 'account' AND scope_ref = @acct`},
	{"agent_hygiene_finding", `DELETE FROM agent_hygiene_finding h WHERE h.workspace_id = @ws
	   AND (h.subject->>'connector_id' = CAST(@conn AS text) OR h.subject_key = ANY(CAST(@keys AS text[])) OR ` + igagraph.MentionsSQL(`h.subject::text`) + `)`},
	// The flow-log groups it named stay in the settings without it.
	{"agent_join_setting+redacted", `UPDATE agent_join_setting j
	   SET flow_log_groups = COALESCE((SELECT jsonb_agg(e) FROM jsonb_array_elements(j.flow_log_groups) e
	                                    WHERE e->>'connector_id' IS DISTINCT FROM CAST(@conn AS text)), '[]'::jsonb),
	       version = j.version + 1, updated_at = now()
	 WHERE j.workspace_id = @ws AND jsonb_typeof(j.flow_log_groups) = 'array'
	   AND EXISTS (SELECT 1 FROM jsonb_array_elements(j.flow_log_groups) e WHERE e->>'connector_id' = CAST(@conn AS text))`},
	// Findings, suggestions, exposures and label corrections.
	{"agent_suggestion", `DELETE FROM agent_suggestion WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_finding", `DELETE FROM agent_finding WHERE workspace_id = @ws AND connector_id = @conn`},
	{"exposure", `DELETE FROM exposure WHERE workspace_id = @ws AND connector_id = @conn`},
	{"exposure_scan_state", `DELETE FROM exposure_scan_state WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_label_override", `DELETE FROM agent_label_override WHERE workspace_id = @ws AND connector_id = @conn`},
	// Approvals waiting on any of it, and reviews due about it.
	{"pending_change", `DELETE FROM pending_change pc WHERE pc.workspace_id = @ws
	   AND (` + igagraph.MentionsSQL(`pc.target_ref || ' ' || pc.payload::text`) + `)`},
	{"agent_pending_change", `DELETE FROM agent_pending_change pc WHERE pc.workspace_id = @ws
	   AND (CAST(pc.subject_id AS text) = ANY(CAST(@ids AS text[])) OR ` + igagraph.MentionsSQL(`pc.payload::text`) + `)`},
	{"governance_review_overdue", `DELETE FROM governance_review_overdue WHERE workspace_id = @ws
	   AND CAST(item_id AS text) = ANY(CAST(@ids AS text[]))`},
	// Stream and binding records.
	{"agent_event_stream", `DELETE FROM agent_event_stream WHERE workspace_id = @ws AND connector_id = @conn`},
	{"agent_ingest_secret", `DELETE FROM agent_ingest_secret WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_enforcement_binding", `DELETE FROM cloud_enforcement_binding WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_remediation_binding", `DELETE FROM cloud_remediation_binding WHERE workspace_id = @ws AND connector_id = @conn`},
	// What AuthSec's own event-stream stacks created there (451, AS-260).
	{"aws_managed_resource", `DELETE FROM aws_managed_resource WHERE workspace_id = @ws AND connector_id = @conn`},
	// The unified onboarding requests that connected this account (450):
	// their account id and stack ids are the account's.
	{"aws_onboarding_request", `DELETE FROM aws_onboarding_request WHERE workspace_id = @ws
	   AND (connector_id = @conn OR reserved_connector_id = @conn)`},
	// Its test-connection runs (455, P3 health).
	{"aws_connection_test", `DELETE FROM aws_connection_test WHERE workspace_id = @ws AND connector_id = @conn`},
	// The removal's secret deletions (migration 420): every one is done by
	// now -- the purge destroyed what was still owed before this
	// transaction, or there is no vault (nothing to destroy).
	{"integration_secret_deletion", `DELETE FROM integration_secret_deletion WHERE workspace_id = @ws AND connector_id = @conn`},
}

// cloudPurgeSteps delete the collected model, children first, then the
// runs (nothing in the graph cites them any more), the schedule and the
// discovered-agent mirror rows.
var cloudPurgeSteps = []purgeStep{
	{"discovered_agent_events", `DELETE FROM discovered_agent_events WHERE workspace_id = @ws AND discovered_agent_id = ANY(CAST(@dagents AS uuid[]))`},
	{"discovered_agents", `DELETE FROM discovered_agents WHERE workspace_id = @ws AND id = ANY(CAST(@dagents AS uuid[]))`},
	{"cloud_resource_policy_observation", `DELETE FROM cloud_resource_policy_observation WHERE workspace_id = @ws
	   AND scan_run_id IN (SELECT id FROM cloud_scan_run WHERE workspace_id = @ws AND connector_id = @conn)`},
	{"cloud_resource_policy_coverage", `DELETE FROM cloud_resource_policy_coverage WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_resource_policy_read", `DELETE FROM cloud_resource_policy_read WHERE workspace_id = @ws AND connector_id = @conn`},
	// Content-addressed policy documents nothing names any more.
	{"cloud_policy_document", `DELETE FROM cloud_policy_document d WHERE d.workspace_id = @ws
	   AND NOT EXISTS (SELECT 1 FROM cloud_resource_policy_observation o WHERE o.workspace_id = d.workspace_id AND o.document_hash = d.document_hash)
	   AND d.document_hash = ANY(CAST(@docs AS text[]))
	   AND NOT EXISTS (SELECT 1 FROM cloud_policy p WHERE p.workspace_id = d.workspace_id AND p.connector_id <> @conn AND p.document_hash = d.document_hash)`},
	{"cloud_cognito_identity_pool_role", `DELETE FROM cloud_cognito_identity_pool_role WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_cognito_identity_pool", `DELETE FROM cloud_cognito_identity_pool WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_cognito_user_pool", `DELETE FROM cloud_cognito_user_pool WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_s3_public_access", `DELETE FROM cloud_s3_public_access WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_usage", `DELETE FROM cloud_usage WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_permission", `DELETE FROM cloud_permission WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_assume_edge", `DELETE FROM cloud_assume_edge WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_secret", `DELETE FROM cloud_secret WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_group_membership", `DELETE FROM cloud_group_membership WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_policy_attachment", `DELETE FROM cloud_policy_attachment WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_observation", `DELETE FROM cloud_observation WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_policy", `DELETE FROM cloud_policy WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_workload", `DELETE FROM cloud_workload WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_resource", `DELETE FROM cloud_resource WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_identity", `DELETE FROM cloud_identity WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_scan_checkpoint", `DELETE FROM cloud_scan_checkpoint WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_trail_cursor", `DELETE FROM cloud_trail_cursor WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_dns_cursor", `DELETE FROM cloud_dns_cursor WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_trail_seen_event", `DELETE FROM cloud_trail_seen_event WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_scan_schedule", `DELETE FROM cloud_scan_schedule WHERE workspace_id = @ws AND connector_id = @conn`},
	{"cloud_scan_run", `DELETE FROM cloud_scan_run WHERE workspace_id = @ws AND connector_id = @conn`},
}

// idTextArray is the connector id and ids as a text[] parameter (@ids).
func idTextArray(conn uuid.UUID, ids []uuid.UUID) any {
	out := make([]string, 0, len(ids)+1)
	out = append(out, conn.String())
	for _, id := range ids {
		out = append(out, id.String())
	}
	return pq.Array(out)
}

// uuidArrayParam is ids as a Postgres uuid[] parameter (empty, never NULL).
func uuidArrayParam(ids []uuid.UUID) any {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return pq.Array(out)
}

func addCounts(dst, src map[string]int64) {
	for k, v := range src {
		if v > 0 {
			dst[k] += v
		}
	}
}

// ErrIntegrationSecretDelete reports whether err is the purge's refusal for
// a Vault failure.
func ErrIntegrationSecretDelete(err error) bool {
	var ge *GovError
	return errors.As(err, &ge) && ge.Code == IntegrationCodeSecretDeleteFailed
}
