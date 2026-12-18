// Package integrationlifecycle is the ONE derivation of an AWS integration's
// lifecycle and of what may be done with it (review of PR #124, §13; contract
// wt/CONTRACT-lifecycle.md). Every route that answers a connection and every
// guard that decides whether setup, scan, reconnect or purge is allowed reads
// it; the console renders it and never derives lifecycle on its own.
//
//	connected -> access_lost (auth fails) -> connected (access restored)
//	connected|access_lost -> removing (remove) -> removed (archive committed)
//	removed -> connected (reconnect, same connector id)
//	removed -> purging (purge confirmed) -> purged (row deleted: 404)
//
// A connection made after a completed purge starts a new lifecycle (a new
// connector id). Purged is never a state of a row: the row is gone. A row
// whose purge started (purge_started_at) or that an older purge marked
// (purged_at, before 2026-12-15) is purging until today's purge deletes it.
//
// Pure: no database, no clock. Callers pass what they read.
package integrationlifecycle

import "time"

// States.
const (
	Connected  = "connected"
	AccessLost = "access_lost"
	Removing   = "removing"
	Removed    = "removed"
	Purging    = "purging"
	// Purged is the end of a lifecycle: the row is gone. No row ever reads
	// it; it names the transition in documents and receipts.
	Purged = "purged"
)

// Capability values.
const (
	Yes = "yes"
	No  = "no"

	InventoryStale = "stale" // current_inventory while access is lost: shown, labelled

	ScanRecovery = "recovery" // scan while access is lost: a scan re-checks access

	RemoveRetry = "retry" // remove while removing: a repeat removal finishes it

	ReconnectUpdate = "update" // reconnect while connected: the same row is updated
	ReconnectFresh  = "fresh"  // connect when no row exists (after a completed purge)

	PurgeWait  = "wait"  // purge while removing
	PurgeRetry = "retry" // purge while purging: the same request resumes it

	ArchiveNone          = "none"
	ArchiveTransitioning = "transitioning"
	ArchiveRestricted    = "restricted"
)

// Input is what the derivation reads from a cloud_connector row and its
// access state. AccessLost is the /connections access-lost rule (the newest
// scans could not assume the role or were denied everywhere); a connector in
// status error reads access_lost by itself.
type Input struct {
	Status         string
	RevokedAt      *time.Time
	ArchivedAt     *time.Time
	PurgedAt       *time.Time
	PurgeStartedAt *time.Time
	PurgeLastError string
	PurgeErrorCode string
	AccessLost     bool
}

// Capabilities is what may be done with the integration now (§13 matrix).
type Capabilities struct {
	Listed           bool   `json:"listed"`
	CurrentInventory string `json:"current_inventory"`
	Scan             string `json:"scan"`
	Setup            string `json:"setup"`
	Remove           string `json:"remove"`
	Reconnect        string `json:"reconnect"`
	Purge            string `json:"purge"`
	ArchivedData     string `json:"archived_data"`
	AuditHistory     bool   `json:"audit_history"`
}

// PurgeStatus is the progress of a purge (state purging only).
type PurgeStatus struct {
	StartedAt *time.Time `json:"started_at"`
	// Historical: an older purge (before 2026-12-15) marked the row purged
	// and left data; today's purge (a retry) finishes it.
	Historical    bool   `json:"historical"`
	LastError     string `json:"last_error"`
	LastErrorCode string `json:"last_error_code"`
}

// Lifecycle is the lifecycle object every AWS connection answer carries.
type Lifecycle struct {
	State        string       `json:"state"`
	Since        *time.Time   `json:"since"`
	Capabilities Capabilities `json:"capabilities"`
	Purge        *PurgeStatus `json:"purge"`
}

// statusRevoked and statusError are cloud_connector.status values (the
// models constants; repeated here so the package has no dependency).
const (
	statusRevoked = "revoked"
	statusError   = "error"
)

// Of derives the lifecycle of one connector row.
func Of(in Input) Lifecycle {
	var l Lifecycle
	switch {
	case in.PurgeStartedAt != nil || in.PurgedAt != nil:
		l.State = Purging
		l.Since = in.PurgeStartedAt
		if l.Since == nil {
			l.Since = in.PurgedAt
		}
		l.Purge = &PurgeStatus{StartedAt: in.PurgeStartedAt, Historical: in.PurgeStartedAt == nil,
			LastError: in.PurgeLastError, LastErrorCode: in.PurgeErrorCode}
	case in.Status == statusRevoked && in.ArchivedAt == nil:
		l.State, l.Since = Removing, in.RevokedAt
	case in.Status == statusRevoked:
		l.State, l.Since = Removed, in.ArchivedAt
	case in.Status == statusError || in.AccessLost:
		l.State = AccessLost
	default:
		l.State = Connected
	}
	l.Capabilities = CapabilitiesOf(l.State)
	return l
}

// CapabilitiesOf is the §13 matrix row of a state.
func CapabilitiesOf(state string) Capabilities {
	c := Capabilities{Listed: true, AuditHistory: true, CurrentInventory: No, Scan: No, Setup: No,
		Remove: No, Reconnect: No, Purge: No, ArchivedData: ArchiveNone}
	switch state {
	case Connected:
		c.CurrentInventory, c.Scan, c.Setup, c.Remove, c.Reconnect = Yes, Yes, Yes, Yes, ReconnectUpdate
	case AccessLost:
		c.CurrentInventory, c.Scan, c.Setup, c.Remove, c.Reconnect = InventoryStale, ScanRecovery, Yes, Yes, Yes
	case Removing:
		c.Remove, c.Purge, c.ArchivedData = RemoveRetry, PurgeWait, ArchiveTransitioning
	case Removed:
		c.Reconnect, c.Purge, c.ArchivedData = Yes, Yes, Yes
	case Purging:
		c.Purge, c.ArchivedData = PurgeRetry, ArchiveRestricted
	case Purged:
		c.Listed, c.Reconnect = false, ReconnectFresh
	}
	return c
}

// Live reports whether the integration collects (connected or access lost).
func (l Lifecycle) Live() bool { return l.State == Connected || l.State == AccessLost }

// PurgeAvailable is the compatibility purge_available flag: a purge may be
// asked for (removed) or resumed (purging).
func (l Lifecycle) PurgeAvailable() bool {
	return l.Capabilities.Purge == Yes || l.Capabilities.Purge == PurgeRetry
}

// Action is something a route asks the lifecycle for.
type Action string

// Actions the guards check.
const (
	ActionScan      Action = "scan"
	ActionSetup     Action = "setup"
	ActionReconnect Action = "reconnect"
	ActionPurge     Action = "purge"
)

// Refusal codes (stable, contract §6).
const (
	CodeNotRemoved      = "integration_not_removed"
	CodeRemoving        = "integration_removing"
	CodeRemoved         = "integration_removed"
	CodePurging         = "integration_purging"
	CodePurgeIncomplete = "purge_incomplete"
)

// Refusal is why an action is not allowed in the current state: a stable
// code and a sentence for a person. Zero (Code "") means allowed.
type Refusal struct {
	Code    string
	Message string
}

// Allowed is the refusal of action in l's state; the zero Refusal when it is
// allowed.
func (l Lifecycle) Allowed(a Action) Refusal {
	c := l.Capabilities
	switch a {
	case ActionScan:
		if c.Scan != No {
			return Refusal{}
		}
	case ActionSetup:
		if c.Setup != No {
			return Refusal{}
		}
	case ActionReconnect:
		if c.Reconnect != No {
			return Refusal{}
		}
		switch l.State {
		case Removing:
			return Refusal{CodeRemoving, "The integration is still being removed; connect the account again once the removal finishes (within 15 minutes)."}
		case Purging:
			return Refusal{CodePurgeIncomplete, "The purge of this account's earlier integration has not finished. Finish it (purge again) before connecting the account; the new connection then starts clean."}
		}
	case ActionPurge:
		if c.Purge == Yes || c.Purge == PurgeRetry {
			return Refusal{}
		}
		if l.State == Removing {
			return Refusal{CodeRemoving, "The integration is still being removed; purge it once the removal finishes (within 15 minutes), or remove it again."}
		}
		return Refusal{CodeNotRemoved, "Remove the integration first: its data is purged only after collection has stopped."}
	}
	switch l.State {
	case Removing:
		return Refusal{CodeRemoving, "The integration is being removed; nothing can be changed or scanned on it."}
	case Removed:
		return Refusal{CodeRemoved, "The integration was removed; reconnect the account first."}
	case Purging:
		return Refusal{CodePurging, "The integration's data is being purged; nothing can be changed or scanned on it."}
	}
	return Refusal{"integration_unavailable", "This action is not available for the integration now."}
}
