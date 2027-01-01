package services

import (
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	repositories "github.com/authsec-ai/authsec/repository"
)

// Schema gates of the agent runtime visibility parts. Like every IGA part
// they serve once their own schema verifies and fail closed, with the reason
// in /api/iga/v1/capabilities, until then; there is no switch. A verification
// is cached and, until it passes, retried at most once a minute.

const (
	// AgentAlertsSchemaHead names the migrations alerts need: 150, rule
	// versions (164), the lifecycle (165), suppressions (166), and SecOps
	// C4's detections for every principal (271) and GuardDuty findings and
	// the indicator feed (272), automation declarations (335), scoped
	// suppressions and the cap for every rule (336, L2), and historical and
	// recurring alerts (390), one alert per workload pattern (555), and
	// R-UNUSUAL-ACTION (578), the credential abuse rules (579), R-SLOW-SPREAD (580) and
	// suppressions of Azure and Google Cloud callers (583), and declared
	// policies (584).
	AgentAlertsSchemaHead = "150, 164, 165, 166, 271, 272, 335, 336, 390, 555, 578, 579, 580, 583, 584"
	// AgentCasesSchemaHead names the migrations cases need (over 150): the
	// cases (186), the stops' proof state (193), the alerts' credentials
	// (271), correlation with confidence (285), suggested links (286,
	// SecOps C5), the case revision (345, the close rule), each alert's
	// outcome when it joined its case (360, N3) and historical alerts, which
	// the cluster worker never places (390).
	AgentCasesSchemaHead = "186, 193, 271, 285, 286, 345, 360, 390"
	// AgentRuntimeSchemaHead names the migrations the runtime (inference,
	// suggestions, findings, event stream, CloudTrail cursor) needs.
	AgentRuntimeSchemaHead = "147, 148, 149, 160, 161"

	// GovCodeAgentAlertsUnavailable and GovCodeAgentRuntimeUnavailable are the
	// 503 codes of the alert routes and the runtime routes.
	GovCodeAgentAlertsUnavailable  = "agent_alerts_unavailable"
	GovCodeAgentRuntimeUnavailable = "agent_runtime_unavailable"
	// GovCodeAgentCasesUnavailable is the 503 code of the case routes.
	GovCodeAgentCasesUnavailable = "agent_cases_unavailable"
)

var agentAlertsSchemaRelations = []string{"agent_alert", "agent_alert_siem_endpoint", "agent_alert_delivery",
	"agent_alert_baseline", "agent_alert_setting", "agent_alert_event_seen", "agent_detection_rule_version",
	"agent_alert_transition", "agent_alert_suppression", "agent_detect_state", "agent_guardduty_finding", "agent_indicator_feed",
	"agent_automation_identity", "agent_declared_policy"}

var agentCasesSchemaRelations = []string{"agent_alert", "agent_case", "agent_case_alert", "agent_case_link",
	"agent_case_note", "agent_case_evidence", "agent_case_suggestion"}

var agentRuntimeSchemaRelations = []string{"cloud_trail_cursor", "cloud_trail_seen_event", "agent_suggestion", "agent_finding",
	"agent_event_stream", "agent_event_seen"}

type agentSchemaGate struct {
	mu        sync.Mutex
	head      string
	relations []string
	columns   [][2]string // {table, column} a relation check cannot prove
	// checks are CHECK constraints whose definition must contain a text
	// ({table, constraint, text}): a widened constraint a column check
	// cannot prove (355's record_version 3).
	checks [][3]string
	ok     bool
	reason string
	at     time.Time
	logged string // the reason last logged, so a wait logs once
}

var (
	agentAlertsGate = &agentSchemaGate{head: AgentAlertsSchemaHead, relations: agentAlertsSchemaRelations,
		columns: [][2]string{{"agent_alert", "reopen_count"}, {"agent_alert", "suppressed_by"}, {"agent_alert", "access_key_ids"},
			{"agent_alert", "coverage_state"}, {"agent_alert", "over_cap_count"}, {"agent_alert", "automation_id"},
			{"agent_alert_suppression", "principal_pattern"}, {"agent_alert_suppression", "hit_count"}, {"agent_alert_suppression", "operation"},
			{"agent_alert", "historical"}, {"agent_alert", "recurrence_count"}, {"agent_alert", "recurrence_key"},
			{"agent_alert", "grouped_by"}, {"agent_alert", "group_key"}, {"agent_alert", "grouped_runs"}},
		checks: [][3]string{{"agent_alert", "agent_alert_detection_chk", string(detect.RUnusualAction)},
			{"agent_alert_suppression", "agent_alert_suppression_detection_check", string(detect.RUnusualAction)},
			{"agent_alert", "agent_alert_detection_chk", string(detect.RDormantKey)},
			{"agent_alert_suppression", "agent_alert_suppression_detection_check", string(detect.RDormantKey)},
			{"agent_alert", "agent_alert_detection_chk", string(detect.RSessionPlaces)},
			{"agent_alert_suppression", "agent_alert_suppression_detection_check", string(detect.RSessionPlaces)},
			{"agent_alert", "agent_alert_detection_chk", string(detect.RSlowSpread)},
			{"agent_alert_suppression", "agent_alert_suppression_detection_check", string(detect.RSlowSpread)},
			{"agent_alert", "agent_alert_detection_chk", string(detect.ROutsidePolicy)},
			{"agent_alert_suppression", "agent_alert_suppression_detection_check", string(detect.ROutsidePolicy)}}}
	agentCasesGate = &agentSchemaGate{head: AgentCasesSchemaHead, relations: agentCasesSchemaRelations,
		columns: [][2]string{{"agent_containment", "proof_state"}, {"agent_alert", "access_key_ids"},
			{"agent_case_alert", "join_strength"}, {"agent_case_alert", "matched"}, {"agent_case_link", "reason"},
			{"agent_case", "revision"}, {"agent_case_alert", "outcome_class"}, {"agent_alert", "historical"}}}
	agentRuntimeGate = &agentSchemaGate{head: AgentRuntimeSchemaHead, relations: agentRuntimeSchemaRelations,
		columns: [][2]string{{"agent_event_seen", "dispatched_at"}}}
)

func (g *agentSchemaGate) verify(db *gorm.DB) error {
	var missing []string
	for _, rel := range g.relations {
		ok, err := repositories.HasRelation(db, rel)
		if err != nil {
			return fmt.Errorf("schema verification could not run: %w", err)
		}
		if !ok {
			missing = append(missing, rel)
		}
	}
	for _, c := range g.columns {
		ok, err := repositories.HasColumn(db, c[0], c[1])
		if err != nil {
			return fmt.Errorf("schema verification could not run: %w", err)
		}
		if !ok {
			missing = append(missing, c[0]+"."+c[1])
		}
	}
	for _, c := range g.checks {
		var def []string
		// TENANT-EXEMPT: Postgres catalog (pg_constraint), a schema precondition check.
		if err := db.Raw(`SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c
		                   WHERE c.conname = ? AND c.conrelid = to_regclass(?)`, c[1], "public."+c[0]).Scan(&def).Error; err != nil {
			return fmt.Errorf("schema verification could not run: %w", err)
		}
		if len(def) != 1 || !strings.Contains(def[0], c[2]) {
			missing = append(missing, c[0]+"."+c[1]+" admitting "+c[2])
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("needs migration %s; missing: %s", g.head, strings.Join(missing, ", "))
	}
	return nil
}

func (g *agentSchemaGate) status(db *gorm.DB) (bool, string) {
	if db == nil {
		return false, "no database"
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.ok && time.Since(g.at) > time.Minute {
		g.at = time.Now()
		if err := g.verify(db); err != nil {
			g.reason = err.Error()
		} else {
			g.ok, g.reason = true, ""
		}
	}
	if !g.ok && g.reason == "" {
		return false, "the schema (migration " + g.head + ") has not been verified yet"
	}
	return g.ok, g.reason
}

// logWait logs the unavailable reason once per distinct reason.
func (g *agentSchemaGate) logWait(what, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.logged != reason {
		g.logged = reason
		log.Printf("[agent-runtime] %s skipped until its schema verifies: %s", what, reason)
	}
}

// AgentAlertsStatus is whether alerts can run (migrations 150, 164-166).
func AgentAlertsStatus(db *gorm.DB) (bool, string) { return agentAlertsGate.status(db) }

// AgentRuntimeStatus is whether the runtime routes can run (147, 148, 149).
func AgentRuntimeStatus(db *gorm.DB) (bool, string) { return agentRuntimeGate.status(db) }

// AgentAlertsCapabilities is /capabilities' agent_alerts block:
// {"available": bool, "reason": string|null}.
func AgentAlertsCapabilities(db *gorm.DB) map[string]any {
	ok, reason := AgentAlertsStatus(db)
	return map[string]any{"available": ok, "reason": nullable(reason)}
}

// AgentRuntimeCapabilities is /capabilities' agent_runtime block, same shape.
func AgentRuntimeCapabilities(db *gorm.DB) map[string]any {
	ok, reason := AgentRuntimeStatus(db)
	return map[string]any{"available": ok, "reason": nullable(reason)}
}

// RequireAgentAlerts is nil while alerts can run, else the 503.
func RequireAgentAlerts(db *gorm.DB) error {
	if ok, reason := AgentAlertsStatus(db); !ok {
		return govErr(http.StatusServiceUnavailable, GovCodeAgentAlertsUnavailable, "Agent runtime alerts are not available on this server.",
			map[string]any{"reason": reason})
	}
	return nil
}

// RequireAgentRuntime is nil while the runtime routes can run, else the 503.
func RequireAgentRuntime(db *gorm.DB) error {
	if ok, reason := AgentRuntimeStatus(db); !ok {
		return govErr(http.StatusServiceUnavailable, GovCodeAgentRuntimeUnavailable, "Agent runtime visibility is not available on this server.",
			map[string]any{"reason": reason})
	}
	return nil
}

// AgentCasesStatus is whether cases can run (migrations 150 and 186).
func AgentCasesStatus(db *gorm.DB) (bool, string) { return agentCasesGate.status(db) }

// AgentCasesCapabilities is /capabilities' agent_cases block, same shape.
func AgentCasesCapabilities(db *gorm.DB) map[string]any {
	ok, reason := AgentCasesStatus(db)
	return map[string]any{"available": ok, "reason": nullable(reason)}
}

// AgentCaseCorrelationCapabilities is /capabilities' case_correlation block
// (SecOps C5, §6.6): how alerts join cases, the timeline and reach routes,
// and the export format. It serves when the cases schema does.
func AgentCaseCorrelationCapabilities(db *gorm.DB) map[string]any {
	ok, reason := AgentCasesStatus(db)
	return map[string]any{
		"available":         ok,
		"reason":            nullable(reason),
		"strengths":         []string{AgentCaseStrengthStrong, AgentCaseStrengthMedium, AgentCaseStrengthWeak},
		"auto_join":         []string{AgentCaseStrengthStrong},
		"suggested_link":    []string{AgentCaseStrengthMedium},
		"suggestion_states": []string{AgentCaseSuggestionPending, AgentCaseSuggestionAccepted, AgentCaseSuggestionRejected},
		"suggestions_route": "/api/iga/v1/agent-runtime/cases/:id/suggestions",
		"weak":              "related_link",
		"split_rule":        AgentCaseLinkReasonSuccessAfterAttempts,
		"one_per_attacker":  false,
		// N3-3: a case's confidence values, weakest first (operator: an
		// alert is in it by a person's decision alone).
		"confidences": []string{AgentCaseConfidenceOperator, AgentCaseConfidenceMedium, AgentCaseConfidenceUnrecorded,
			AgentCaseConfidenceStrong},
		// N3-1/N3-2: medium also ties two credentials of one identity; the
		// split reads each alert's outcome (evidence_result).
		"medium_across_credentials": true,
		"split_by":                  "evidence_result",
		"timeline_route":            "/api/iga/v1/agent-runtime/cases/:id/timeline",
		"reach_route":               "/api/iga/v1/agent-runtime/cases/:id/reach",
		"reach_claim":               "configured_path",
		"export_format":             AgentCaseExportFormat,
	}
}

// RequireAgentCases is nil while cases can run, else the 503.
func RequireAgentCases(db *gorm.DB) error {
	if ok, reason := AgentCasesStatus(db); !ok {
		return govErr(http.StatusServiceUnavailable, GovCodeAgentCasesUnavailable, "Agent runtime cases are not available on this server.",
			map[string]any{"reason": reason})
	}
	return nil
}
