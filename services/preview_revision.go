package services

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/agentcontain"
)

// Previews carry a revision (SPEC-authsec-iga-backend.md §5.4 item 2,
// SecOps batch 3 track a4-console, second pass).
//
// A stop preview (POST /containments/preview) and a fix preview (POST
// /remediations, GET /remediations/:id) return preview_revision and
// preview_expires_at. Apply sends the revision back (POST /containments
// {preview_revision}; POST /remediations/:id/apply {preview_revision}). When
// the impact changed since the preview, or the revision expired, the answer
// is 409 preview_stale with the new preview (and its revision) in
// error.detail.preview.
//
// DECISION A4-13 (the revision): pr1.<expiry unix>.<HMAC-SHA256 over
// workspace, kind, subject, impact digest and expiry>, keyed by a key derived
// from JWT_DEF_SECRET (fatal-if-missing at boot) for this purpose only. It is
// stateless: no table, any replica checks it, a restart keeps it valid. A
// revision from another workspace, subject or kind never verifies (it reads as
// stale, never as another workspace's record). TTL 15 minutes.
//
// DECISION A4-14 (what "the impact" is):
//   - a stop: the subject (ARN, unique id, kind), the target, the selection,
//     the shared-role flag, the identity refusals, the workloads (id, kind,
//     native id), the enforcement capability, and per level whether it is
//     offered, its refusal codes, the workloads it stops and also stops, its
//     side-effect codes and its step kinds. Not the recent-service usage (it
//     moves every minute), messages, or the policy names (they carry the
//     containment id, unknown before the stop). Only AWS levels have a
//     preview; a revision sent with another family's level is not checked.
//   - a fix: the stored plan (plan_hash) of a draft remediation in write
//     mode -- the steps the apply and the second person's approval act on.
//     The steps' before-state is re-read at execution (Engine.Check refuses
//     target_changed), so a target that moves after the preview still fails
//     closed there; the revision adds expiry and plan identity.
//
// DECISION A4-15 (old consoles): the revision is optional. A request
// without one runs as today (today's console sends none); capabilities say
// required: false. A malformed revision is 400 preview_revision_invalid.
//
// DECISION N4-7 (the new console; PR #114 review §2 "Previews"): a request
// naming the new console (X-AuthSec-Client: iga-console/<v>) MUST carry the
// revision on containment create (an AWS level: the levels that have a
// preview) and on fix apply (a write-mode draft or failed fix: the fixes
// that have one), else 400 preview_revision_required. It is required only
// when this server can issue revisions (PreviewRevisionsAvailable).
// Today's console sends no header and keeps A4-15 (§5.0). Capabilities add
// required_for ["iga-console"].

// PreviewRevisionTTL is how long a preview revision is valid.
const PreviewRevisionTTL = 15 * time.Minute

// Preview revision error codes.
const (
	GovCodePreviewStale           = "preview_stale"
	GovCodePreviewRevisionInvalid = "preview_revision_invalid"
	// GovCodePreviewRevisionRequired: the new console applied without the
	// revision of the preview it showed (DECISION N4-7).
	GovCodePreviewRevisionRequired = "preview_revision_required"
)

// previewRevisionRequired is the 400 of DECISION N4-7: the new IGA console
// (X-AuthSec-Client: iga-console/<v>) must send back the revision of the
// preview the person saw; today's console (no header) may omit it (A4-15).
func previewRevisionRequired(preview string) error {
	return govErr(http.StatusBadRequest, GovCodePreviewRevisionRequired,
		"preview_revision is required: preview the change, then apply it with the preview's revision.",
		map[string]any{"parameter": "preview_revision", "preview": preview})
}

// Preview kinds.
const (
	PreviewKindContainment = "containment"
	PreviewKindRemediation = "remediation"
)

// PreviewRevision is what a preview answer adds.
type PreviewRevision struct {
	Revision  string    `json:"preview_revision"`
	ExpiresAt time.Time `json:"preview_expires_at"`
}

const previewRevisionPrefix = "pr1."

// previewKey is the purpose-bound HMAC key (nil: no secret configured).
func previewKey() []byte {
	secret := ""
	if config.AppConfig != nil {
		secret = config.AppConfig.JWTDefSecret
	}
	if secret == "" {
		secret = os.Getenv("JWT_DEF_SECRET")
	}
	if secret == "" {
		return nil
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("authsec.preview_revision.v1"))
	return m.Sum(nil)
}

// PreviewRevisionsAvailable reports whether revisions can be issued.
func PreviewRevisionsAvailable() bool { return previewKey() != nil }

func previewMAC(key []byte, ws uuid.UUID, kind, subject, digest string, exp int64) []byte {
	m := hmac.New(sha256.New, key)
	for _, part := range []string{ws.String(), kind, subject, digest, strconv.FormatInt(exp, 10)} {
		m.Write([]byte(part))
		m.Write([]byte{0})
	}
	return m.Sum(nil)
}

// SignPreview issues a revision for (ws, kind, subject, digest), valid until
// now + PreviewRevisionTTL. nil when no key is configured.
func SignPreview(ws uuid.UUID, kind, subject, digest string, now time.Time) *PreviewRevision {
	key := previewKey()
	if key == nil {
		return nil
	}
	exp := now.Add(PreviewRevisionTTL).UTC().Truncate(time.Second)
	mac := previewMAC(key, ws, kind, subject, digest, exp.Unix())
	return &PreviewRevision{Revision: previewRevisionPrefix + strconv.FormatInt(exp.Unix(), 10) + "." +
		base64.RawURLEncoding.EncodeToString(mac), ExpiresAt: exp}
}

// Preview revision check outcomes.
const (
	PreviewCurrent = ""
	PreviewExpired = "expired"
	PreviewChanged = "changed" // the impact changed, or it is not this preview
)

// CheckPreview verifies rev against the current (ws, kind, subject, digest).
// It returns "" when current, PreviewExpired or PreviewChanged; err for a
// malformed revision (400).
func CheckPreview(rev string, ws uuid.UUID, kind, subject, digest string, now time.Time) (string, error) {
	rev = strings.TrimSpace(rev)
	parts := strings.Split(strings.TrimPrefix(rev, previewRevisionPrefix), ".")
	if !strings.HasPrefix(rev, previewRevisionPrefix) || len(rev) > 256 || len(parts) != 2 {
		return "", govErr(http.StatusBadRequest, GovCodePreviewRevisionInvalid, "preview_revision is not a revision this server issued.", map[string]any{"parameter": "preview_revision"})
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	mac, merr := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || merr != nil || len(mac) != sha256.Size {
		return "", govErr(http.StatusBadRequest, GovCodePreviewRevisionInvalid, "preview_revision is not a revision this server issued.", map[string]any{"parameter": "preview_revision"})
	}
	key := previewKey()
	if key == nil || !hmac.Equal(mac, previewMAC(key, ws, kind, subject, digest, exp)) {
		return PreviewChanged, nil
	}
	if now.Unix() > exp {
		return PreviewExpired, nil
	}
	return PreviewCurrent, nil
}

// previewStale is the 409 with the new preview.
func previewStale(reason string, preview any) error {
	msg := "The impact changed since this preview; review the new preview and apply with its revision."
	if reason == PreviewExpired {
		msg = "This preview expired; review the new preview and apply with its revision."
	}
	return govErr(http.StatusConflict, GovCodePreviewStale, msg, map[string]any{"reason": reason, "preview": preview})
}

/* ------------------------------- containment ------------------------------- */

// ContainmentPreview is POST /containments/preview's answer: the preview
// (unchanged fields) plus its revision (additive).
type ContainmentPreview struct {
	*agentcontain.Preview
	PreviewRevision *string    `json:"preview_revision"`
	PreviewExpires  *time.Time `json:"preview_expires_at"`
}

// containmentPreviewSubject is what a stop preview is about.
func containmentPreviewSubject(identity string, workloads []string, target string) string {
	sel := make([]string, 0, len(workloads))
	for _, w := range workloads {
		if id, err := uuid.Parse(strings.TrimSpace(w)); err == nil {
			sel = append(sel, id.String())
		}
	}
	sort.Strings(sel)
	id := strings.ToLower(strings.TrimSpace(identity))
	if u, err := uuid.Parse(id); err == nil {
		id = u.String()
	}
	return id + "|" + strings.Join(sel, ",") + "|" + strings.TrimSpace(target)
}

// ContainmentImpactDigest is DECISION A4-14's digest of a stop preview.
func ContainmentImpactDigest(p *agentcontain.Preview) string {
	if p == nil {
		return ""
	}
	type lvl struct {
		Level       string   `json:"l"`
		Offered     bool     `json:"o"`
		Refusals    []string `json:"r"`
		Stops       []string `json:"s"`
		AlsoStops   []string `json:"a"`
		SideEffects []string `json:"e"`
		Steps       []string `json:"k"`
	}
	refs := func(ws []agentcontain.WorkloadRef) []string {
		out := make([]string, 0, len(ws))
		for _, w := range ws {
			out = append(out, w.ID.String())
		}
		sort.Strings(out)
		return out
	}
	codes := func(rs []agentcontain.Refusal) []string {
		out := make([]string, 0, len(rs))
		for _, r := range rs {
			c := r.Code
			if r.WorkloadID != nil {
				c += "@" + r.WorkloadID.String()
			}
			out = append(out, c)
		}
		sort.Strings(out)
		return out
	}
	d := struct {
		ARN, Unique, Kind, Target string
		Selected                  []string
		Shared                    bool
		Refusals                  []string
		Workloads                 []string
		Binding, Workload         bool
		Levels                    []lvl
	}{ARN: p.Subject.ARN, Unique: p.Subject.UniqueID, Kind: p.Subject.Kind, Target: p.Target, Shared: p.SharedRole,
		Refusals: codes(p.Refusals), Binding: p.Binding, Workload: p.Capability.Workload}
	for _, s := range p.Selected {
		d.Selected = append(d.Selected, s.String())
	}
	sort.Strings(d.Selected)
	for _, w := range p.Workloads {
		d.Workloads = append(d.Workloads, w.ID.String()+"/"+w.Kind+"/"+w.NativeID)
	}
	sort.Strings(d.Workloads)
	for _, l := range p.Levels {
		x := lvl{Level: l.Level, Offered: l.Offered, Refusals: codes(l.Refusals), Stops: refs(l.Stops), AlsoStops: refs(l.AlsoStops)}
		for _, e := range l.SideEffects {
			x.SideEffects = append(x.SideEffects, e.Code)
		}
		sort.Strings(x.SideEffects)
		for _, st := range l.Steps {
			x.Steps = append(x.Steps, st.Kind)
		}
		d.Levels = append(d.Levels, x)
	}
	sort.Slice(d.Levels, func(i, j int) bool { return d.Levels[i].Level < d.Levels[j].Level })
	b, _ := json.Marshal(d)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// withContainmentRevision wraps a preview with its revision.
func withContainmentRevision(ws uuid.UUID, req AgentContainPreviewRequest, p *agentcontain.Preview, now time.Time) *ContainmentPreview {
	out := &ContainmentPreview{Preview: p}
	if rev := SignPreview(ws, PreviewKindContainment, containmentPreviewSubject(req.IdentityID, req.WorkloadIDs, req.Target),
		ContainmentImpactDigest(p), now); rev != nil {
		out.PreviewRevision, out.PreviewExpires = &rev.Revision, &rev.ExpiresAt
	}
	return out
}

/* --------------------------------- fixes ---------------------------------- */

// remediationPreviewSubject: the remediation and its plan.
func remediationPreviewSubject(id uuid.UUID) string { return id.String() }

// RemediationPreviewRevision issues the revision of a draft remediation's
// plan (nil when the remediation is not a write-mode draft or no key).
func RemediationPreviewRevision(ws uuid.UUID, v *RemediationView, planHash string, now time.Time) *PreviewRevision {
	if v == nil || planHash == "" || v.Mode != RemediationModeWrite || (v.State != RemediationDraft && v.State != RemediationFailed) {
		return nil
	}
	return SignPreview(ws, PreviewKindRemediation, remediationPreviewSubject(v.ID), planHash, now)
}

// attachRemediationRevision sets a draft's revision on its view.
func attachRemediationRevision(ws uuid.UUID, v *RemediationView, planHash string, now time.Time) {
	if rev := RemediationPreviewRevision(ws, v, planHash, now); rev != nil {
		v.PreviewRevision, v.PreviewExpiresAt = &rev.Revision, &rev.ExpiresAt
	}
}

// checkRemediationRevision compares a fix's revision with its plan now
// (inside Apply's workspace transaction): nil when current, else 409
// preview_stale with the remediation as it is now and its new revision (none
// when it is no longer a write-mode draft).
func checkRemediationRevision(tx *gorm.DB, ws uuid.UUID, r *remediationRow, revision string, now time.Time) error {
	state, err := CheckPreview(revision, ws, PreviewKindRemediation, remediationPreviewSubject(r.ID), r.PlanHash, now)
	if err != nil {
		return err
	}
	v := r.view()
	if state == PreviewCurrent && RemediationPreviewRevision(ws, &v, r.PlanHash, now) != nil {
		return nil
	}
	if state == PreviewCurrent {
		state = PreviewChanged // the plan is no longer the draft's
	}
	steps, err := readRemediationSteps(tx, ws, r.ID)
	if err != nil {
		return err
	}
	v.Steps = make([]RemediationStepView, 0, len(steps))
	for _, st := range steps {
		v.Steps = append(v.Steps, st.view())
	}
	decorateRemediation(&v)
	attachRemediationRevision(ws, &v, r.PlanHash, now)
	return previewStale(state, &v)
}
