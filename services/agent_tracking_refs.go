package services

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

/* agent_tracking_refs.go: the training export's references (Q10 of Aditya's
   round-2 decisions, AS-347). No SQL.

   An exported reference is HMAC-SHA256 under a platform secret held in Vault,
   never a plain hash: a plain SHA-256 of a workspace id or a CloudTrail event
   id can be recomputed by anyone who has the id, so it pseudonymises nothing.

     secret   Vault KV v2 at TrackingExportRefKeyPath, data
              {"version": "<n>", "key": "<base64, at least 32 bytes>"}.
              Provisioned by the operator (vault kv put); AuthSec only reads it.
     per-ws   k_ws = HMAC-SHA256(secret, "authsec/tracking-export-ref/v1" 0x00
              "workspace" 0x00 <workspace id>): a workspace's refs come from
              its own derived key, so two workspaces' refs of the same id differ
              and one workspace's export cannot be joined to another's.
     ref      first 12 hex of HMAC-SHA256(k_ws, <kind> 0x00 <id>), kind one of
              workspace, identity, event.
     version  the key's version is the meta line's ref_key_version: refs are
              stable across exports while the version holds; a rotation (a new
              version and key) changes every ref, and the version says so.

   Without a readable, valid key the export answers 503
   export_ref_key_unavailable before writing anything: there is no fallback
   to an unkeyed hash. The key and its derived keys are never logged,
   returned or written anywhere. */

// TrackingExportRefKeyPath is the Vault path of the export's reference key.
const TrackingExportRefKeyPath = "kv/data/secret/platform/tracking-export-ref"

// TrackingExportRefScheme names the reference construction (meta.ref_scheme).
const TrackingExportRefScheme = "hmac-sha256/ws-derived/v1"

// trackingRefMinKeyBytes is the shortest key accepted.
const trackingRefMinKeyBytes = 32

// Reference kinds.
const (
	trackingRefKindWorkspace = "workspace"
	trackingRefKindIdentity  = "identity"
	trackingRefKindEvent     = "event"
)

// errTrackingRefKey is the class of every key failure (never the detail).
var errTrackingRefKey = errors.New("tracking export ref key unavailable")

// trackingRefKey is one workspace's derived reference key. Never marshalled.
type trackingRefKey struct {
	version int
	ws      uuid.UUID
	derived []byte
}

// String hides the key.
func (k trackingRefKey) String() string { return "trackingRefKey(v" + strconv.Itoa(k.version) + ")" }

// GoString hides the key.
func (k trackingRefKey) GoString() string { return k.String() }

// trackingDeriveRefKey derives the workspace key from the platform secret.
func trackingDeriveRefKey(secret []byte, version int, ws uuid.UUID) trackingRefKey {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("authsec/tracking-export-ref/v1\x00workspace\x00" + ws.String()))
	return trackingRefKey{version: version, ws: ws, derived: m.Sum(nil)}
}

// ref is the reference of id of kind: 12 hex digits of the keyed MAC.
func (k trackingRefKey) ref(kind, id string) string {
	m := hmac.New(sha256.New, k.derived)
	m.Write([]byte(kind + "\x00" + id))
	return hex.EncodeToString(m.Sum(nil))[:12]
}

// workspaceRef is the export's ws field.
func (k trackingRefKey) workspaceRef() string { return k.ref(trackingRefKindWorkspace, k.ws.String()) }

// eventRef is the export's event_ref of a provider event id.
func (k trackingRefKey) eventRef(eventID string) string { return k.ref(trackingRefKindEvent, eventID) }

// identityRef is the export's ident of an identity id.
func (k trackingRefKey) identityRef(id uuid.UUID) string {
	return k.ref(trackingRefKindIdentity, id.String())
}

// trackingRefSecretOf parses the Vault data: version (a positive integer, as
// a string or a number) and key (standard or URL base64, at least 32 bytes).
func trackingRefSecretOf(data map[string]interface{}) ([]byte, int, error) {
	if data == nil {
		return nil, 0, fmt.Errorf("%w: empty", errTrackingRefKey)
	}
	var version int
	switch v := data["version"].(type) {
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return nil, 0, fmt.Errorf("%w: version", errTrackingRefKey)
		}
		version = n
	case float64:
		version = int(v)
		if float64(version) != v {
			return nil, 0, fmt.Errorf("%w: version", errTrackingRefKey)
		}
	case int:
		version = v
	default:
		return nil, 0, fmt.Errorf("%w: version", errTrackingRefKey)
	}
	if version < 1 {
		return nil, 0, fmt.Errorf("%w: version", errTrackingRefKey)
	}
	raw, _ := data["key"].(string)
	raw = strings.TrimSpace(raw)
	var key []byte
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil {
			key = b
			break
		}
	}
	if len(key) < trackingRefMinKeyBytes {
		return nil, 0, fmt.Errorf("%w: key", errTrackingRefKey)
	}
	return key, version, nil
}

// trackingRefKeyUnavailable is the 503 every key failure answers.
func trackingRefKeyUnavailable() *GovError {
	return govErr(http.StatusServiceUnavailable, "export_ref_key_unavailable",
		"The export's reference key is not available (Vault "+TrackingExportRefKeyPath+
			", {\"version\", \"key\"}: base64, at least 32 bytes). Exports never fall back to unkeyed hashes.", nil)
}

// TrackingExportRefKey reads the platform secret from Vault and derives the
// workspace's reference key; 503 export_ref_key_unavailable when Vault is not
// configured, the secret is missing or it is not valid. The cause is logged
// by the caller as a class only.
func (s *AgentEvidenceService) TrackingExportRefKey(ws uuid.UUID) (trackingRefKey, error) {
	vc := modelProviderVault()
	if vc == nil {
		return trackingRefKey{}, trackingRefKeyUnavailable()
	}
	data, err := vc.ReadSecret(TrackingExportRefKeyPath)
	if err != nil {
		return trackingRefKey{}, trackingRefKeyUnavailable()
	}
	secret, version, err := trackingRefSecretOf(data)
	if err != nil {
		return trackingRefKey{}, trackingRefKeyUnavailable()
	}
	return trackingDeriveRefKey(secret, version, ws), nil
}

// TrackingExportRefs is GET /agent-runtime/tracking/export/refs: the export
// references of the caller's workspace for provider event ids (a lab joins
// its scenario file on them), and the key version they belong to.
type TrackingExportRefs struct {
	RefScheme     string            `json:"ref_scheme"`
	RefKeyVersion int               `json:"ref_key_version"`
	Workspace     string            `json:"ws"`
	Events        map[string]string `json:"event_refs"`
}

// TrackingExportRefsOf computes the references of eventIDs (1..100).
func (s *AgentEvidenceService) TrackingExportRefsOf(ws uuid.UUID, eventIDs []string) (*TrackingExportRefs, error) {
	if len(eventIDs) == 0 || len(eventIDs) > 100 {
		return nil, GovBadParam("event_id", "Name 1 to 100 event_id parameters (provider event ids).")
	}
	for _, id := range eventIDs {
		if strings.TrimSpace(id) == "" || len(id) > 256 {
			return nil, GovBadParam("event_id", "Every event_id must be 1 to 256 characters.")
		}
	}
	k, err := s.TrackingExportRefKey(ws)
	if err != nil {
		return nil, err
	}
	out := &TrackingExportRefs{RefScheme: TrackingExportRefScheme, RefKeyVersion: k.version, Workspace: k.workspaceRef(),
		Events: map[string]string{}}
	for _, id := range eventIDs {
		out.Events[id] = k.eventRef(id)
	}
	return out, nil
}
