package services

import (
	"context"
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
   round-2 decisions, AS-347; full digest AS-363). No SQL (the principal
   lookup is agent_tracking_features.go's).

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
     ref      lowercase hex of the FULL 32-byte HMAC-SHA256(k_ws, <kind> 0x00
              <id>) (64 characters, TrackingRefHexLen; Aditya 2026-12-22,
              AS-363), kind one of workspace, identity, event. Scheme v1 was
              its first 12 hex digits; v2-full is the whole digest.
     version  the key's version is the meta line's ref_key_version: refs are
              stable across exports while the version holds; a rotation (a new
              version and key) changes every ref, and the version says so.

   Without a readable, valid key the export answers 503
   export_ref_key_unavailable before writing anything: there is no fallback
   to an unkeyed hash. The key and its derived keys are never logged,
   returned or written anywhere. */

// TrackingExportRefKeyPath is the Vault path of the export's reference key.
const TrackingExportRefKeyPath = "kv/data/secret/platform/tracking-export-ref"

// TrackingExportRefScheme names the reference construction (meta.ref_scheme):
// the full digest (v2-full; v1 was 12 hex). No "/" in it: the aws_event/1
// conformance pack refuses an extra meta value that looks like a path.
const TrackingExportRefScheme = "hmac-sha256.ws-derived.v2-full"

// TrackingRefHexLen is the length of every exported reference: the full
// HMAC-SHA256 digest in lowercase hex. The ONE place the encoding is set.
const TrackingRefHexLen = 2 * sha256.Size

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

// ref is the reference of id of kind: the keyed MAC in lowercase hex,
// TrackingRefHexLen characters.
func (k trackingRefKey) ref(kind, id string) string {
	m := hmac.New(sha256.New, k.derived)
	m.Write([]byte(kind + "\x00" + id))
	return hex.EncodeToString(m.Sum(nil))[:TrackingRefHexLen]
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
// references of the caller's workspace for provider event ids and for
// principals (a lab joins its scenario and principals files on them), and
// the key version they belong to.
type TrackingExportRefs struct {
	RefScheme     string            `json:"ref_scheme"`
	RefKeyVersion int               `json:"ref_key_version"`
	Workspace     string            `json:"ws"`
	Events        map[string]string `json:"event_refs"`
	// Idents: each principal asked (an ARN or an identity name) -> the ident
	// refs of the identities it names; [] when none is known.
	Idents map[string][]string `json:"idents"`
}

// TrackingExportRefsOf computes the references of eventIDs and principals
// (0..100 each, at least one in all).
func (s *AgentEvidenceService) TrackingExportRefsOf(ctx context.Context, ws uuid.UUID, eventIDs, principals []string) (*TrackingExportRefs, error) {
	if len(eventIDs) == 0 && len(principals) == 0 {
		return nil, GovBadParam("event_id", "Name 1 to 100 event_id parameters (provider event ids) or principal parameters (an ARN or an identity name).")
	}
	if len(eventIDs) > 100 {
		return nil, GovBadParam("event_id", "Name at most 100 event_id parameters.")
	}
	if len(principals) > 100 {
		return nil, GovBadParam("principal", "Name at most 100 principal parameters.")
	}
	for _, id := range eventIDs {
		if strings.TrimSpace(id) == "" || len(id) > 256 {
			return nil, GovBadParam("event_id", "Every event_id must be 1 to 256 characters.")
		}
	}
	for _, p := range principals {
		if strings.TrimSpace(p) == "" || len(p) > 2048 {
			return nil, GovBadParam("principal", "Every principal must be 1 to 2048 characters.")
		}
	}
	k, err := s.TrackingExportRefKey(ws)
	if err != nil {
		return nil, err
	}
	out := &TrackingExportRefs{RefScheme: TrackingExportRefScheme, RefKeyVersion: k.version, Workspace: k.workspaceRef(),
		Events: map[string]string{}, Idents: map[string][]string{}}
	for _, id := range eventIDs {
		out.Events[id] = k.eventRef(id)
	}
	if len(principals) > 0 {
		ids, err := trackingPrincipalIdentities(ctx, s.db, ws, principals)
		if err != nil {
			return nil, err
		}
		for _, p := range principals {
			refs := []string{}
			for _, id := range ids[p] {
				refs = append(refs, k.identityRef(id))
			}
			out.Idents[p] = refs
		}
	}
	return out, nil
}
