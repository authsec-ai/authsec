package services

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// A USAGE-03 alert is about compute seen by its network traffic, not by a call:
// it has no principal, and its identity_id is a workload's id. Its stored title
// can name the workload by that id, and says the provider was reached where
// only its address was looked up. What it is about is written when it is read,
// from the usage records it cites and the inventory's name.

// usageSubject is what one USAGE-03 alert is about.
type usageSubject struct {
	provider  string
	workloads []uuid.UUID
	// name is its only workload's; read says the inventory was asked, so ""
	// then means it holds none.
	name string
	read bool
	// What the cited minutes still held say of its traffic.
	lookups, flowBytes int64
	refs               []AgentAlertEventRef
}

// usageSubjectOf is alert's subject before anything is read; nil for any other
// detection.
func usageSubjectOf(detection string, workloadIDs, evidence json.RawMessage) *usageSubject {
	if detection != string(detect.USAGE03) {
		return nil
	}
	u := &usageSubject{refs: agentAlertRefs(evidence)}
	_ = json.Unmarshal(workloadIDs, &u.workloads)
	for _, r := range u.refs {
		if p, _, ok := usageKeyOf(r); ok {
			u.provider = p
			break
		}
	}
	return u
}

// readUsageSubjects fills subjects (nil ones are skipped), in two reads
// whatever their number, and none when there is nothing to read. An export
// passes inventory false: its hash must not move when a workload is renamed or
// deleted.
func readUsageSubjects(tx *gorm.DB, ws uuid.UUID, subjects []*usageSubject, inventory bool) error {
	var refs []AgentAlertEventRef
	var ids []uuid.UUID
	for _, u := range subjects {
		if u == nil {
			continue
		}
		refs = append(refs, u.refs...)
		if len(u.workloads) == 1 {
			ids = append(ids, u.workloads[0])
		}
	}
	held, err := usageRowsOf(tx, ws, refs)
	if err != nil {
		return err
	}
	names := map[uuid.UUID]string{}
	if inventory && len(ids) > 0 {
		var rows []struct {
			ID   uuid.UUID
			Name string
		}
		if err := tx.Raw(`SELECT id, COALESCE(NULLIF(name, ''), native_id) AS name FROM cloud_workload WHERE workspace_id = ? AND id IN ?`,
			ws, ids).Scan(&rows).Error; err != nil {
			return err
		}
		for _, r := range rows {
			names[r.ID] = r.Name
		}
	}
	for _, u := range subjects {
		if u == nil {
			continue
		}
		u.read = inventory
		if len(u.workloads) == 1 {
			u.name = names[u.workloads[0]]
		}
		for _, r := range u.refs {
			if row := held[r.EventID]; row != nil {
				u.lookups, u.flowBytes = u.lookups+row.DNSLookups, u.flowBytes+row.FlowBytes
			}
		}
	}
	return nil
}

// who names it for a person, never by an internal id.
func (u *usageSubject) who() string {
	switch n := len(u.workloads); {
	case n == 0:
		return "an unidentified source"
	case n > 1:
		return strconv.Itoa(n) + " workloads"
	case u.name != "":
		return u.name
	case u.read:
		return "a workload no longer in the inventory"
	}
	return "a workload"
}

// title says what the records show. A lookup of an address is not a connection
// to it, and a minute whose record is gone can't say which it was.
func (u *usageSubject) title() string {
	who, provider := u.who(), usageProviderName(u.provider)
	if u.name == "" { // a workload's own name keeps its case
		first, size := utf8.DecodeRuneInString(who)
		who = string(unicode.ToUpper(first)) + who[size:]
	}
	switch {
	case u.flowBytes > 0:
		return who + " sent traffic to " + provider + " outside AuthSec's gateway"
	case u.lookups > 0:
		return who + " looked up " + provider + "'s address, with no call through AuthSec's gateway"
	}
	return who + " looked up or reached " + provider + " with no call through AuthSec's gateway"
}

// usageProviderNames are the names of the providers whose key in
// awsdiscovery.ModelEndpoints doesn't read as one.
var usageProviderNames = map[string]string{
	"openai": "OpenAI", "azure_openai": "Azure OpenAI", "anthropic": "Anthropic", "google_gemini": "Google Gemini",
	"google_vertex": "Google Vertex AI", "mistral": "Mistral", "cohere": "Cohere", "groq": "Groq", "openrouter": "OpenRouter",
	"huggingface": "Hugging Face", "together": "Together AI", "fireworks": "Fireworks AI", "deepseek": "DeepSeek", "xai": "xAI",
	"aws_bedrock": "Amazon Bedrock",
}

func usageProviderName(provider string) string {
	if n := usageProviderNames[provider]; n != "" {
		return n
	}
	return firstNonEmpty(strings.ReplaceAll(provider, "_", " "), "a model provider")
}
