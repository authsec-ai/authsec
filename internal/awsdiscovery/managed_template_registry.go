package awsdiscovery

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

/* managed_template_registry.go: the versioned registry of the event stream
   templates AuthSec published (tracking shadow, Aditya round 2 Q8, AS-339).

   A recorded stack says which version it was made from (its TemplateVersion
   output, aws_managed_resource.template_version). The tracking explanation
   (services/agent_tracking_noise.go) compares an IAM write with THAT
   version's document, resolved for the stack, never with this build's. A
   version is only as good as the repo's evidence of what it contained:

     verified      the role's document is known exactly: this build's
                   embedded template (the current version), a role block
                   that is byte for byte (comments aside) the same in the
                   current template (checked against the hash recorded here
                   at start-up: a later change to the role in the current
                   template makes the older version unverifiable instead of
                   silently comparing with the new document), or a verbatim
                   excerpt copied from git (templatehistory/);
     unverifiable  the version was published, but the repo cannot say which
                   document it carried: two different documents were
                   committed under the same version label;
     unknown       not a version AuthSec published (or no version recorded).

   Only "verified" explains anything: unknown and unverifiable versions never
   do (no automatic suppression, shadow or live).

   Evidence (git history of authsec-agent-event-stream*.yaml, every commit,
   --full-history, block hashes over the role's lines with comments removed):
     2026-11-05  AuthSecEventInvokeRole differs between b02dd0df and b1f5ea57
                 (both 2026-11-05)                         -> unverifiable
     2026-11-27  invoke, region planner, StackSet administration roles equal
                 today's; StackSet execution role = templatehistory excerpt
                 (4ed05b2c; same in all eleven 2026-11-27 commits)
     2026-12-16  three roles equal today's; the execution role changed inside
                 the version (ec6cd4b1/cc62609d vs ba5479e8/758f5701)
                                                           -> that role unverifiable
     2026-12-17, 2026-12-18: invoke, region planner, StackSet administration
                 roles equal today's; execution role = templatehistory excerpt
                 (4a11acdd; the same block in every commit of both versions)
     2026-12-21  the execution role changed inside the version (5c9ed246..
                 853c11bd vs 59efc25c/87e3ee00, AS-357's forward-all rule)
                                                           -> that role unverifiable
     2026-12-24  three roles equal today's; execution role = templatehistory
                 excerpt (3ce466d6; the same block in every 2026-12-24 commit)
     2026-12-31  this build's (AgentEventStreamTemplateVersion; the
                 execution role gained three read actions, AS-513)         */

// Template registry states.
const (
	TemplateVerified     = "verified"
	TemplateUnverifiable = "unverifiable"
	TemplateUnknown      = "unknown"
)

// ErrTemplateVersion: the recorded version's document is not verified.
var ErrTemplateVersion = fmt.Errorf("%w: template version not verified", ErrShapeUnresolved)

//go:embed templatehistory/*.yaml
var templateHistory embed.FS

// registryRole is where one version's role document comes from.
type registryRole struct {
	// source: "current" (this build's template, its block hash must equal
	// sha) or a templatehistory file; "" with reason: unverifiable.
	source, sha, reason string
}

// Hashes of the role blocks (lines from "  <Logical>:" to the next
// resource, CR removed, comment lines dropped, each line ended by "\n").
const (
	shaInvokeRole      = "a1b614c044b3adb9e8379c9f7ce68600bc0ff701cd63f7a0b192beb6d582009e"
	shaRegionPlanRole  = "101d207ba35df6fcb299e6dec2479af4e7c62933d0710be7ac66850a70d0f317"
	shaStackSetAdmin   = "a5077f30cf4b74be534f3570f9cd0243e9492af5049588be4e1d9b7445662e27"
	shaStackSetExec    = "40c0b46045340e2e2a5e2dc08831101812034167348343737096b3ec11af061d" // 2026-12-17, 2026-12-18
	shaStackSetExec124 = "19d326756598be62baea8e98440237cae72a024c7dc8194f5e50a28129e6d468" // 2026-12-24
	shaStackSetExec111 = "57566fc82d9b360c361c98b34f70623171c52bb3ccf19de09dc550b2c9fb2a20" // 2026-11-27
)

const (
	historyExec20261127 = "templatehistory/agent-event-stream-stackset-2026-11-27.yaml"
	historyExec20261217 = "templatehistory/agent-event-stream-stackset-2026-12-17.yaml"
	historyExec20261224 = "templatehistory/agent-event-stream-stackset-2026-12-24.yaml"
)

func currentRoles(exec registryRole) map[string]registryRole {
	return map[string]registryRole{
		"AuthSecEventInvokeRole":            {source: "current", sha: shaInvokeRole},
		"AuthSecStreamRegionPlanRole":       {source: "current", sha: shaRegionPlanRole},
		"AuthSecStackSetAdministrationRole": {source: "current", sha: shaStackSetAdmin},
		"AuthSecStackSetExecutionRole":      exec,
	}
}

// templateRegistry: published versions before this build's (this build's
// own version is always verified from the embedded templates).
var templateRegistry = map[string]map[string]registryRole{
	"2026-11-27": currentRoles(registryRole{source: historyExec20261127, sha: shaStackSetExec111}),
	"2026-12-16": currentRoles(registryRole{reason: "role_changed_within_version"}),
	"2026-12-17": currentRoles(registryRole{source: historyExec20261217, sha: shaStackSetExec}),
	"2026-12-18": currentRoles(registryRole{source: historyExec20261217, sha: shaStackSetExec}),
	"2026-12-21": currentRoles(registryRole{reason: "role_changed_within_version"}),
	"2026-12-24": currentRoles(registryRole{source: historyExec20261224, sha: shaStackSetExec124}),
}

// unverifiableVersions: published, but the repo holds two documents for the
// version.
var unverifiableVersions = map[string]string{"2026-11-05": "two_documents_committed_under_version"}

// RoleBlockSHA256 is the hash the registry records for logical's block in
// a template's text (see the constants above); "" when absent.
func RoleBlockSHA256(template, logical string) string {
	var b strings.Builder
	in := false
	for _, line := range strings.Split(strings.TrimSuffix(strings.ReplaceAll(template, "\r", ""), "\n"), "\n") {
		if line == "  "+logical+":" {
			in = true
		} else if in && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasSuffix(line, ":") &&
			isLogicalID(line[2:len(line)-1]) {
			break
		}
		if !in || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	if b.Len() == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func isLogicalID(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// ManagedTemplateState is version's state for logical (a role, or any other
// resource of the templates) and why it is not verified.
func ManagedTemplateState(version, logical string) (state, reason string) {
	version = strings.TrimSpace(version)
	switch {
	case version == "":
		return TemplateUnknown, "no_template_version_recorded"
	case version == AgentEventStreamTemplateVersion:
		return TemplateVerified, ""
	case version == ComponentTemplateVersion:
		// Complete setup's trail-only and detector-only stacks
		// (aws/components/, one version so far): they create no role.
		if _, role := templateRegistry["2026-12-18"][logical]; role {
			return TemplateUnknown, "not_a_role_of_this_template"
		}
		return TemplateVerified, ""
	}
	if r, ok := unverifiableVersions[version]; ok {
		return TemplateUnverifiable, r
	}
	roles, ok := templateRegistry[version]
	if !ok {
		return TemplateUnknown, "not_a_published_version"
	}
	role, ok := roles[logical]
	if !ok {
		// Not a role: nothing is compared but the kind and the operation.
		return TemplateVerified, ""
	}
	if _, err := registryNode(version, logical, role); err != nil {
		if role.reason != "" {
			return TemplateUnverifiable, role.reason
		}
		return TemplateUnverifiable, "registered_document_does_not_match"
	}
	return TemplateVerified, ""
}

var registryNodes struct {
	sync.Mutex
	m map[string]*yaml.Node
}

// registryNode is version's verified resource node for logical.
func registryNode(version, logical string, role registryRole) (*yaml.Node, error) {
	if role.source == "" {
		return nil, fmt.Errorf("%w: %s %s: %s", ErrTemplateVersion, version, logical, role.reason)
	}
	text := ""
	switch role.source {
	case "current":
		if RoleBlockSHA256(AgentEventStreamTemplate, logical) != role.sha && RoleBlockSHA256(AgentEventStreamStackSetTemplate, logical) != role.sha {
			return nil, fmt.Errorf("%w: %s %s changed since the version was registered", ErrTemplateVersion, version, logical)
		}
		return managedTemplateResource(logical)
	default:
		b, err := templateHistory.ReadFile(role.source)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrTemplateVersion, role.source)
		}
		text = string(b)
		if RoleBlockSHA256(text, logical) != role.sha {
			return nil, fmt.Errorf("%w: %s does not hold the registered %s", ErrTemplateVersion, role.source, logical)
		}
	}
	key := version + "|" + logical
	registryNodes.Lock()
	defer registryNodes.Unlock()
	if n := registryNodes.m[key]; n != nil {
		return n, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(strings.ReplaceAll(text, "\r", "")), &doc); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrTemplateVersion, role.source)
	}
	n := yamlChild(yamlChild(yamlChild(&doc, ""), "Resources"), logical)
	if n == nil {
		return nil, fmt.Errorf("%w: %s has no %s", ErrTemplateVersion, role.source, logical)
	}
	if registryNodes.m == nil {
		registryNodes.m = map[string]*yaml.Node{}
	}
	registryNodes.m[key] = n
	return n, nil
}

// managedTemplateResourceAt is version's resource node for logical; an
// error unless the registry verifies it.
func managedTemplateResourceAt(version, logical string) (*yaml.Node, error) {
	version = strings.TrimSpace(version)
	if version == AgentEventStreamTemplateVersion {
		return managedTemplateResource(logical)
	}
	if state, reason := ManagedTemplateState(version, logical); state != TemplateVerified {
		return nil, fmt.Errorf("%w: %s (%s)", ErrTemplateVersion, state, reason)
	}
	role, ok := templateRegistry[version][logical]
	if !ok {
		return nil, fmt.Errorf("%w: %s is not a registered role", ErrTemplateVersion, logical)
	}
	return registryNode(version, logical, role)
}
