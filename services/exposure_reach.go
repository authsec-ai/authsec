package services

import (
	"encoding/json"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// What an exposure reaches (SPEC-authsec-iga-backend.md §6.3: "each exposure
// carries what it reaches"). The reach of an identity -- the resources its
// configured permissions name, the class of each action, and the crown
// jewels among them -- belongs to the reach service of track C3
// (GET /identities/:id/reach, with conditions, boundaries, SCPs and
// explicit denies). Until it is installed (SetExposureReachSource), the
// FALLBACK below reads the identity's own and its groups' policy documents
// from discovery (cloud_policy) and classifies each allowed action.
//
// DECISION C6-7 (the fallback is an over-approximation, stated as such):
// conditions, permission boundaries, SCPs and explicit denies are NOT
// evaluated; a NotAction statement reads as every class. The result says
// "configured path, not proven access" and names its source, so a reader
// never mistakes it for C3's answer. Batch 3 installs C3's source
// (secops_b3_wiring.go, NewC3ExposureReachSource); the fallback still serves
// an identity the graph has no row for, or whose graph read is unavailable.

// Action classes (§6.3: never default to read).
const (
	ActionClassRead        = "read"
	ActionClassWrite       = "write"
	ActionClassDelete      = "delete"
	ActionClassPermissions = "permissions"
	ActionClassCredentials = "credentials"
	ActionClassUnknown     = "unknown"
)

// ExposureReachResource is one resource (or resource pattern) reached.
type ExposureReachResource struct {
	Ref        string   `json:"ref"`
	Name       string   `json:"name,omitempty"`
	Classes    []string `json:"action_classes"`
	CrownJewel bool     `json:"crown_jewel"`
	// Path is how: the policy that grants it ("policy <name>", "group <g> policy <name>").
	Path string `json:"path"`
}

// ExposureReach is one identity's reach.
type ExposureReach struct {
	// Known: the identity's permissions were read. false when the identity
	// is not in discovery's inventory (another account, not scanned yet).
	Known       bool                    `json:"known"`
	Source      string                  `json:"source"`
	Statement   string                  `json:"statement"`
	Classes     []string                `json:"action_classes"`
	Resources   []ExposureReachResource `json:"resources"`
	CrownJewels []ExposureReachResource `json:"crown_jewels"`
	Truncated   bool                    `json:"truncated"`
	Notes       []string                `json:"notes"`
}

// Empty reports whether the reach is known and grants nothing.
func (r ExposureReach) Empty() bool { return r.Known && len(r.Classes) == 0 }

// HasClass reports whether the reach includes one of the classes.
func (r ExposureReach) HasClass(classes ...string) bool {
	for _, c := range r.Classes {
		for _, w := range classes {
			if c == w {
				return true
			}
		}
	}
	return false
}

// ExposureReachSource computes the reach of identities by ARN, on tx (a
// transaction under row-level security for ws). An identity it knows
// nothing about may be absent.
type ExposureReachSource interface {
	Reach(tx *gorm.DB, ws uuid.UUID, identityARNs []string) (map[string]ExposureReach, error)
	Name() string
}

var exposureReach = struct {
	sync.RWMutex
	src ExposureReachSource
}{}

// SetExposureReachSource installs the reach source (C3's service; nil
// restores the fallback). It returns the undo.
func SetExposureReachSource(s ExposureReachSource) (restore func()) {
	exposureReach.Lock()
	prev := exposureReach.src
	exposureReach.src = s
	exposureReach.Unlock()
	return func() { SetExposureReachSource(prev) }
}

func exposureReachSource() ExposureReachSource {
	exposureReach.RLock()
	defer exposureReach.RUnlock()
	if exposureReach.src != nil {
		return exposureReach.src
	}
	return fallbackReach{}
}

// ExposureReachFallbackName names the fallback in every reach it returns.
const ExposureReachFallbackName = "fallback_policy_documents"

const (
	reachStatement      = "configured path, not proven access"
	reachMaxResources   = 50
	reachMaxCrownJewels = 2000
)

type fallbackReach struct{}

func (fallbackReach) Name() string { return ExposureReachFallbackName }

func (fallbackReach) Reach(tx *gorm.DB, ws uuid.UUID, arns []string) (map[string]ExposureReach, error) {
	out := map[string]ExposureReach{}
	if len(arns) == 0 {
		return out, nil
	}
	var ids []struct {
		ID       uuid.UUID
		NativeID string
	}
	if err := tx.Raw(`SELECT id, native_id FROM cloud_identity WHERE workspace_id = ? AND native_id IN ?`, ws, arns).Scan(&ids).Error; err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return out, nil
	}
	idList := make([]uuid.UUID, 0, len(ids))
	arnOf := map[uuid.UUID]string{}
	for _, i := range ids {
		idList = append(idList, i.ID)
		arnOf[i.ID] = i.NativeID
	}
	// Groups of users: their policies count too.
	var groups []struct {
		UserIdentityID  uuid.UUID
		GroupIdentityID uuid.UUID
		GroupName       string
	}
	if remHasRelation(tx, "cloud_group_membership") {
		if err := tx.Raw(`SELECT m.user_identity_id, m.group_identity_id, COALESCE(g.name, '') AS group_name
		    FROM cloud_group_membership m LEFT JOIN cloud_identity g ON g.workspace_id = m.workspace_id AND g.id = m.group_identity_id
		   WHERE m.workspace_id = ? AND m.user_identity_id IN ?`, ws, idList).Scan(&groups).Error; err != nil {
			return nil, err
		}
	}
	holders := append([]uuid.UUID{}, idList...)
	groupOf := map[uuid.UUID][]struct {
		user uuid.UUID
		name string
	}{}
	for _, g := range groups {
		holders = append(holders, g.GroupIdentityID)
		groupOf[g.GroupIdentityID] = append(groupOf[g.GroupIdentityID], struct {
			user uuid.UUID
			name string
		}{g.UserIdentityID, g.GroupName})
	}
	var pols []struct {
		PrincipalIdentityID uuid.UUID
		Name                string
		Document            string
	}
	if err := tx.Raw(`SELECT pa.principal_identity_id, cp.name, cp.document::text AS document
	    FROM cloud_policy_attachment pa
	    JOIN cloud_policy cp ON cp.workspace_id = pa.workspace_id AND cp.id = pa.policy_row_id
	   WHERE pa.workspace_id = ? AND pa.principal_identity_id IN ? AND pa.attachment_kind IN ('attached', 'inline')
	     AND cp.document IS NOT NULL ORDER BY cp.name`, ws, holders).Scan(&pols).Error; err != nil {
		return nil, err
	}
	var jewels []struct {
		NativeID string
		Name     string
	}
	if remHasColumn(tx, "cloud_resource", "crown_jewel") {
		if err := tx.Raw(`SELECT native_id, name FROM cloud_resource WHERE workspace_id = ? AND crown_jewel ORDER BY native_id LIMIT ?`,
			ws, reachMaxCrownJewels).Scan(&jewels).Error; err != nil {
			return nil, err
		}
	}
	type acc struct {
		classes map[string]bool
		res     map[string]*ExposureReachResource
		jewels  map[string]*ExposureReachResource
		notes   map[string]bool
	}
	per := map[uuid.UUID]*acc{}
	for _, id := range idList {
		per[id] = &acc{classes: map[string]bool{}, res: map[string]*ExposureReachResource{}, jewels: map[string]*ExposureReachResource{}, notes: map[string]bool{}}
	}
	apply := func(a *acc, pathText, doc string) {
		stmts, _, err := awsdiscovery.ParsePolicyDocument(doc)
		if err != nil {
			a.notes["a policy document could not be parsed: "+pathText] = true
			return
		}
		for _, st := range stmts {
			if st.Effect != "allow" {
				continue
			}
			classes := map[string]bool{}
			for _, act := range st.Actions {
				for _, c := range classifyActionFallback(act) {
					classes[c] = true
				}
			}
			if len(st.NotActions) > 0 {
				for _, c := range allActionClasses {
					classes[c] = true
				}
				a.notes["NotAction statements read as every class"] = true
			}
			if st.Condition != "" {
				a.notes["conditions are not evaluated"] = true
			}
			cl := sortedKeys(classes)
			for c := range classes {
				a.classes[c] = true
			}
			patterns := st.Resources
			if len(st.NotResources) > 0 || st.Unbounded() {
				patterns = []string{"*"}
			}
			for _, pat := range patterns {
				r := a.res[pat]
				if r == nil {
					r = &ExposureReachResource{Ref: pat, Path: pathText}
					a.res[pat] = r
				}
				r.Classes = mergeClasses(r.Classes, cl)
				for _, j := range jewels {
					if !arnPatternMatch(pat, j.NativeID) || !actionsTouchService(st.Actions, st.NotActions, j.NativeID) {
						continue
					}
					jr := a.jewels[j.NativeID]
					if jr == nil {
						jr = &ExposureReachResource{Ref: j.NativeID, Name: j.Name, CrownJewel: true, Path: pathText}
						a.jewels[j.NativeID] = jr
					}
					jr.Classes = mergeClasses(jr.Classes, cl)
				}
			}
		}
	}
	for _, p := range pols {
		if a := per[p.PrincipalIdentityID]; a != nil {
			apply(a, "policy "+p.Name, p.Document)
		}
		for _, g := range groupOf[p.PrincipalIdentityID] {
			if a := per[g.user]; a != nil {
				apply(a, "group "+g.name+" policy "+p.Name, p.Document)
			}
		}
	}
	for id, a := range per {
		r := ExposureReach{Known: true, Source: ExposureReachFallbackName, Statement: reachStatement, Classes: sortedKeys(a.classes),
			Resources: []ExposureReachResource{}, CrownJewels: []ExposureReachResource{},
			Notes: append([]string{"explicit denies, permission boundaries and SCPs are not evaluated by the fallback"}, sortedKeys(a.notes)...)}
		for _, k := range sortedResKeys(a.res) {
			if len(r.Resources) == reachMaxResources {
				r.Truncated = true
				break
			}
			r.Resources = append(r.Resources, *a.res[k])
		}
		for _, k := range sortedResKeys(a.jewels) {
			r.CrownJewels = append(r.CrownJewels, *a.jewels[k])
		}
		out[arnOf[id]] = r
	}
	return out, nil
}

var allActionClasses = []string{ActionClassRead, ActionClassWrite, ActionClassDelete, ActionClassPermissions, ActionClassCredentials}

func sortedResKeys(m map[string]*ExposureReachResource) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func mergeClasses(a, b []string) []string {
	m := map[string]bool{}
	for _, x := range a {
		m[x] = true
	}
	for _, x := range b {
		m[x] = true
	}
	return sortedKeys(m)
}

func remHasColumn(tx *gorm.DB, table, column string) bool {
	var n int64
	// TENANT-EXEMPT: reads the Postgres catalog only (information_schema), no workspace data.
	_ = tx.Raw(`SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = ? AND column_name = ?`,
		table, column).Scan(&n).Error
	return n > 0
}

// arnPatternMatch matches an IAM Resource pattern (* and ?) against an ARN.
func arnPatternMatch(pattern, arn string) bool {
	if pattern == "*" {
		return true
	}
	ok, err := path.Match(strings.ReplaceAll(pattern, "/", "\x00"), strings.ReplaceAll(arn, "/", "\x00"))
	if err == nil && ok {
		return true
	}
	// A bucket pattern also names the bucket's objects (arn:aws:s3:::b/*):
	// a crown-jewel bucket is reached by its objects' grants.
	if strings.HasPrefix(arn, "arn:aws") && strings.Contains(arn, ":s3:::") && !strings.Contains(arn, "/") {
		return strings.HasPrefix(pattern, arn+"/")
	}
	return false
}

// actionsTouchService reports whether a statement's actions can act on the
// service of an ARN ("*" and NotAction always can).
func actionsTouchService(actions, notActions []string, arn string) bool {
	if len(notActions) > 0 {
		return true
	}
	parts := strings.SplitN(arn, ":", 4)
	svc := ""
	if len(parts) >= 3 {
		svc = parts[2]
	}
	for _, a := range actions {
		if a == "*" {
			return true
		}
		if p, _, ok := strings.Cut(a, ":"); ok && strings.EqualFold(p, svc) {
			return true
		}
	}
	return false
}

// Verb prefixes of each class (an action's name after the service prefix).
var (
	readVerbs   = []string{"Get", "List", "Describe", "Head", "Scan", "Query", "Select", "Search", "Lookup", "BatchGet", "Download", "Receive", "View", "Filter", "Read", "Retrieve", "Export", "Decrypt", "Verify", "Check"}
	deleteVerbs = []string{"Delete", "Remove", "Terminate", "Purge", "Destroy", "Deregister", "Revoke", "Cancel", "Abort", "Empty"}
	writeVerbs  = []string{"Put", "Create", "Update", "Modify", "Set", "Add", "Attach", "Detach", "Invoke", "Send", "Publish", "Start", "Stop", "Run", "Copy", "Upload", "Restore", "Import", "Tag", "Untag", "Enable", "Disable", "Associate", "Disassociate", "Register", "Execute", "Batch", "Write", "Encrypt", "Generate", "Rotate", "Replicate", "Change", "Reboot", "Respond", "Admin", "Confirm", "Initiate", "Complete", "Reset", "Sign", "Assume"}
)

// permissionVerbs are permission changes outside IAM.
var permissionActions = map[string]bool{
	"s3:putbucketpolicy": true, "s3:deletebucketpolicy": true, "s3:putbucketacl": true, "s3:putobjectacl": true,
	"s3:putbucketpublicaccessblock": true, "s3:deletebucketpublicaccessblock": true, "s3:putaccountpublicaccessblock": true,
	"kms:putkeypolicy": true, "kms:creategrant": true, "lambda:addpermission": true, "lambda:removepermission": true,
	"sqs:addpermission": true, "sqs:setqueueattributes": true, "sns:addpermission": true, "sns:settopicattributes": true,
	"secretsmanager:putresourcepolicy": true, "secretsmanager:deleteresourcepolicy": true,
	"cognito-identity:setidentitypoolroles": true, "logs:putresourcepolicy": true, "ecr:setrepositorypolicy": true,
	"organizations:attachpolicy": true, "sts:setsourceidentity": false,
}

// credentialActions create or hand out keys, tokens or passwords.
var credentialActions = map[string]bool{
	"iam:createaccesskey": true, "iam:createloginprofile": true, "iam:updateloginprofile": true,
	"iam:createservicespecificcredential": true, "iam:resetservicespecificcredential": true, "iam:uploadsshpublickey": true,
	"iam:uploadsigningcertificate": true, "iam:createvirtualmfadevice": true,
	"sts:assumerole": true, "sts:assumerolewithwebidentity": true, "sts:assumerolewithsaml": true,
	"sts:getsessiontoken": true, "sts:getfederationtoken": true,
	"cognito-identity:getcredentialsforidentity": true, "cognito-identity:getopenidtoken": true,
	"cognito-identity:getopenidtokenfordeveloperidentity": true,
	"cognito-idp:admincreateuser":                         true, "cognito-idp:adminsetuserpassword": true, "cognito-idp:admininitiateauth": true,
	"ecr:getauthorizationtoken": true, "codeartifact:getauthorizationtoken": true, "rds-db:connect": true,
}

// classifyActionFallback gives an IAM action its classes (§6.3): read, write,
// delete, permissions, credentials, unknown -- never read by default. A
// wildcard gives every class the service can have. The fallback reach's
// classifier; C3's reach classes with internal/awsactions.
func classifyActionFallback(action string) []string {
	a := strings.TrimSpace(action)
	if a == "*" {
		return allActionClasses
	}
	svc, verb, ok := strings.Cut(a, ":")
	if !ok || svc == "" || verb == "" {
		return []string{ActionClassUnknown}
	}
	svc = strings.ToLower(svc)
	if verb == "*" {
		switch svc {
		case "iam", "sts", "cognito-identity", "cognito-idp":
			return allActionClasses
		}
		return []string{ActionClassDelete, ActionClassPermissions, ActionClassRead, ActionClassWrite}
	}
	lower := svc + ":" + strings.ToLower(verb)
	if strings.Contains(verb, "*") {
		// A partial wildcard: the classes of every verb it can match.
		prefix := strings.ToLower(strings.TrimRight(verb[:strings.Index(verb, "*")], "?"))
		set := map[string]bool{}
		for _, list := range []struct {
			verbs []string
			class string
		}{{readVerbs, ActionClassRead}, {deleteVerbs, ActionClassDelete}, {writeVerbs, ActionClassWrite}} {
			for _, v := range list.verbs {
				lv := strings.ToLower(v)
				if strings.HasPrefix(lv, prefix) || strings.HasPrefix(prefix, lv) {
					set[list.class] = true
				}
			}
		}
		for k := range credentialActions {
			if strings.HasPrefix(k, lower[:strings.Index(lower, "*")]) {
				set[ActionClassCredentials] = true
			}
		}
		for k, v := range permissionActions {
			if v && strings.HasPrefix(k, lower[:strings.Index(lower, "*")]) {
				set[ActionClassPermissions] = true
			}
		}
		if svc == "iam" && (set[ActionClassWrite] || set[ActionClassDelete]) {
			set[ActionClassPermissions] = true
		}
		if len(set) == 0 {
			return []string{ActionClassUnknown}
		}
		return sortedKeys(set)
	}
	if credentialActions[lower] {
		return []string{ActionClassCredentials}
	}
	if permissionActions[lower] {
		return []string{ActionClassPermissions}
	}
	if svc == "iam" && verb != "PassRole" {
		for _, v := range append(append([]string{}, writeVerbs...), deleteVerbs...) {
			if strings.HasPrefix(verb, v) {
				return []string{ActionClassPermissions}
			}
		}
	}
	if svc == "iam" && verb == "PassRole" {
		return []string{ActionClassPermissions}
	}
	for _, v := range readVerbs {
		if strings.HasPrefix(verb, v) {
			return []string{ActionClassRead}
		}
	}
	for _, v := range deleteVerbs {
		if strings.HasPrefix(verb, v) {
			return []string{ActionClassDelete}
		}
	}
	for _, v := range writeVerbs {
		if strings.HasPrefix(verb, v) {
			return []string{ActionClassWrite}
		}
	}
	return []string{ActionClassUnknown}
}

// reachJSON is a reach for the exposure row (never nil slices).
func reachJSON(r ExposureReach) json.RawMessage {
	if r.Classes == nil {
		r.Classes = []string{}
	}
	if r.Resources == nil {
		r.Resources = []ExposureReachResource{}
	}
	if r.CrownJewels == nil {
		r.CrownJewels = []ExposureReachResource{}
	}
	if r.Notes == nil {
		r.Notes = []string{}
	}
	b, _ := json.Marshal(r)
	return b
}
