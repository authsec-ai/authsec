package awsdiscovery

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

/* managed_policy_shape.go: the exact IAM documents AuthSec's event-stream
   templates give their roles, resolved for one recorded stack (tracking
   shadow, S06 approved provisioning, AS-311).

   The live own-provisioning check compares a trust's principals and an
   inline policy's actions (a subset). The tracking explanation is stricter:
   every statement's effect, actions, resources, principals and conditions
   must equal the template's, resolved with the recorded stack's partition,
   region, account, stack name, ConnectorId and the recorded ARNs of the
   stack's other resources. Anything the resolver cannot resolve (another
   parameter, a condition function such as !If, a resource not recorded)
   makes the expected shape unknown, and an unknown shape explains nothing. */

// ErrShapeUnresolved: the template's document names something the stack's
// context cannot resolve.
var ErrShapeUnresolved = errors.New("template document not resolvable for this stack")

// ManagedShapeContext is what one recorded stack resolves its template with.
type ManagedShapeContext struct {
	Partition, Region, AccountID, StackName string
	// Params are the stack's known parameters (ConnectorId).
	Params map[string]string
	// Arn is the recorded ARN of another resource of the same stack
	// (!GetAtt <logical>.Arn); suffix: AWS appends "/<generated id>" to the
	// recorded ARN (an API destination's or connection's Arn attribute).
	Arn func(logical string) (arn string, suffix bool, ok bool)
}

// shapeSuffix marks a resolved value AWS completes with "/<generated id>".
const shapeSuffix = "\x00ID"

var templateResources struct {
	once sync.Once
	m    map[string]*yaml.Node
	err  error
}

func managedTemplateResource(logical string) (*yaml.Node, error) {
	templateResources.once.Do(func() {
		templateResources.m = map[string]*yaml.Node{}
		for _, tpl := range []string{AgentEventStreamTemplate, AgentEventStreamStackSetTemplate} {
			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(tpl), &doc); err != nil {
				templateResources.err = err
				return
			}
			res := yamlChild(yamlChild(&doc, ""), "Resources")
			for i := 0; res != nil && i+1 < len(res.Content); i += 2 {
				templateResources.m[res.Content[i].Value] = res.Content[i+1]
			}
		}
	})
	if templateResources.err != nil {
		return nil, templateResources.err
	}
	n := templateResources.m[logical]
	if n == nil {
		return nil, fmt.Errorf("%w: no template resource %s", ErrShapeUnresolved, logical)
	}
	return n, nil
}

// ManagedRoleTrustShape is the canonical trust document (one entry per
// statement, agentruntime.CanonicalPolicyStatement) the template gives the
// role logical, resolved with ctx.
func ManagedRoleTrustShape(logical string, ctx ManagedShapeContext) ([]string, error) {
	return ManagedRoleTrustShapeAt(AgentEventStreamTemplateVersion, logical, ctx)
}

// ManagedRoleTrustShapeAt is ManagedRoleTrustShape for the published
// template version (managed_template_registry.go): ErrTemplateVersion
// unless that version's document is verified.
func ManagedRoleTrustShapeAt(version, logical string, ctx ManagedShapeContext) ([]string, error) {
	n, err := managedTemplateResourceAt(version, logical)
	if err != nil {
		return nil, err
	}
	return documentShape(yamlChild(yamlChild(n, "Properties"), "AssumeRolePolicyDocument"), ctx)
}

// ManagedRoleInlineShape is the role's one inline policy: its name and
// canonical statements, resolved with ctx.
func ManagedRoleInlineShape(logical string, ctx ManagedShapeContext) (string, []string, error) {
	return ManagedRoleInlineShapeAt(AgentEventStreamTemplateVersion, logical, ctx)
}

// ManagedRoleInlineShapeAt is ManagedRoleInlineShape for the published
// template version.
func ManagedRoleInlineShapeAt(version, logical string, ctx ManagedShapeContext) (string, []string, error) {
	n, err := managedTemplateResourceAt(version, logical)
	if err != nil {
		return "", nil, err
	}
	pols := yamlSeq(yamlChild(yamlChild(n, "Properties"), "Policies"))
	if len(pols) != 1 {
		return "", nil, fmt.Errorf("%w: %s has %d inline policies", ErrShapeUnresolved, logical, len(pols))
	}
	name := yamlValue(yamlChild(pols[0], "PolicyName"))
	if name == "" || yamlChild(pols[0], "PolicyName").ShortTag() != "!!str" {
		return "", nil, fmt.Errorf("%w: %s policy name", ErrShapeUnresolved, logical)
	}
	shape, err := documentShape(yamlChild(pols[0], "PolicyDocument"), ctx)
	return name, shape, err
}

// ManagedRoleGrant is one Allow statement of a role's inline policy: its
// actions, and whether its resources or conditions narrow them. A narrowed
// statement naming an action may still not allow a given call.
type ManagedRoleGrant struct {
	Actions  []string
	Narrowed bool
}

// ManagedRoleGrantsAt is the inline policy the published template version
// gives the role logical, by statement: ErrTemplateVersion unless that
// version's document is verified. It needs no stack context, because
// resources are only told apart from "*". A statement that isn't a plain
// Allow of listed actions (a Deny could take one back) is an error.
func ManagedRoleGrantsAt(version, logical string) ([]ManagedRoleGrant, error) {
	n, err := managedTemplateResourceAt(version, logical)
	if err != nil {
		return nil, err
	}
	var out []ManagedRoleGrant
	for _, p := range yamlSeq(yamlChild(yamlChild(n, "Properties"), "Policies")) {
		for _, st := range yamlSeq(yamlChild(yamlChild(p, "PolicyDocument"), "Statement")) {
			actions, err := resolveList(yamlChild(st, "Action"), ManagedShapeContext{})
			if err != nil {
				return nil, err
			}
			if yamlValue(yamlChild(st, "Effect")) != "Allow" || len(actions) == 0 {
				return nil, fmt.Errorf("%w: %s has a statement that isn't a plain Allow", ErrShapeUnresolved, logical)
			}
			res, err := resolveList(yamlChild(st, "Resource"), ManagedShapeContext{})
			every := err == nil && slices.Contains(res, "*")
			out = append(out, ManagedRoleGrant{Actions: actions, Narrowed: !every || yamlChild(st, "Condition") != nil})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: %s has no inline policy", ErrShapeUnresolved, logical)
	}
	return out, nil
}

func documentShape(doc *yaml.Node, ctx ManagedShapeContext) ([]string, error) {
	stmts := yamlSeq(yamlChild(doc, "Statement"))
	if len(stmts) == 0 {
		return nil, fmt.Errorf("%w: no statements", ErrShapeUnresolved)
	}
	var out []string
	for _, st := range stmts {
		if st.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%w: statement is not a mapping", ErrShapeUnresolved)
		}
		vals := func(key string) ([]string, error) { return resolveList(yamlChild(st, key), ctx) }
		effect, err := resolveScalar(yamlChild(st, "Effect"), ctx)
		if err != nil {
			return nil, err
		}
		var lists [4][]string
		for i, k := range []string{"Action", "NotAction", "Resource", "NotResource"} {
			if lists[i], err = vals(k); err != nil {
				return nil, err
			}
		}
		var principals []string
		notPrincipal := false
		for _, k := range []string{"Principal", "NotPrincipal"} {
			p := yamlChild(st, k)
			if p == nil {
				continue
			}
			notPrincipal = notPrincipal || k == "NotPrincipal"
			if p.Kind == yaml.ScalarNode && p.Value == "*" && p.ShortTag() == "!!str" {
				principals = append(principals, "*")
				continue
			}
			if p.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("%w: principal", ErrShapeUnresolved)
			}
			for j := 0; j+1 < len(p.Content); j += 2 {
				vs, err := resolveList(p.Content[j+1], ctx)
				if err != nil {
					return nil, err
				}
				for _, v := range vs {
					principals = append(principals, strings.ToLower(p.Content[j].Value)+":"+v)
				}
			}
		}
		var conds []string
		if c := yamlChild(st, "Condition"); c != nil {
			if c.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("%w: condition", ErrShapeUnresolved)
			}
			for j := 0; j+1 < len(c.Content); j += 2 {
				keys := c.Content[j+1]
				if keys.Kind != yaml.MappingNode {
					return nil, fmt.Errorf("%w: condition %s", ErrShapeUnresolved, c.Content[j].Value)
				}
				for k := 0; k+1 < len(keys.Content); k += 2 {
					vs, err := resolveList(keys.Content[k+1], ctx)
					if err != nil {
						return nil, err
					}
					conds = append(conds, agentruntime.ConditionEntry(c.Content[j].Value, keys.Content[k].Value, vs))
				}
			}
		}
		out = append(out, agentruntime.CanonicalPolicyStatement(effect, lists[0], lists[1], lists[2], lists[3], principals,
			notPrincipal, conds))
	}
	return out, nil
}

func resolveList(n *yaml.Node, ctx ManagedShapeContext) ([]string, error) {
	if n == nil {
		return nil, nil
	}
	if n.Kind == yaml.SequenceNode && n.ShortTag() == "!!seq" {
		var out []string
		for _, c := range n.Content {
			v, err := resolveScalar(c, ctx)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	v, err := resolveScalar(n, ctx)
	if err != nil {
		return nil, err
	}
	return []string{v}, nil
}

var subVar = regexp.MustCompile(`\$\{([^}]*)\}`)

// resolveScalar resolves a plain scalar, !Ref, !Sub (string form) and
// !GetAtt X.Arn; anything else is unresolved.
func resolveScalar(n *yaml.Node, ctx ManagedShapeContext) (string, error) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return "", fmt.Errorf("%w: a value that is not a scalar", ErrShapeUnresolved)
	}
	switch n.ShortTag() {
	case "!!str", "!!bool", "!!int", "!!float":
		return n.Value, nil
	case "!Ref":
		return resolveVar(n.Value, ctx)
	case "!GetAtt":
		return resolveVar(n.Value, ctx)
	case "!Sub":
		var err error
		out := subVar.ReplaceAllStringFunc(n.Value, func(m string) string {
			v, e := resolveVar(m[2:len(m)-1], ctx)
			if e != nil && err == nil {
				err = e
			}
			return v
		})
		return out, err
	}
	return "", fmt.Errorf("%w: tag %s", ErrShapeUnresolved, n.Tag)
}

func resolveVar(name string, ctx ManagedShapeContext) (string, error) {
	var v string
	switch name {
	case "AWS::Partition":
		v = ctx.Partition
	case "AWS::Region":
		v = ctx.Region
	case "AWS::AccountId":
		v = ctx.AccountID
	case "AWS::StackName":
		v = ctx.StackName
	default:
		if logical, ok := strings.CutSuffix(name, ".Arn"); ok {
			if ctx.Arn == nil {
				return "", fmt.Errorf("%w: %s", ErrShapeUnresolved, name)
			}
			arn, suffix, ok := ctx.Arn(logical)
			if !ok || arn == "" {
				return "", fmt.Errorf("%w: %s not recorded", ErrShapeUnresolved, name)
			}
			if suffix {
				arn += shapeSuffix
			}
			return arn, nil
		}
		v = ctx.Params[name]
	}
	if v == "" {
		return "", fmt.Errorf("%w: %s", ErrShapeUnresolved, name)
	}
	return v, nil
}

// ShapeMatches reports whether got (an event's canonical statements) is
// exactly want (the template's): the same number of statements, each equal
// to one of want's, a recorded ARN that AWS completes with "/<id>" matching
// that ARN plus one path segment.
func ShapeMatches(got, want []string) bool {
	if len(got) == 0 || len(got) != len(want) {
		return false
	}
	used := make([]bool, len(got))
	for _, w := range want {
		re, err := regexp.Compile("^" + strings.ReplaceAll(regexp.QuoteMeta(w), shapeSuffix, `/[^/,;&|]+`) + "$")
		if err != nil {
			return false
		}
		found := false
		for i, g := range got {
			if !used[i] && re.MatchString(g) {
				used[i], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
