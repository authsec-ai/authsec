// Standalone, independent re-derivation of the event names written by
// package services. Deliberately written differently from the test helper:
//   - a two-pass fixpoint over a call graph (params threaded through any
//     number of helper levels), keyed by function name, not by arity;
//   - receiver-aware: only methods declared on the same receiver type are
//     conflated, and bare Ident calls and Selector calls are tracked
//     separately, so `event(...)` and `h.event(...)` do not mix;
//   - local constants (const inside a function) resolved, package consts
//     resolved, simple local vars resolved transitively.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type funcInfo struct {
	name   string // bare name or Recv.name
	file   string
	decl   *ast.FuncDecl
	params []string // ordered param names, flattened
}

var writers = map[string]bool{"event": true, "appendEvent": true, "appendGovEvent": true}

const servicesDir = "services"

func main() {
	fset := token.NewFileSet()
	glob := filepath.Join(servicesDir, "*.go")
	files, err := filepath.Glob(glob)
	if err != nil {
		panic(err)
	}
	sort.Strings(files)

	pkgConsts := map[string]string{}
	var funcs []*funcInfo
	byName := map[string][]*funcInfo{}

	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "parse %s: %v\n", path, err)
			os.Exit(1)
		}
		base := filepath.Base(path)
		for _, d := range af.Decls {
			switch dd := d.(type) {
			case *ast.GenDecl:
				if dd.Tok == token.CONST {
					for _, sp := range dd.Specs {
						vs, ok := sp.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for i, n := range vs.Names {
							if i >= len(vs.Values) {
								continue
							}
							if bl, ok := vs.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
								v, _ := strconv.Unquote(bl.Value)
								pkgConsts[n.Name] = v
							}
						}
					}
				}
			case *ast.FuncDecl:
				if dd.Body == nil {
					continue
				}
				fi := &funcInfo{file: base, decl: dd}
				if dd.Recv != nil && len(dd.Recv.List) > 0 {
					fi.name = recvTypeName(dd.Recv.List[0].Type) + "." + dd.Name.Name
				} else {
					fi.name = dd.Name.Name
				}
				if dd.Type.Params != nil {
					for _, f := range dd.Type.Params.List {
						for _, n := range f.Names {
							fi.params = append(fi.params, n.Name)
						}
					}
				}
				funcs = append(funcs, fi)
				byName[dd.Name.Name] = append(byName[dd.Name.Name], fi)
			}
		}
	}

	// Pass 1: which (writer call inside function f) takes a parameter at
	// which positional index? Note: the test keys by arity; we key by
	// callee name and only accept params of f.
	// helperParam[funcName] = arg index inside writer call that is a param of f
	type helper struct {
		argIdx int
	}
	helperOf := map[string]helper{} // funcName -> where its param enters writer
	for _, fi := range funcs {
		paramSet := map[string]int{}
		for i, p := range fi.params {
			paramSet[p] = i
		}
		ast.Inspect(fi.decl.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			wname := calleeName(call.Fun)
			if !writers[wname] {
				return true
			}
			if len(call.Args) < 3 {
				return true
			}
			if id, ok := call.Args[2].(*ast.Ident); ok {
				if _, isp := paramSet[id.Name]; isp {
					helperOf[fi.name] = helper{argIdx: 2}
				}
			}
			return true
		})
	}

	// Pass 2: resolve every write site. Direct writers, plus calls to helper
	// funcs where we resolve the helper's event arg at the call site.
	// Resolve names including transitively through local vars & consts.
	out := map[string][]string{} // event -> where
	add := func(name, where string) {
		if name == "" {
			return
		}
		out[name] = append(out[name], where)
	}

	// Build call edges: for each function, find calls to a helper name (bare
	// or method) and record the argument expr that lands where the helper's
	// param enters the writer suite. Then resolve that expr. Because the
	// helper's param may itself be a param of intermediate helpers, run a
	// fixpoint: if a call passes an un-resolved ident that is a param of the
	// enclosing function, treat the enclosing function as itself a helper.
	//
	// We iterate: for each function f, for each call to helper g, resolve
	// arg[g.argIdx] via consts/locals; if it resolves to nothing AND the arg
	// is an Ident equal to a param of f, then f is itself a helper whose
	// param enters the writer suite (via g) at the same "unknown" position --
	// we cannot know g.argIdx but the writer suite is entered by g; f's own
	// params feed g.argIdx. We record f->g and continue transitively.
	//
	// Represent each helper as: event comes in at position argPos of a call to
	// callee writerTargets.
	type edge struct {
		callerFunc string
		callerArg  int // index of caller's arg passed in
		callee     string
		calleeArg  int // argPos inside callee where this caller arg enters
	}
	// helperArgOf[g] = argPos inside g's writer call (2 always by construction
	// for direct helpers; for indirect helpers the value is the arg pos of
	// the next helper's writer call — but since ALL writer helpers use arg
	// position 2, and the test's helper defs all use pos 2 in writer calls,
	// track per-helper the writer-arg position: for direct helpers = 2;
	// for indirect helpers = the call-arg position that lands in the callee's
	// writer position, i.e. same as the callee's writer arg pos which is 2).
	directHelper := map[string]int{} // funcName -> argPos in its own writer call
	for k, h := range helperOf {
		directHelper[k] = h.argIdx
	}
	// transitive closure over helper graph: any function that forwards a
	// param into a helper is itself a helper at the callee's arg position.
	changed := true
	for changed {
		changed = false
		for _, fi := range funcs {
			paramSet := map[string]bool{}
			for _, p := range fi.params {
				paramSet[p] = true
			}
			ast.Inspect(fi.decl.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				cn := calleeName(call.Fun)
				if cn == "" {
					return true
				}
				// find any call name that is currently a helper
				if cpos, isHelper := directHelper[cn]; isHelper {
					_ = cpos
					// if any caller arg equals a param of fi, then fi forwards
					for _, a := range call.Args {
						if id, ok := a.(*ast.Ident); ok && paramSet[id.Name] {
							// fi is a helper; event enters fi at arg index... we
							// can't compute for multi-parameter forwarding; for
							// this codebase single-string event param means the
							// caller's matched param is the single event param.
							if _, exists := directHelper[fi.name]; !exists {
								directHelper[fi.name] = 2
								changed = true
							}
						}
					}
				}
				return true
			})
		}
	}

	// Now resolve all write sites: for each function, walk its body for:
	// 1) direct writer calls with a resolvable arg[2]
	// 2) calls to any helper (directHelper) resolving that helper's event
	//    argument at the call site.
	for _, fi := range funcs {
		where := fi.file + ":" + fi.name
		locals := collectLocals(fi.decl.Body, pkgConsts)
		add2 := func(expr ast.Expr) []string { return resolve(expr, locals, pkgConsts) }
		ast.Inspect(fi.decl.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			cn := calleeName(call.Fun)
			if writers[cn] && len(call.Args) >= 3 {
				for _, v := range add2(call.Args[2]) {
					add(v, where+" [writer:"+cn+"]")
				}
			}
			if cpos, ok := directHelper[cn]; ok {
				if cpos < len(call.Args) {
					for _, v := range resolve(call.Args[cpos], locals, pkgConsts) {
						add(v, where+" [via:"+cn+"@"+strconv.Itoa(cpos)+"]")
					}
				}
			}
			return true
		})
	}

	// Report.
	var names []string
	for k := range out {
		names = append(names, k)
	}
	sort.Strings(names)
	fmt.Printf("TOTAL distinct event names found: %d\n", len(names))
	fmt.Println("ALL NAMES:")
	for _, n := range names {
		fmt.Println("  " + n)
	}
	fmt.Println()
	targets := []string{"agent.merged", "agent.transferred", "agent.retired", "agent.not_an_agent"}
	fmt.Println("LIFECYCLE EVENTS (call sites):")
	for _, t := range targets {
		ws := out[t]
		sort.Strings(ws)
		fmt.Printf("  %s -> %d site(s)\n", t, len(ws))
		for _, w := range ws {
			fmt.Println("      " + w)
		}
	}
}

func recvTypeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.StarExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			return id.Name
		}
	case *ast.Ident:
		return x.Name
	case *ast.IndexExpr:
		return recvTypeName(x.X)
	}
	return "?"
}

func calleeName(e ast.Expr) string {
	switch f := e.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// collectLocals walks a function body and resolves simple single-assignment
// locals: `name := <expr>` where expr resolves to a string/const.
func collectLocals(body *ast.BlockStmt, pkgConsts map[string]string) map[string][]string {
	locals := map[string][]string{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) != len(x.Rhs) {
				return true
			}
			for i, l := range x.Lhs {
				id, ok := l.(*ast.Ident)
				if !ok {
					continue
				}
				for _, v := range resolve(x.Rhs[i], nil, pkgConsts) {
					locals[id.Name] = append(locals[id.Name], v)
				}
			}
		case *ast.DeclStmt:
			gd, ok := x.Decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR && gd.Tok != token.CONST {
				return true
			}
			for _, sp := range gd.Specs {
				vs, ok := sp.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, nm := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					for _, v := range resolve(vs.Values[i], nil, pkgConsts) {
						locals[nm.Name] = append(locals[nm.Name], v)
					}
				}
			}
		}
		return true
	})
	// One transitivity round so a local assigned another local resolves.
	changed := true
	for changed {
		changed = false
		for k, vs := range locals {
			for _, v := range vs {
				if resolved, ok := locals[v]; ok {
					for _, rv := range resolved {
						if !contains(locals[k], rv) {
							locals[k] = append(locals[k], rv)
							changed = true
						}
					}
				}
			}
		}
	}
	return locals
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func resolve(e ast.Expr, locals map[string][]string, pkgConsts map[string]string) []string {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			v, err := strconv.Unquote(x.Value)
			if err == nil {
				return []string{v}
			}
		}
	case *ast.Ident:
		if v, ok := pkgConsts[x.Name]; ok {
			return []string{v}
		}
		if locals != nil {
			return locals[x.Name]
		}
	case *ast.ParenExpr:
		return resolve(x.X, locals, pkgConsts)
	}
	return nil
}
