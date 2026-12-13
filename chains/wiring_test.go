// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chains

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// TestBuildChainWiresTheEffectiveRoster reads buildChain's source and pins the three
// facts the membership gate depends on, none of which a unit test can reach because
// buildChain needs a full VM: (1) `networkID` comes from chainNetworkIDs' EFFECTIVE
// result, the id the engine, windower, verifier and stake source use; (2) `members` is
// a roster over m.Validators and exactly that networkID; (3) the block handler and the
// gossiper both receive `members`.
func TestBuildChainWiresTheEffectiveRoster(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "manager.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var build *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "buildChain" {
			build = fd
		}
	}
	if build == nil {
		t.Fatal("buildChain not found")
	}

	var effective, rosterNet, rosterSet, blockArg, gossipArg bool
	ast.Inspect(build, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			// _, networkID := chainNetworkIDs(...) — the second result is the effective id.
			if len(x.Lhs) == 2 && len(x.Rhs) == 1 {
				if c, ok := x.Rhs[0].(*ast.CallExpr); ok && identName(c.Fun) == "chainNetworkIDs" &&
					identName(x.Lhs[1]) == "networkID" {
					effective = true
				}
			}
			if len(x.Lhs) == 1 && identName(x.Lhs[0]) == "members" && len(x.Rhs) == 1 {
				if cl, ok := x.Rhs[0].(*ast.CompositeLit); ok && identName(cl.Type) == "roster" {
					for _, e := range cl.Elts {
						kv := e.(*ast.KeyValueExpr)
						switch identName(kv.Key) {
						case "networkID":
							rosterNet = identName(kv.Value) == "networkID"
						case "set":
							if s, ok := kv.Value.(*ast.SelectorExpr); ok {
								rosterSet = identName(s.X) == "m" && s.Sel.Name == "Validators"
							}
						}
					}
				}
			}
		case *ast.CallExpr:
			switch identName(x.Fun) {
			case "newBlockHandler":
				blockArg = len(x.Args) > 0 && identName(x.Args[len(x.Args)-1]) == "members"
			case "newNetworkGossiper":
				gossipArg = len(x.Args) == 6 && identName(x.Args[4]) == "members"
			}
		}
		return true
	})
	for name, ok := range map[string]bool{
		"networkID is the effective result of chainNetworkIDs": effective,
		"members is built over networkID":                      rosterNet,
		"members is built over m.Validators":                   rosterSet,
		"newBlockHandler receives members":                     blockArg,
		"newNetworkGossiper receives members":                  gossipArg,
	} {
		if !ok {
			t.Errorf("buildChain wiring broken: %s", name)
		}
	}
}

func identName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}
