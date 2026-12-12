package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const modulePath = "github.com/0xDive/ferventio-backend"

// Package groups are explicit ownership boundaries, including any subpackages.
// A new group needs an intentional policy change rather than an implicit edge.
var allowedImports = map[string][]string{
	"internal/domain":                       {},
	"internal/config":                       {},
	"internal/security":                     {"internal/domain"},
	"internal/application":                  {"internal/application/delivery", "internal/application/eventinbox", "internal/application/eventprocessor", "internal/application/pushsocket", "internal/application/settingssync", "internal/application/twitchoauth", "internal/config", "internal/domain", "internal/security"},
	"internal/application/delivery":         {"internal/application/internal/keylock", "internal/domain", "internal/security"},
	"internal/application/eventinbox":       {"internal/domain"},
	"internal/application/eventprocessor":   {"internal/application/internal/keylock", "internal/domain"},
	"internal/application/internal/keylock": {},
	"internal/application/pushsocket":       {"internal/domain", "internal/security"},
	"internal/application/settingssync":     {"internal/domain"},
	"internal/application/twitchoauth":      {"internal/config", "internal/domain", "internal/security"},
	"internal/push":                         {"internal/config", "internal/domain", "internal/security"},
	"internal/storage/memory":               {"internal/config", "internal/domain", "internal/security"},
	"internal/storage/postgres":             {"internal/config", "internal/domain", "internal/security"},
	"cmd/ferventio-backend":                 {"internal/application", "internal/config", "internal/domain", "internal/push", "internal/security", "internal/storage/postgres"},
	"cmd/ferventio-migrate-json":            {"internal/config", "internal/storage/postgres"},
	"cmd/vapid":                             {},
}

func packageGroup(path string) string {
	best := ""
	for group := range allowedImports {
		if (path == group || strings.HasPrefix(path, group+"/")) && len(group) > len(best) {
			best = group
		}
	}
	return best
}

func importAllowed(source, target string, test bool) bool {
	if source == "" || target == "" {
		return false
	}
	if source == target {
		return true
	}
	if test && target == "internal/storage/memory" && (source == "internal/application" || source == "internal/application/eventinbox" || source == "internal/application/delivery" || source == "internal/application/eventprocessor" || source == "internal/application/settingssync" || source == "internal/application/twitchoauth" || source == "internal/storage/postgres" || source == "cmd/ferventio-backend") {
		return true
	}
	for _, allowed := range allowedImports[source] {
		if allowed == target {
			return true
		}
	}
	return false
}

// canonicalReexports identifies direct package-level aliases of authoritative
// types, errors, constants and functions. A new named type or a derived value
// is not a re-export. This rule intentionally does not type-check expressions.
func canonicalReexports(file *ast.File, owners map[string]bool) []string {
	var names []string
	isCanonicalSelector := func(expr ast.Expr) bool {
		selector, ok := expr.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := selector.X.(*ast.Ident)
		return ok && owners[pkg.Name]
	}
	for _, declaration := range file.Decls {
		decl, ok := declaration.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range decl.Specs {
			switch spec := spec.(type) {
			case *ast.TypeSpec:
				if spec.Assign.IsValid() && isCanonicalSelector(spec.Type) {
					names = append(names, spec.Name.Name)
				}
			case *ast.ValueSpec:
				if len(spec.Names) != len(spec.Values) {
					continue
				}
				for i, value := range spec.Values {
					if spec.Names[i].Name != "_" && isCanonicalSelector(value) {
						names = append(names, spec.Names[i].Name)
					}
				}
			}
		}
	}
	return names
}

// Inspect every source file, including build-tagged files; Go's parser ignores
// mentions of package paths in comments, SQL, and ordinary string literals.
func checkImports(root string) ([]string, error) {
	var violations []string
	postgresWired := false
	for _, directory := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
				return nil
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relative = filepath.ToSlash(relative)
			source := packageGroup(filepath.ToSlash(filepath.Dir(relative)))
			if source == "" {
				violations = append(violations, fmt.Sprintf("%s: unknown package group", relative))
				return nil
			}
			isTest := strings.HasSuffix(relative, "_test.go")
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			canonicalOwners := make(map[string]bool)
			for _, spec := range file.Imports {
				importPath, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return err
				}
				if !strings.HasPrefix(importPath, modulePath+"/") && importPath != modulePath {
					continue
				}
				targetPath := strings.TrimPrefix(importPath, modulePath+"/")
				target := packageGroup(targetPath)
				if spec.Name != nil && spec.Name.Name == "." {
					violations = append(violations, fmt.Sprintf("%s: dot import hides ownership of %s", relative, importPath))
				}
				if targetPath == "internal/domain" || targetPath == "internal/config" || targetPath == "internal/security" {
					name := filepath.Base(importPath)
					if spec.Name != nil {
						name = spec.Name.Name
					}
					canonicalOwners[name] = true
				}
				if source == "cmd/ferventio-backend" && !isTest && targetPath == "internal/storage/postgres" {
					postgresWired = true
				}
				if !importAllowed(source, target, isTest) {
					violations = append(violations, fmt.Sprintf("%s: forbidden import %s", relative, importPath))
				}
			}
			if !isTest && (strings.HasPrefix(source, "internal/application") || source == "internal/storage/memory" || source == "internal/storage/postgres") {
				for _, name := range canonicalReexports(file, canonicalOwners) {
					violations = append(violations, fmt.Sprintf("%s: direct canonical re-export %s; use the owning package", relative, name))
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if !postgresWired {
		violations = append(violations, "production composition root does not wire PostgreSQL storage")
	}
	return violations, nil
}

func main() {
	violations, err := checkImports(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, "architecture error:", err)
		os.Exit(1)
	}
	for _, violation := range violations {
		fmt.Fprintln(os.Stderr, "architecture error:", violation)
	}
	if len(violations) > 0 {
		os.Exit(1)
	}
}
