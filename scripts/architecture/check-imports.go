package main

import (
	"fmt"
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
	"internal/domain":            {},
	"internal/config":            {},
	"internal/security":          {"internal/domain"},
	"internal/application":       {"internal/config", "internal/domain", "internal/security"},
	"internal/push":              {"internal/config", "internal/domain", "internal/security"},
	"internal/storage/memory":    {"internal/config", "internal/domain", "internal/security"},
	"internal/storage/postgres":  {"internal/config", "internal/domain", "internal/security"},
	"cmd/ferventio-backend":      {"internal/application", "internal/config", "internal/domain", "internal/push", "internal/security", "internal/storage/postgres"},
	"cmd/ferventio-migrate-json": {"internal/config", "internal/storage/postgres"},
	"cmd/vapid":                  {},
}

func packageGroup(path string) string {
	for group := range allowedImports {
		if path == group || strings.HasPrefix(path, group+"/") {
			return group
		}
	}
	return ""
}

func importAllowed(source, target string, test bool) bool {
	if source == "" || target == "" {
		return false
	}
	if source == target {
		return true
	}
	if test && target == "internal/storage/memory" && (source == "internal/application" || source == "internal/storage/postgres" || source == "cmd/ferventio-backend") {
		return true
	}
	for _, allowed := range allowedImports[source] {
		if allowed == target {
			return true
		}
	}
	return false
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
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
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
				if source == "cmd/ferventio-backend" && !isTest && targetPath == "internal/storage/postgres" {
					postgresWired = true
				}
				if !importAllowed(source, target, isTest) {
					violations = append(violations, fmt.Sprintf("%s: forbidden import %s", relative, importPath))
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
