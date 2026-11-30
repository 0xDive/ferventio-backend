package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportPolicy(t *testing.T) {
	cases := []struct {
		source string
		target string
		test   bool
		want   bool
	}{
		{"internal/domain", "internal/config", false, false},
		{"internal/config", "internal/security", false, false},
		{"internal/application", "internal/domain", false, true},
		{"internal/application", "internal/storage/postgres", false, false},
		{"internal/application", "internal/storage/memory", false, false},
		{"internal/application", "internal/storage/memory", true, true},
		{"internal/storage/postgres", "internal/application", false, false},
		{"internal/storage/postgres", "internal/storage/memory", true, true},
		{"internal/storage/memory", "internal/storage/postgres", false, false},
		{"internal/push", "internal/security", false, true},
		{"cmd/ferventio-backend", "internal/storage/postgres", false, true},
		{"cmd/ferventio-backend", "internal/storage/memory", false, false},
		{"internal/application", "", false, false},
	}
	for _, tc := range cases {
		if got := importAllowed(tc.source, tc.target, tc.test); got != tc.want {
			t.Errorf("importAllowed(%q, %q, %t) = %t, want %t", tc.source, tc.target, tc.test, got, tc.want)
		}
	}
}

func TestCheckImportsReadsActualImportsAndTestFiles(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"cmd/ferventio-backend/main.go": `package main
import "` + modulePath + `/internal/storage/postgres"`,
		"internal/application/allowed.go": `package application
// import "` + modulePath + `/internal/storage/memory"
const path = "` + modulePath + `/internal/storage/postgres"`,
		"internal/application/allowed_test.go": `package application
import "` + modulePath + `/internal/storage/memory"`,
		"internal/application/forbidden.go": `//go:build special

package application
import _ "` + modulePath + `/internal/storage/memory"`,
	}
	for path, contents := range files {
		absolute := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(absolute), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(absolute, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	violations, err := checkImports(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 1 || !strings.Contains(violations[0], "forbidden.go") {
		t.Fatalf("expected only the build-tagged production import to be rejected, got %v", violations)
	}
}
