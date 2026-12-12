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
		{"internal/application", "internal/application/eventinbox", false, true},
		{"internal/application", "internal/application/delivery", false, true},
		{"internal/application", "internal/application/settingssync", false, true},
		{"internal/application", "internal/application/twitchoauth", false, true},
		{"internal/application/twitchoauth", "internal/application", false, false},
		{"internal/application/twitchoauth", "internal/domain", false, true},
		{"internal/application/twitchoauth", "internal/application/settingssync", false, false},
		{"internal/application/twitchoauth", "internal/storage/memory", false, false},
		{"internal/application/twitchoauth", "internal/storage/memory", true, true},
		{"internal/application/settingssync", "internal/domain", false, true},
		{"internal/application/settingssync", "internal/application", false, false},
		{"internal/application/settingssync", "internal/storage/memory", false, false},
		{"internal/application/settingssync", "internal/storage/memory", true, true},
		{"internal/application", "internal/application/eventprocessor", false, true},
		{"internal/application/eventprocessor", "internal/application", false, false},
		{"internal/application/eventprocessor", "internal/application/delivery", false, false},
		{"internal/application/eventprocessor", "internal/application/internal/keylock", false, true},
		{"internal/application/delivery", "internal/application/internal/keylock", false, true},
		{"internal/application/internal/keylock", "internal/domain", false, false},
		{"internal/application/eventprocessor", "internal/storage/memory", false, false},
		{"internal/application/eventprocessor", "internal/storage/memory", true, true},
		{"internal/application", "internal/application/pushsocket", false, true},
		{"internal/application/pushsocket", "internal/application", false, false},
		{"internal/application/pushsocket", "internal/application/delivery", false, false},
		{"internal/application/pushsocket", "internal/storage/memory", false, false},
		{"internal/application/delivery", "internal/application/pushsocket", false, false},
		{"internal/application/delivery", "internal/application", false, false},
		{"internal/application/delivery", "internal/application/eventinbox", false, false},
		{"internal/application/delivery", "internal/storage/memory", false, false},
		{"internal/application/delivery", "internal/storage/memory", true, true},
		{"internal/application/eventinbox", "internal/application", false, false},
		{"internal/application/eventinbox", "internal/domain", false, true},
		{"internal/application/eventinbox", "internal/storage/memory", false, false},
		{"internal/application/eventinbox", "internal/storage/memory", true, true},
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

func TestCanonicalOwnership(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"cmd/ferventio-backend/main.go": `package main
import "` + modulePath + `/internal/storage/postgres"`,
		"internal/application/aliases.go": `package application
import d "` + modulePath + `/internal/domain"
type Registration = d.Registration
var ErrNotFound = d.ErrRegistrationNotFound
const maxRecords = d.MaxDeliveryRecords`,
		"internal/storage/postgres/dot.go": `package postgres
import . "` + modulePath + `/internal/domain"`,
		"internal/application/allowed.go": `package application
import "` + modulePath + `/internal/domain"
type localRecord domain.Registration
const smallerLimit = domain.MaxDeliveryRecords / 2
func newRegistration() domain.Registration { return domain.Registration{} }`,
		"internal/application/fixture_test.go": `package application
import "` + modulePath + `/internal/domain"
type fixture = domain.Registration`,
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
	if len(violations) != 4 {
		t.Fatalf("want three canonical re-exports and one dot import, got %v", violations)
	}
	for _, expected := range []string{"re-export Registration", "re-export ErrNotFound", "re-export maxRecords", "dot import"} {
		if !strings.Contains(strings.Join(violations, "\n"), expected) {
			t.Errorf("missing violation %q in %v", expected, violations)
		}
	}
}

func TestPackageGroupSelectsMostSpecificBoundary(t *testing.T) {
	if got := packageGroup("internal/application/eventinbox"); got != "internal/application/eventinbox" {
		t.Fatalf("nested capability resolved to %q", got)
	}
	if got := packageGroup("internal/application/eventinbox/worker"); got != "internal/application/eventinbox" {
		t.Fatalf("nested capability descendant resolved to %q", got)
	}
}
