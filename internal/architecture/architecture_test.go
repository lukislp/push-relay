// Package architecture holds tests that guard the layering described in
// docs/architecture.md. It contains no production code. The depguard rules in
// .golangci.yml check the same import rules in CI lint; these tests repeat
// them so `go test ./...` fails on a violation too, and add the one check a
// linter cannot do: no app id or provider name anywhere in the core.
package architecture

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/lukislp/push-relay"

// forbiddenInCore matches app ids and provider or runtime names as whole
// words, case-insensitively. Whole words, so ordinary English ("laws") is fine.
var forbiddenInCore = regexp.MustCompile(`(?i)\b(studyatrium|mowdeck|apns|fcm|aws|lambda|cloudflare)\b`)

// findForbiddenTerms returns every forbidden term found in src.
func findForbiddenTerms(src string) []string {
	return forbiddenInCore.FindAllString(src, -1)
}

// goFiles lists the .go files below dir, tests included.
func goFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, ".go") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", dir, err)
	}
	if len(files) == 0 {
		t.Fatalf("no Go files below %s: the guard would check nothing", dir)
	}
	return files
}

// importsOf returns the import paths of one Go file.
func importsOf(t *testing.T, file string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parsing %s: %v", file, err)
	}
	var paths []string
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatalf("%s: bad import %s", file, spec.Path.Value)
		}
		paths = append(paths, p)
	}
	return paths
}

// isStdlib reports whether an import path belongs to the standard library:
// its first element has no dot (golang.org/x/..., github.com/... do).
func isStdlib(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".")
}

func TestCoreImportsOnlyTheStandardLibrary(t *testing.T) {
	for _, file := range goFiles(t, "../core") {
		for _, imp := range importsOf(t, file) {
			if !isStdlib(imp) {
				t.Errorf("%s imports %q: internal/core may import only the standard library", file, imp)
			}
		}
	}
}

func TestPortsImportOnlyStdlibAndCore(t *testing.T) {
	for _, file := range goFiles(t, "../ports") {
		for _, imp := range importsOf(t, file) {
			if isStdlib(imp) || imp == modulePath+"/internal/core" {
				continue
			}
			t.Errorf("%s imports %q: internal/ports may import only the standard library and internal/core", file, imp)
		}
	}
}

// TestRelayImportsOnlyStdlibCoreAndPorts guards the application layer: it may use the
// standard library, the domain and the port interfaces, never an adapter, a cloud SDK or a
// provider SDK. Its own tests are held to the same rule, so a fake cannot smuggle one in.
func TestRelayImportsOnlyStdlibCoreAndPorts(t *testing.T) {
	for _, file := range goFiles(t, "../relay") {
		for _, imp := range importsOf(t, file) {
			if relayMayImport(imp) {
				continue
			}
			t.Errorf("%s imports %q: internal/relay may import only the standard library, internal/core and internal/ports", file, imp)
		}
	}
}

// relayMayImport is the import rule of internal/relay.
func relayMayImport(imp string) bool {
	return isStdlib(imp) || imp == modulePath+"/internal/core" || imp == modulePath+"/internal/ports"
}

func TestCoreAndRelayHaveNoAppIdsOrProviderNames(t *testing.T) {
	for _, dir := range []string{"../core", "../relay"} {
		for _, file := range goFiles(t, dir) {
			src, err := os.ReadFile(file) //nolint:gosec // the path comes from walking internal/core or internal/relay, not from input
			if err != nil {
				t.Fatal(err)
			}
			if hits := findForbiddenTerms(string(src)); len(hits) > 0 {
				t.Errorf("%s names an app or provider (%v): that belongs in configuration or an adapter, never in %s", file, hits, dir)
			}
		}
	}
}

// TestRelayRuleRefusesAnAdapterImport shows the rule has teeth: the imports it must refuse.
func TestRelayRuleRefusesAnAdapterImport(t *testing.T) {
	for imp, want := range map[string]bool{
		"context":                      true,
		"net/http":                     true,
		modulePath + "/internal/core":  true,
		modulePath + "/internal/ports": true,
		modulePath + "/internal/adapters/httpserver": false,
		modulePath + "/internal/adapters/keys":       false,
		modulePath + "/cmd/relay":                    false,
		"github.com/aws/aws-sdk-go-v2":               false,
		"golang.org/x/crypto/ssh":                    false,
	} {
		if got := relayMayImport(imp); got != want {
			t.Errorf("relayMayImport(%q) = %v, want %v", imp, got, want)
		}
	}
}

func TestForbiddenTermScannerFindsViolations(t *testing.T) {
	tests := []struct {
		src  string
		want int
	}{
		{"// sends via APNs", 1},
		{"const app = \"StudyAtrium\"", 1},
		{"import \"github.com/aws/aws-sdk-go-v2\"", 2},
		{"// Cloudflare and Lambda and FCM", 3},
		{"// the laws of physics, a flawless draw", 0},
		{"// neutral text about tickets and envelopes", 0},
	}
	for _, tt := range tests {
		if got := len(findForbiddenTerms(tt.src)); got != tt.want {
			t.Errorf("findForbiddenTerms(%q) found %d, want %d", tt.src, got, tt.want)
		}
	}
}

func TestIsStdlib(t *testing.T) {
	for path, want := range map[string]bool{
		"context":                      true,
		"net/http":                     true,
		"encoding/json":                true,
		"github.com/aws/aws-sdk-go-v2": false,
		"golang.org/x/net/http2":       false,
		modulePath + "/internal/ports": false,
		"firebase.google.com/go/v4":    false,
	} {
		if got := isStdlib(path); got != want {
			t.Errorf("isStdlib(%q) = %v, want %v", path, got, want)
		}
	}
}
