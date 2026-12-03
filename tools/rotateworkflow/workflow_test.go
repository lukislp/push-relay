// Package rotateworkflow only holds a test: it pins the security properties of
// .github/workflows/rotate-keys.yml (ADR 0002, section 7) that a reviewer could otherwise lose in a
// later edit. The repository and its Actions logs are public.
package rotateworkflow

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

const workflowPath = "../../.github/workflows/rotate-keys.yml"

func readWorkflow(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(workflowPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// code returns the workflow without comment lines, so a comment may name what the file forbids.
func code(text string) string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func TestNoForbiddenConstruct(t *testing.T) {
	src := code(readWorkflow(t))
	for _, bad := range []string{
		"upload-artifact",    // a key could reach a public artifact
		"set -x",             // shell trace prints values
		"xtrace",             // the same, spelled out
		"--debug",            // tool debug output
		"ACTIONS_STEP_DEBUG", // runner debug logging
		"GITHUB_ENV",         // nothing is handed to later steps through the environment file
		"pull_request",       // never on a pull request
		"push:",              // never on a push
	} {
		if strings.Contains(src, bad) {
			t.Errorf("rotate-keys.yml must not contain %q", bad)
		}
	}
}

func TestOnlyPinnedActions(t *testing.T) {
	src := code(readWorkflow(t))
	pinned := regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}( #.*)?$`)
	uses := regexp.MustCompile(`(?m)^\s*(?:- )?uses:\s*(\S.*)$`)
	found := uses.FindAllStringSubmatch(src, -1)
	if len(found) == 0 {
		t.Fatal("no uses: lines found")
	}
	for _, m := range found {
		if !pinned.MatchString(strings.TrimSpace(m[1])) {
			t.Errorf("action is not pinned to a commit SHA: %s", m[1])
		}
	}
}

func TestGuards(t *testing.T) {
	src := code(readWorkflow(t))
	for _, want := range []string{
		"cancel-in-progress: false",
		"group: rotate-${{ matrix.app }}",
		"environment: rotation-${{ matrix.app }}",
		"github.ref == 'refs/heads/main'",
		"github.repository == 'lukislp/push-relay'",
		"id-token: write",
		"egress-policy: block",
		"role-to-assume: ${{ secrets.AWS_ROTATION_ROLE_ARN }}",
		"-dry-run=\"$DRY_RUN\"",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("rotate-keys.yml must contain %q", want)
		}
	}
	// A manual run is a dry run unless the input is switched off.
	if !regexp.MustCompile(`(?s)dry_run:.*?default: true`).MatchString(src) {
		t.Error("the dry_run input must default to true")
	}
}

func TestSecretsStayInTheirSteps(t *testing.T) {
	src := code(readWorkflow(t))
	// The token is read in two places only: the presence check (as a boolean) and the rotate step.
	if n := strings.Count(src, "secrets.CLOUDFLARE_API_TOKEN"); n != 2 {
		t.Errorf("secrets.CLOUDFLARE_API_TOKEN appears %d times, want 2", n)
	}
	if strings.Contains(src, "secrets: inherit") {
		t.Error("secrets must not be inherited")
	}
	// The workflow reads exactly two secrets and nothing else. The role ARN holds the AWS account id, so it
	// is a secret (GitHub masks it from the first log line; a variable would be printed in the step
	// headers of this public repository's logs) and may only be the job env and the OIDC login.
	allowed := map[string]bool{"CLOUDFLARE_API_TOKEN": true, "AWS_ROTATION_ROLE_ARN": true}
	for _, m := range regexp.MustCompile(`secrets\.([A-Za-z0-9_]+)`).FindAllStringSubmatch(src, -1) {
		if !allowed[m[1]] {
			t.Errorf("rotate-keys.yml reads the unexpected secret %q", m[1])
		}
	}
	if n := strings.Count(src, "secrets.AWS_ROTATION_ROLE_ARN"); n != 2 {
		t.Errorf("secrets.AWS_ROTATION_ROLE_ARN appears %d times, want 2 (job env, OIDC login)", n)
	}
	// The role ARN and the account id must never come from a variable: variables are not masked.
	for _, bad := range []string{"vars.AWS_ROTATION_ROLE_ARN", "vars.AWS_ACCOUNT_ID", "vars.TF_VAR_account_id"} {
		if strings.Contains(src, bad) {
			t.Errorf("rotate-keys.yml must not read %q: variables are never masked", bad)
		}
	}
	// GITHUB_OUTPUT only in the prepare job (the app list), never in the rotate job.
	_, rotate, ok := strings.Cut(src, "\n  rotate:\n")
	if !ok {
		t.Fatal("rotate job not found")
	}
	if strings.Contains(rotate, "GITHUB_OUTPUT") {
		t.Error("the rotate job must not write GITHUB_OUTPUT")
	}
	// Nothing broader than the OIDC login and read access.
	if got := strings.Count(rotate, "id-token: write"); got != 1 {
		t.Errorf("rotate job grants id-token: write %d times, want 1", got)
	}
	for _, broad := range []string{"contents: write", "actions: write", "packages: write", "write-all"} {
		if strings.Contains(src, broad) {
			t.Errorf("rotate-keys.yml must not grant %q", broad)
		}
	}
}
