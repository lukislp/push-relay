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
	// The workflow reads exactly three secrets and nothing else. The role ARN holds the AWS account id, so it
	// is a secret (GitHub masks it from the first log line; a variable would be printed in the step
	// headers of this public repository's logs) and may only be the job env and the OIDC login. The
	// heartbeat URL carries the monitor's token and is read by the heartbeat step alone.
	allowed := map[string]bool{"CLOUDFLARE_API_TOKEN": true, "AWS_ROTATION_ROLE_ARN": true, "ROTATION_HEARTBEAT_URL": true}
	if n := strings.Count(src, "secrets.ROTATION_HEARTBEAT_URL"); n != 1 {
		t.Errorf("secrets.ROTATION_HEARTBEAT_URL appears %d times, want 1 (the heartbeat step)", n)
	}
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

// step returns the text of the step with the given name, up to the next step of the job.
func step(t *testing.T, src, name string) string {
	t.Helper()
	_, rest, ok := strings.Cut(src, "- name: "+name+"\n")
	if !ok {
		t.Fatalf("step %q not found", name)
	}
	if before, _, found := strings.Cut(rest, "\n      - "); found {
		return before
	}
	return rest
}

// F-07: the tool must be the process the runner signals. With bash in between, a cancel or a
// timeout signals bash, the tool is killed about ten seconds later, and its cleanup (undoing a
// half-written kid, releasing the run lock) never runs.
func TestRotateStepExecsTheTool(t *testing.T) {
	rotate := step(t, code(readWorkflow(t)), "Rotate")
	if !regexp.MustCompile(`(?m)^\s*exec "\$RUNNER_TEMP/rotate" "\$\{args\[@\]\}"\s*$`).MatchString(rotate) {
		t.Errorf("the Rotate step must exec the tool as its last command:\n%s", rotate)
	}
	lines := strings.Split(strings.TrimSpace(rotate), "\n")
	if !strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "exec ") {
		t.Error("exec must be the last line of the Rotate step: nothing may run after the tool in the shell")
	}
	if strings.Contains(rotate, "trap ") {
		t.Error("a trap in the shell would stand between the signal and the tool")
	}
}

// F-08: what alerts in which case. A failed or cancelled run after a good login publishes to
// SNS; an end before the login is made visible; a heartbeat covers a schedule that never runs.
func TestAlertCoverage(t *testing.T) {
	src := code(readWorkflow(t))
	alert := step(t, src, "Alert")
	for _, want := range []string{
		"if: (failure() || cancelled()) && steps.aws.outcome == 'success' && env.DRY_RUN == 'false'",
		`-outcome "$OUTCOME"`,
	} {
		if !strings.Contains(alert, want) {
			t.Errorf("the Alert step must contain %q", want)
		}
	}
	notice := step(t, src, "Say that no SNS alert was possible")
	for _, want := range []string{"if: always() && steps.aws.outcome != 'success'", "::error::"} {
		if !strings.Contains(notice, want) {
			t.Errorf("the notice step must contain %q", want)
		}
	}
	// The notice and the alert come after the login and the rotation, and the alert is not
	// weakened to a step that only runs on success.
	for _, name := range []string{"Sign in to AWS (OIDC)", "Rotate", "Send the heartbeat", "Alert", "Say that no SNS alert was possible"} {
		if !strings.Contains(src, "- name: "+name+"\n") {
			t.Fatalf("step %q is missing", name)
		}
	}
	order := []string{"Sign in to AWS (OIDC)", "Rotate", "Send the heartbeat", "Alert", "Say that no SNS alert was possible"}
	last := -1
	for _, name := range order {
		at := strings.Index(src, "- name: "+name+"\n")
		if at < last {
			t.Errorf("step %q is out of order", name)
		}
		last = at
	}
}

// F-08: the heartbeat is optional, only after a good acting run, and keeps its URL out of the
// log and the environment.
func TestHeartbeatStep(t *testing.T) {
	src := code(readWorkflow(t))
	beat := step(t, src, "Send the heartbeat")
	for _, want := range []string{
		"if: success() && env.DRY_RUN == 'false' && env.HEARTBEAT_HOST != ''",
		"HEARTBEAT_URL: ${{ secrets.ROTATION_HEARTBEAT_URL }}",
		"--fail",
		"--max-time",
		"--output /dev/null",
	} {
		if !strings.Contains(beat, want) {
			t.Errorf("the heartbeat step must contain %q", want)
		}
	}
	for _, bad := range []string{"echo \"$HEARTBEAT_URL", "echo $HEARTBEAT_URL", "--verbose", " -v ", "GITHUB_OUTPUT", "GITHUB_ENV"} {
		if strings.Contains(beat, bad) {
			t.Errorf("the heartbeat step must not contain %q", bad)
		}
	}
	// The egress allow-list names the host, with a host that is allowed anyway as the fallback so
	// an unset variable never leaves an empty entry.
	if !strings.Contains(src, "${{ vars.ROTATION_HEARTBEAT_HOST || 'api.github.com' }}:443") {
		t.Error("the allow-list must name the heartbeat host with a safe fallback")
	}
	// The monitor URL is a secret only the heartbeat step may read; the host is a plain variable.
	if strings.Contains(src, "vars.ROTATION_HEARTBEAT_URL") {
		t.Error("the heartbeat URL carries a token and must be a secret, not a variable")
	}
}
