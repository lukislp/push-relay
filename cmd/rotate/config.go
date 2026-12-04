package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotator"
)

// runConfig is the input of `rotate run`. Every value is public configuration; the two
// secrets (the AWS session and the Cloudflare token) come from the environment only.
type runConfig struct {
	App           string
	Scope         rotator.Scope
	DryRun        bool
	Force         rotation.Force
	Lead          time.Duration
	Regions       []string
	NamePrefix    string
	KeyPathPrefix string
	EdgeHost      string
	CFAccountID   string
	WorkerName    string
	SummaryFile   string
	Actions       bool
	// Holder names the run in the run lock: "run <GITHUB_RUN_ID>/<attempt>" in the
	// workflow, "manual" elsewhere.
	Holder string
}

var (
	appPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	runIDPattern = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// parseRun reads the flags of `rotate run`. getenv supplies GITHUB_ACTIONS only.
func parseRun(args []string, getenv func(string) string, stderr io.Writer) (runConfig, error) {
	fs := flag.NewFlagSet("rotate run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		cfg       runConfig
		scope     = fs.String("scope", "all", "what to rotate: edge, relay or all")
		force     = fs.String("force", "none", "rotate now: none, edge, ticket, challenge or device-ref")
		leadHours = fs.Int("lead-hours", 72, "hours between staging a relay kid and its activation (at least 2; scheduled runs use 72)")
		regions   = fs.String("regions", "eu-central-1,eu-west-1", "the relay's regions, primary first, comma-separated")
	)
	fs.StringVar(&cfg.App, "app", "", "the app id (required)")
	fs.BoolVar(&cfg.DryRun, "dry-run", true, "read-only: plan and report, change nothing (default true; pass -dry-run=false to act)")
	fs.StringVar(&cfg.NamePrefix, "name-prefix", "push-relay", "the resource name prefix")
	fs.StringVar(&cfg.KeyPathPrefix, "key-path-prefix", "/push-relay", "the parameter path prefix of the relay keys")
	fs.StringVar(&cfg.EdgeHost, "edge-host", "", "the edge's public host, for example push.example.org (required)")
	fs.StringVar(&cfg.CFAccountID, "cloudflare-account-id", "", "the Cloudflare account of the Worker (edge scope)")
	fs.StringVar(&cfg.WorkerName, "worker-name", "", "the Worker's script name (edge scope)")
	fs.StringVar(&cfg.SummaryFile, "summary-file", "", "append the Markdown summary to this file (the workflow passes $GITHUB_STEP_SUMMARY)")
	fs.BoolVar(&cfg.Actions, "github-actions", getenv("GITHUB_ACTIONS") == "true", "emit workflow commands (annotations, ::add-mask::)")
	if err := fs.Parse(args); err != nil {
		return runConfig{}, err
	}
	if fs.NArg() != 0 {
		return runConfig{}, errors.New("rotate run takes no positional arguments")
	}

	var err error
	if cfg.Scope, err = rotator.ParseScope(*scope); err != nil {
		return runConfig{}, err
	}
	if cfg.Force, err = rotation.ParseForce(*force); err != nil {
		return runConfig{}, err
	}
	if cfg.Force == rotation.ForceEdge && cfg.Scope == rotator.ScopeRelay ||
		cfg.Force != rotation.ForceEdge && cfg.Force != rotation.ForceNone && cfg.Scope == rotator.ScopeEdge {
		return runConfig{}, errors.New("force names something outside the scope")
	}
	cfg.Lead = time.Duration(*leadHours) * time.Hour
	if cfg.Lead < rotation.MinLead || *leadHours > 24*30 {
		return runConfig{}, fmt.Errorf("lead-hours must be between %d and 720", int(rotation.MinLead/time.Hour))
	}
	cfg.Holder = "manual"
	if id := getenv("GITHUB_RUN_ID"); runIDPattern.MatchString(id) {
		cfg.Holder = "run " + id
		if attempt := getenv("GITHUB_RUN_ATTEMPT"); runIDPattern.MatchString(attempt) {
			cfg.Holder += "/" + attempt
		}
	}
	for _, r := range strings.Split(*regions, ",") {
		if r = strings.TrimSpace(r); r != "" {
			cfg.Regions = append(cfg.Regions, r)
		}
	}
	if err := rotation.ValidateRegions(cfg.Regions); err != nil {
		return runConfig{}, err
	}
	if !appPattern.MatchString(cfg.App) {
		return runConfig{}, errors.New("app is required: 1 to 63 characters of a-z, 0-9 and -")
	}
	if cfg.EdgeHost == "" {
		return runConfig{}, errors.New("edge-host is required")
	}
	if cfg.Scope != rotator.ScopeRelay && (cfg.CFAccountID == "" || cfg.WorkerName == "") {
		return runConfig{}, errors.New("the edge scope needs cloudflare-account-id and worker-name")
	}
	return cfg, nil
}

// policy is the ADR policy with the run's lead.
func (c runConfig) policy() rotation.Policy {
	p := rotation.DefaultPolicy()
	p.Lead = c.Lead
	return p
}

// alertConfig is the input of `rotate alert`.
type alertConfig struct {
	App      string
	TopicARN string
	RunURL   string
	// Outcome is how the run ended: "failed" (the default) or "cancelled", which also
	// covers a timeout. Only the verb of the fixed text differs.
	Outcome string
}

var runURLPattern = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/[0-9]+(/attempts/[0-9]+)?$`)

func parseAlert(args []string, stderr io.Writer) (alertConfig, error) {
	fs := flag.NewFlagSet("rotate alert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg alertConfig
	fs.StringVar(&cfg.App, "app", "", "the app id (required)")
	fs.StringVar(&cfg.TopicARN, "alarm-topic-arn", "", "the alarm topic, arn:aws:sns:eu-central-1:ACCOUNT:push-relay-APP-alarms (required)")
	fs.StringVar(&cfg.RunURL, "run-url", "", "the failed run's URL (required)")
	fs.StringVar(&cfg.Outcome, "outcome", "failed", "how the run ended: failed or cancelled (a timeout counts as cancelled)")
	if err := fs.Parse(args); err != nil {
		return alertConfig{}, err
	}
	switch {
	case fs.NArg() != 0:
		return alertConfig{}, errors.New("rotate alert takes no positional arguments")
	case cfg.Outcome != "failed" && cfg.Outcome != "cancelled":
		return alertConfig{}, errors.New("outcome must be failed or cancelled")
	case !appPattern.MatchString(cfg.App):
		return alertConfig{}, errors.New("app is required")
	case cfg.TopicARN == "":
		return alertConfig{}, errors.New("alarm-topic-arn is required")
	case !runURLPattern.MatchString(cfg.RunURL):
		return alertConfig{}, errors.New("run-url must be a GitHub Actions run URL")
	}
	return cfg, nil
}

// alertText is the fixed alert of section 6: no detail beyond the app and the run.
func alertText(c alertConfig) (subject, message string) {
	verb := "failed"
	if c.Outcome == "cancelled" {
		verb = "was cancelled"
	}
	return fmt.Sprintf("push-relay key rotation %s (%s)", verb, c.App),
		fmt.Sprintf("key rotation for %s %s in run %s", c.App, verb, c.RunURL)
}
