// Command rotate is the key rotation tool of ADR 0002. It is the one place that knows
// the adapters: it reads the flags and the environment, builds the adapters and hands
// them to the rotator (internal/rotator), which asks the pure planner
// (internal/rotation) what to do. Behaviour lives in those packages.
//
//	rotate run   [flags]   observe, plan and (with -dry-run=false) act
//	rotate alert [flags]   publish the fixed failure alert to the alarm topic
//
// Secrets come from the environment only: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and
// AWS_SESSION_TOKEN (the rotation role's session), and CLOUDFLARE_API_TOKEN (the edge
// scope only). No value of a secret or a key is ever written to stdout, stderr, a file
// or the environment. Exit codes: 0 done, 1 the run failed or raised an alert, 2 usage.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := realMain(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

const usage = `usage:
  rotate run   -app APP -edge-host HOST [-scope all|edge|relay] [-dry-run=true|false]
               [-force none|edge|ticket|challenge|device-ref] [-lead-hours 72]
               [-cloudflare-account-id ID -worker-name NAME] [-summary-file PATH]
  rotate alert -app APP -alarm-topic-arn ARN -run-url URL`

func realMain(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	switch args[0] {
	case "run":
		cfg, err := parseRun(args[1:], getenv, stderr)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "rotate run:", err)
			return 2
		}
		return runRotation(ctx, cfg, productionEnv(getenv), stdout, stderr)
	case "alert":
		cfg, err := parseAlert(args[1:], stderr)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "rotate alert:", err)
			return 2
		}
		return runAlert(ctx, cfg, productionEnv(getenv), stdout, stderr)
	}
	_, _ = fmt.Fprintln(stderr, usage)
	return 2
}

func runRotation(ctx context.Context, cfg runConfig, env environment, stdout, stderr io.Writer) int {
	a, err := assemble(cfg, env, stdout)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "rotate run:", err)
		return 2
	}
	failed := a.rotator.Run(ctx)
	if cfg.SummaryFile != "" {
		title := "Key rotation for " + cfg.App
		if cfg.DryRun {
			title += " (dry run)"
		}
		if err := appendFile(cfg.SummaryFile, a.output.Summary(title)); err != nil {
			_, _ = fmt.Fprintln(stderr, "rotate run: the summary could not be written")
		}
	}
	if failed {
		return 1
	}
	return 0
}

func runAlert(ctx context.Context, cfg alertConfig, env environment, stdout, stderr io.Writer) int {
	alarm, err := buildAlarm(cfg, env)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "rotate alert:", err)
		return 2
	}
	subject, message := alertText(cfg)
	err = alarm.Publish(ctx, subject, message)
	switch {
	case errors.Is(err, errNoTopic):
		_, _ = fmt.Fprintln(stdout, "the alarm topic does not exist (no ALARM_EMAIL); only GitHub's failure notification is sent")
		return 0
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "rotate alert:", err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "alert published")
	return 0
}

func appendFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // the path is the workflow's own summary file
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, text); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
