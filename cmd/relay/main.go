// Command relay is the plain HTTP entry point. It is the one place that knows the
// adapters: it reads the configuration, builds the adapters and connects them to the
// ports of the application layer (wire.go). Behaviour lives in the packages under
// internal/.
//
// What a process contains depends on the route group it serves (RELAY_FUNCTION): the
// register routes get the attestation verifier, the push route gets the push gateway,
// and neither group builds or asks for what the other needs.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/httpserver"
	"github.com/lukislp/push-relay/internal/adapters/system"
	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

const shutdownTimeout = 10 * time.Second

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	handler, err := build(cfg, os.Environ, system.Clock{}, system.Random())
	if err != nil {
		log.Error("relay cannot start", "error", err)
		os.Exit(1)
	}
	if err := run(ctx, log, httpserver.New(cfg.Addr, handler)); err != nil {
		log.Error("relay stopped", "error", err)
		os.Exit(1)
	}
}

// build wires the use cases and the HTTP handler of one instance with the production
// adapters. environ is the environment the env key source reads; clock and rnd are the
// host's.
func build(cfg config, environ func() []string, clock ports.Clock, rnd io.Reader) (http.Handler, error) {
	a, err := assemble(cfg, runtime{environ: environ, clock: clock, rnd: rnd}, seams{})
	if err != nil {
		return nil, err
	}
	return a.handler, nil
}

// loadProfile reads and validates the profile document.
func loadProfile(path string) (*core.Profile, error) {
	f, err := os.Open(path) //nolint:gosec // the path is operator configuration, not request input
	if err != nil {
		return nil, errors.New("cannot open the profile at " + envProfilePath)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil {
		return nil, errors.New("cannot read the profile at " + envProfilePath)
	}
	return core.ParseProfile(data)
}

// run serves until ctx is cancelled, then drains in-flight requests.
func run(ctx context.Context, log *slog.Logger, srv *http.Server) error {
	errc := make(chan error, 1)
	go func() {
		log.Info("relay listening", "addr", srv.Addr)
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}

	log.Info("relay shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
