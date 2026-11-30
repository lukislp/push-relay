// Command relay is the plain HTTP entry point. It only wires adapters
// together; behaviour lives in the packages under internal/.
//
// This build contains no push gateway and no attestation verifier: those adapters
// come in later changes. Without them the relay serves challenge, apps and healthz, and
// answers register and push with `unavailable` and handed_off false. It does not
// pretend: nothing here fakes a provider.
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
	"github.com/lukislp/push-relay/internal/adapters/keys"
	"github.com/lukislp/push-relay/internal/adapters/system"
	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
	"github.com/lukislp/push-relay/internal/relay"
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

// build wires the use cases and the HTTP handler of one instance. environ is the
// environment the env key source reads; clock and rnd are the host's.
func build(cfg config, environ func() []string, clock ports.Clock, rnd io.Reader) (http.Handler, error) {
	profile, err := loadProfile(cfg.ProfilePath)
	if err != nil {
		return nil, err
	}
	source, err := newKeySource(cfg, environ)
	if err != nil {
		return nil, err
	}
	rings := relay.NewKeyRings(source, clock, cfg.KeyRefresh)

	push, err := relay.NewPush(profile, rings, clock, cfg.PublicHost, relay.Gateways{})
	if err != nil {
		return nil, err
	}
	return httpserver.Handler(cfg.Function, httpserver.Deps{
		Challenge: relay.NewChallenge(rings, clock, rnd),
		Register:  relay.NewRegister(profile, rings, clock, rnd, relay.Verifiers{}),
		Push:      push,
		Apps:      relay.NewAppInfo(profile),
		Health:    relay.NewHealth(profile, rings, requiredPurposes(cfg.Function)...),
	})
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

// newKeySource selects the key source named by the configuration.
func newKeySource(cfg config, environ func() []string) (ports.KeySource, error) {
	switch cfg.KeySource {
	case sourceEnv:
		return keys.NewEnv(environ), nil
	case sourceFile:
		return keys.NewFile(cfg.KeyFileRoot)
	}
	return nil, errors.New("unknown key source")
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
