// Command relay is the plain HTTP entry point. It only wires adapters
// together; behaviour lives in the packages under internal/.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/httpserver"
)

const (
	listenEnv       = "PUSH_RELAY_ADDR"
	defaultAddr     = ":8080"
	shutdownTimeout = 10 * time.Second
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, log, listenAddr(os.Getenv)); err != nil {
		log.Error("relay stopped", "error", err)
		os.Exit(1)
	}
}

// listenAddr returns the address from PUSH_RELAY_ADDR, or the default.
func listenAddr(getenv func(string) string) string {
	if addr := getenv(listenEnv); addr != "" {
		return addr
	}
	return defaultAddr
}

// run serves until ctx is cancelled, then drains in-flight requests.
func run(ctx context.Context, log *slog.Logger, addr string) error {
	srv := httpserver.New(addr)

	errc := make(chan error, 1)
	go func() {
		log.Info("relay listening", "addr", addr)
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
