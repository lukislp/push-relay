// Package httpserver is the plain net/http adapter: it exposes the relay over
// HTTP and knows nothing about any push provider or cloud runtime.
package httpserver

import (
	"encoding/json"
	"net/http"
	"time"
)

// Handler returns the routes of the relay. Today that is only the liveness
// probe; the relay.v1 endpoints follow the accepted architecture decision.
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz)
	return mux
}

// New returns a server for addr with timeouts set, so a slow client cannot
// hold a connection open indefinitely.
func New(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// healthz reports that the process is up. It deliberately checks nothing
// else: in particular it never calls a push provider.
func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}
