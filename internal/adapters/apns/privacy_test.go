package apns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// logSink collects everything the standard logger and the default slog handler receive
// during the whole test run. TestMain fails the run when it is not empty.
var logSink syncBuffer

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Len()
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestMain(m *testing.M) {
	log.SetOutput(&logSink)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logSink, nil)))
	code := m.Run()
	if logSink.Len() != 0 {
		fmt.Fprintf(os.Stderr, "the package wrote to the standard logger or the default slog handler:\n%s\n", logSink.String())
		code = 1
	}
	os.Exit(code)
}

// secretsOf returns every string that must never appear in anything this package
// returns: the device tokens, the provider token and the key text.
func secrets(h *harness, extra ...string) []string {
	out := []string{testToken, strings.Repeat("ab", 32), "bearer "}
	b64Body := strings.ReplaceAll(strings.ReplaceAll(string(h.key.pem), "-----BEGIN PRIVATE KEY-----", ""), "-----END PRIVATE KEY-----", "")
	for _, line := range strings.Split(b64Body, "\n") {
		if len(strings.TrimSpace(line)) > 20 {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return append(out, extra...)
}

// everyView renders a value the ways code tends to print it.
func everyView(v any) []string {
	return []string{fmt.Sprint(v), fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v), fmt.Sprintf("%s", v), fmt.Sprintf("%q", v)}
}

func TestNoResultErrorOrFormattedValueContainsASecret(t *testing.T) {
	var views []string
	h := newHarness(t)
	var providerToken string
	h.prod.script = func(i int, s seen) answer {
		providerToken = strings.TrimPrefix(s.Header.Get("Authorization"), "bearer ")
		codes := []answer{{status: 200}, {status: 400, reason: "BadDeviceToken"}, {status: 410, reason: "Unregistered"},
			{status: 429, reason: "TooManyRequests"}, {status: 403, reason: "InvalidProviderToken"}, {status: 500}, {status: 413, reason: "PayloadTooLarge"}, {drop: true}}
		return codes[i%len(codes)]
	}
	pushes := []core.Push{alertPush(), backgroundPush(), laAlertPush(core.EventUpdate)}
	for i := 0; i < 12; i++ {
		res, err := h.gw.Deliver(t.Context(), pushes[i%len(pushes)])
		views = append(views, everyView(res)...)
		if err != nil {
			views = append(views, everyView(err)...)
		}
		if b, err := res.MarshalJSON(); err == nil {
			views = append(views, string(b))
		}
	}
	// Failures that carry errors: key problems, configuration, a bad key.
	h.keys.err = errors.New("store unreachable")
	h.clock.Advance(2 * time.Hour)
	// Deliver reports them as a result with a nil error; Ready carries the error.
	_, _ = h.gw.Deliver(t.Context(), alertPush())
	err := h.gw.Ready(t.Context())
	views = append(views, everyView(err)...)
	h.keys.err = nil
	h.keys.set(KeyTypeProduction, "ZZZZZZZZZZ", append([]byte("junk"), h.key.pem...))
	_, _ = h.gw.Deliver(t.Context(), alertPush())
	err = h.gw.Ready(t.Context())
	views = append(views, everyView(err)...)
	_, err = New(Config{TeamID: testToken, BundleID: testToken}, h.keys, h.clock, Options{})
	views = append(views, everyView(err)...)
	_, err = parseP8(h.key.pem[:len(h.key.pem)-30])
	views = append(views, everyView(err)...)
	var bad *core.Failure
	if _, bad = h.gw.cfg.prepare(func() core.Push { p := alertPush(); p.Alert.E = "bad!"; return p }(), testNow); bad != nil {
		views = append(views, everyView(bad)...)
	}

	for _, s := range secrets(h, providerToken) {
		if s == "" {
			continue
		}
		for _, v := range views {
			if strings.Contains(v, s) {
				t.Fatalf("a printed value contains a secret (%d bytes starting %q)", len(s), s[:minInt(6, len(s))])
			}
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestNothingIsWrittenToStdoutStderrOrTheLoggers(t *testing.T) {
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t) // built before the swap: its own start-up is not under test
	origOut, origErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	before := logSink.Len()

	scripts := []answer{{status: 200}, {status: 400, reason: "BadDeviceToken"}, {status: 403, reason: "ExpiredProviderToken"}, {status: 503}, {drop: true}}
	h.prod.script = func(i int, _ seen) answer { return scripts[i%len(scripts)] }
	for i := 0; i < 15; i++ {
		_, _ = h.gw.Deliver(context.Background(), alertPush())
		_, _ = h.gw.Deliver(context.Background(), laAlertPush(core.EventEnd))
	}
	h.keys.err = errors.New("down")
	h.clock.Advance(3 * time.Hour)
	_, _ = h.gw.Deliver(context.Background(), backgroundPush())
	_, _ = parseP8([]byte("junk"))
	_, _ = New(Config{}, nil, nil, Options{})

	os.Stdout, os.Stderr = origOut, origErr
	_ = outW.Close()
	_ = errW.Close()
	gotOut, _ := io.ReadAll(outR)
	gotErr, _ := io.ReadAll(errR)
	if len(gotOut) != 0 || len(gotErr) != 0 {
		t.Errorf("output on stdout (%d bytes) or stderr (%d bytes)", len(gotOut), len(gotErr))
	}
	if logSink.Len() != before {
		t.Errorf("the loggers received output: %s", logSink.String())
	}
}

func TestADeviceTokenAppearsOnlyInTheRequestPath(t *testing.T) {
	h := newHarness(t)
	h.deliver(alertPush())
	r := h.prod.requests()[0]
	for k, v := range r.Header {
		if strings.Contains(strings.Join(v, ","), testToken) {
			t.Errorf("the token is in header %s", k)
		}
	}
	if strings.Contains(string(r.Body), testToken) || strings.Contains(string(r.Body), testToken[:32]) {
		t.Error("the token is in the payload")
	}
	if !strings.Contains(r.Path, testToken) {
		t.Error("the token is missing from the path")
	}
}
