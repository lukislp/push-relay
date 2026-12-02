// Package edgeprobe calls the public edge as any client would, for the rotation tool's
// checks (ADR 0002, sections 3.3 and 4.2): GET /healthz (status and the credential
// fingerprint), POST /v1/challenge (the kid that signs challenges), and one probe
// envelope on POST /v1/push. It implements rotationports.Edge.
//
// The probe is a well-formed relay.v1 envelope, signed by an Ed25519 server key made
// for this one call, with a ticket of valid syntax that names a kid no ring holds. The
// relay answers the typed result ticket_invalid, which proves that the push function
// accepted the edge's signature (a refused signature would surface as unavailable).
// Nothing is delivered and nothing is stored.
package edgeprobe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

// Config names the edge.
type Config struct {
	// Host is the edge's public host, in the form the relay signs with: lower case,
	// no default port (contract section 6.1).
	Host string
	// App is the app id the edge serves.
	App string
	// Now is the clock for the envelope's ts.
	Now func() time.Time
	// Random is the source of the throw-away key, the id and the ticket bytes.
	Random io.Reader
}

// Edge is the adapter.
type Edge struct {
	cfg  Config
	base string
	http *http.Client
}

var _ rotationports.Edge = (*Edge)(nil)

var (
	hostPattern = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]{1,5})?$`)
	appPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	kidPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,16}$`)
	fpPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{8}$`)
)

// Error is the error of a call; it carries no body.
type Error struct {
	Op     string
	Status int
	Detail string
}

func (e *Error) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("edgeprobe: %s: HTTP %d %s", e.Op, e.Status, e.Detail)
	}
	return "edgeprobe: " + e.Op + ": " + e.Detail
}

// New validates the configuration. roots nil means the system roots; tests pass the
// roots of their TLS server.
func New(cfg Config, roots *x509.CertPool) (*Edge, error) {
	if !hostPattern.MatchString(cfg.Host) || strings.HasSuffix(cfg.Host, ":443") {
		return nil, &Error{Op: "config", Detail: "the edge host must be lower case, without scheme, path or default port"}
	}
	if !appPattern.MatchString(cfg.App) || cfg.Now == nil || cfg.Random == nil {
		return nil, &Error{Op: "config", Detail: "the app id, clock or randomness is missing"}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &Edge{cfg: cfg, base: "https://" + cfg.Host, http: &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			DisableKeepAlives:     true,
			DisableCompression:    true,
		},
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

const maxBody = 64 << 10

func (e *Edge) do(ctx context.Context, op, method, path string, body []byte, header map[string]string) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, e.base+path, rdr)
	if err != nil {
		return 0, nil, &Error{Op: op, Detail: "the request cannot be built"}
	}
	req.Header.Set("User-Agent", "push-relay-rotate")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := e.http.Do(req)
	if err != nil {
		return 0, nil, &Error{Op: op, Detail: "the request failed (connection, TLS or timeout)"}
	}
	defer func() { _ = resp.Body.Close() }()
	buf, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(buf) > maxBody {
		return resp.StatusCode, nil, &Error{Op: op, Status: resp.StatusCode, Detail: "the answer could not be read or is too large"}
	}
	return resp.StatusCode, buf, nil
}

// Health reads /healthz. A 503 with a readable body is an answer (status "down"), not
// an error.
func (e *Edge) Health(ctx context.Context) (rotation.EdgeHealth, error) {
	status, body, err := e.do(ctx, "healthz", http.MethodGet, "/healthz", nil, nil)
	if err != nil {
		return rotation.EdgeHealth{}, err
	}
	var doc struct {
		Status     string `json:"status"`
		Credential string `json:"credential"`
	}
	if (status != http.StatusOK && status != http.StatusServiceUnavailable) || json.Unmarshal(body, &doc) != nil || doc.Status == "" {
		return rotation.EdgeHealth{}, &Error{Op: "healthz", Status: status, Detail: "not a health answer"}
	}
	if doc.Credential != "" && !fpPattern.MatchString(doc.Credential) {
		return rotation.EdgeHealth{}, &Error{Op: "healthz", Status: status, Detail: "the credential member is not a fingerprint"}
	}
	return rotation.EdgeHealth{Reachable: true, Status: doc.Status, Credential: doc.Credential}, nil
}

// ChallengeKID asks for a challenge and returns its kid.
func (e *Edge) ChallengeKID(ctx context.Context) (string, error) {
	status, body, err := e.do(ctx, "challenge", http.MethodPost, "/v1/challenge", []byte("{}"), nil)
	if err != nil {
		return "", err
	}
	var doc struct {
		Challenge string `json:"challenge"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &doc) != nil || doc.Challenge == "" {
		return "", &Error{Op: "challenge", Status: status, Detail: "no challenge in the answer"}
	}
	kid, ok := ChallengeKID(doc.Challenge)
	if !ok {
		return "", &Error{Op: "challenge", Status: status, Detail: "the challenge is malformed"}
	}
	return kid, nil
}

// ChallengeKID reads the kid of a challenge "c1.<kid>.<payload>.<mac>".
func ChallengeKID(c string) (string, bool) {
	parts := strings.Split(c, ".")
	if len(c) > 256 || len(parts) != 4 || parts[0] != "c1" || !kidPattern.MatchString(parts[1]) {
		return "", false
	}
	return parts[1], true
}

// probeKid names no ring's key, so the ticket cannot open.
const probeKid = "rotate-probe"

var b64 = base64.RawURLEncoding

// Probe sends the probe envelope and returns the typed result.
func (e *Edge) Probe(ctx context.Context) (string, error) {
	body, sig, err := e.probeEnvelope()
	if err != nil {
		return "", err
	}
	status, answer, err := e.do(ctx, "probe", http.MethodPost, "/v1/push", body, map[string]string{"Relay-Signature": sig})
	if err != nil {
		return "", err
	}
	var doc struct {
		Result string `json:"result"`
	}
	if json.Unmarshal(answer, &doc) != nil || doc.Result == "" {
		return "", &Error{Op: "probe", Status: status, Detail: "no typed result"}
	}
	if status != http.StatusOK {
		return "", &Error{Op: "probe", Status: status, Detail: "result " + clip(doc.Result)}
	}
	return doc.Result, nil
}

// probeEnvelope builds and signs the envelope (contract section 6), with its members
// in ascending order.
func (e *Edge) probeEnvelope() ([]byte, string, error) {
	pub, priv, err := ed25519.GenerateKey(e.cfg.Random)
	if err != nil {
		return nil, "", errors.New("edgeprobe: no randomness for the probe key")
	}
	id := make([]byte, 16)
	blob := make([]byte, 12+32+16) // nonce, a 32-byte payload, tag: valid syntax, opens under no key
	if _, err := io.ReadFull(e.cfg.Random, id); err != nil {
		return nil, "", errors.New("edgeprobe: no randomness for the probe id")
	}
	if _, err := io.ReadFull(e.cfg.Random, blob); err != nil {
		return nil, "", errors.New("edgeprobe: no randomness for the probe ticket")
	}
	var b strings.Builder
	b.WriteString(`{"app":"` + e.cfg.App + `",`)
	b.WriteString(`"body":{},"delivery":{"ttl":0,"urgency":"normal"},`)
	b.WriteString(`"id":"` + b64.EncodeToString(id) + `",`)
	b.WriteString(`"pub":"` + b64.EncodeToString(pub) + `",`)
	b.WriteString(`"ticket":"t1.` + probeKid + `.` + b64.EncodeToString(blob) + `",`)
	b.WriteString(`"ts":` + strconv.FormatInt(e.cfg.Now().Unix(), 10) + `,`)
	b.WriteString(`"type":"background","v":1}`)
	body := []byte(b.String())
	msg := append([]byte("relay.v1\n"+e.cfg.Host+"\n"), body...)
	sig := ed25519.Sign(priv, msg)
	return body, b64.EncodeToString(sig), nil
}

func clip(s string) string {
	if len(s) > 32 {
		return s[:32]
	}
	return s
}
