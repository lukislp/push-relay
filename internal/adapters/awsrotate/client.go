// Package awsrotate is the rotation tool's AWS adapter. It implements the ports of
// internal/rotationports that live in AWS: the edge user's access keys (IAM), the
// relay key metadata and writes (Systems Manager Parameter Store), the function
// endpoints and the direct proof of a new key (Lambda function URLs), and the alert
// (SNS).
//
// It uses the standard library and the shared SigV4 signer
// (internal/adapters/internal/sigv4), no SDK, like the relay's key source. It never
// reads a relay key value: the rotation role denies that, and the adapter has no call
// that would. Its errors name the operation, the HTTP status and the service's error
// code, never a message, a body, a key value or an access key id. It writes to no log
// and no file.
package awsrotate

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/internal/sigv4"
)

// Credentials are the rotation role's session credentials. Its formatting verbs print
// no secret.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

const redactedText = "awsrotate.Credentials{redacted}"

// String returns a fixed text without any secret.
func (Credentials) String() string { return redactedText }

// GoString is String, for %#v.
func (Credentials) GoString() string { return redactedText }

// Format prints the fixed text for every verb.
func (Credentials) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redactedText)) }

// CredentialSource hands out the credentials for one request.
type CredentialSource interface {
	Credentials(ctx context.Context) (Credentials, error)
}

// Names of the environment variables the credentials come from. In the workflow the
// OIDC login step sets them for the job.
const (
	EnvAccessKeyID     = "AWS_ACCESS_KEY_ID"
	EnvSecretAccessKey = "AWS_SECRET_ACCESS_KEY" //nolint:gosec // G101: the name of an environment variable, not a credential
	EnvSessionToken    = "AWS_SESSION_TOKEN"     //nolint:gosec // G101: the name of an environment variable, not a credential
)

// EnvCredentials reads the credentials from the environment on every call. The session
// token is optional (long-term keys have none).
type EnvCredentials struct {
	lookup func(string) (string, bool)
}

// NewEnvCredentials reads the process environment.
func NewEnvCredentials() *EnvCredentials { return &EnvCredentials{lookup: os.LookupEnv} }

// NewEnvCredentialsFrom reads through lookup; tests use it.
func NewEnvCredentialsFrom(lookup func(string) (string, bool)) *EnvCredentials {
	return &EnvCredentials{lookup: lookup}
}

var (
	accessKeyIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)
	secretKeyPattern   = regexp.MustCompile(`^[\x21-\x7e]{16,128}$`)
	regionPattern      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
	codePattern        = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// Credentials implements CredentialSource. Errors name the variable, never its value.
func (e *EnvCredentials) Credentials(ctx context.Context) (Credentials, error) {
	if err := ctx.Err(); err != nil {
		return Credentials{}, err
	}
	id, _ := e.lookup(EnvAccessKeyID)
	secret, _ := e.lookup(EnvSecretAccessKey)
	token, _ := e.lookup(EnvSessionToken)
	switch {
	case !accessKeyIDPattern.MatchString(id):
		return Credentials{}, errors.New("awsrotate: " + EnvAccessKeyID + " is missing or malformed")
	case !secretKeyPattern.MatchString(secret):
		return Credentials{}, errors.New("awsrotate: " + EnvSecretAccessKey + " is missing or malformed")
	case token != "" && !visibleASCII(token, 4096):
		return Credentials{}, errors.New("awsrotate: " + EnvSessionToken + " is malformed")
	}
	return Credentials{AccessKeyID: id, SecretAccessKey: secret, SessionToken: token}, nil
}

func visibleASCII(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Error is the error of a call. It carries no message of the service.
type Error struct {
	Op     string
	Status int
	Code   string
	// Detail is a fixed text of the adapter, for failures before an answer.
	Detail string
}

func (e *Error) Error() string {
	switch {
	case e.Detail != "":
		return "awsrotate: " + e.Op + ": " + e.Detail
	case e.Code != "":
		return fmt.Sprintf("awsrotate: %s: HTTP %d, %s", e.Op, e.Status, e.Code)
	}
	return fmt.Sprintf("awsrotate: %s: HTTP %d", e.Op, e.Status)
}

// HasCode reports whether err is an *Error with the given service error code.
func HasCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// Option adjusts a Client.
type Option func(*options) error

type options struct {
	timeout   time.Duration
	testBase  string
	testRoots *x509.CertPool
}

// WithTimeout sets the time one request may take. The default is 20 seconds.
func WithTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return errors.New("the timeout must be positive")
		}
		o.timeout = d
		return nil
	}
}

// WithTestEndpoint sends every service call to baseURL and trusts roots for every
// call, function URLs included. It exists for tests against a local fake; production
// wiring never calls it, and nothing reads it from the environment. baseURL must be
// https; the certificate check stays on.
func WithTestEndpoint(baseURL string, roots *x509.CertPool) Option {
	return func(o *options) error {
		u, err := url.Parse(baseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" {
			return errors.New("the test endpoint must be a plain https URL")
		}
		o.testBase = strings.TrimRight(baseURL, "/")
		o.testRoots = roots
		return nil
	}
}

// Client signs and sends the calls. It is safe for concurrent use and keeps no
// credential between calls.
type Client struct {
	creds    CredentialSource
	http     *http.Client
	now      func() time.Time
	testBase string
	testMode bool
}

// NewClient returns a Client. It makes no request.
func NewClient(creds CredentialSource, opts ...Option) (*Client, error) {
	o := options{timeout: 20 * time.Second}
	for _, opt := range opts {
		if err := opt(&o); err != nil {
			return nil, &Error{Op: "config", Detail: err.Error()}
		}
	}
	if creds == nil {
		return nil, &Error{Op: "config", Detail: "no credential source"}
	}
	return &Client{
		creds:    creds,
		http:     newHTTPClient(o.timeout, o.testRoots),
		now:      time.Now,
		testBase: o.testBase,
		testMode: o.testBase != "",
	}, nil
}

// newHTTPClient: TLS 1.2 or newer, no proxy from the environment, no redirect
// followed, no compression, bounded timeouts.
func newHTTPClient(timeout time.Duration, roots *x509.CertPool) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            dialer.DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  timeout,
			MaxResponseHeaderBytes: 32 << 10,
			DisableCompression:     true,
			ForceAttemptHTTP2:      true,
		},
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// endpoint returns the base URL and the signing region of a service.
func (c *Client) endpoint(service, region string) (base, signRegion string) {
	signRegion = region
	base = "https://" + service + "." + region + ".amazonaws.com"
	if service == "iam" {
		base, signRegion = "https://iam.amazonaws.com", "us-east-1"
	}
	if c.testMode {
		base = c.testBase
	}
	return base, signRegion
}

// call is one signed request.
type call struct {
	op      string
	service string
	region  string
	method  string
	// rawURL, when set, is the full URL (a function URL); otherwise the service
	// endpoint plus path.
	rawURL  string
	path    string
	headers map[string]string
	body    []byte
	// creds, when set, signs instead of the source's credentials (the direct proof).
	creds *Credentials
}

// answer is a response with its body read in full (bounded).
type answer struct {
	status int
	header http.Header
	body   []byte
}

// maxBody bounds every answer. The largest expected one is a DescribeParameters page.
const maxBody = 1 << 20

func (c *Client) do(ctx context.Context, k call) (answer, error) {
	target := k.rawURL
	signRegion := k.region
	if target == "" {
		var base string
		base, signRegion = c.endpoint(k.service, k.region)
		target = base + k.path
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return answer{}, &Error{Op: k.op, Detail: "the URL is not a plain https URL"}
	}
	creds := Credentials{}
	if k.creds != nil {
		creds = *k.creds
	} else {
		creds, err = c.creds.Credentials(ctx)
		if err != nil {
			return answer{}, &Error{Op: k.op, Detail: "the credentials are not available"}
		}
	}
	signed, err := sigv4.Sign(sigv4.Request{
		Method:  k.method,
		Host:    u.Host,
		Path:    u.EscapedPath(),
		Query:   u.Query(),
		Headers: k.headers,
		Body:    k.body,
	}, sigv4.Scope{Region: signRegion, Service: k.service, Time: c.now()},
		sigv4.Credentials{AccessKeyID: creds.AccessKeyID, SecretAccessKey: creds.SecretAccessKey, SessionToken: creds.SessionToken})
	if err != nil {
		return answer{}, &Error{Op: k.op, Detail: "the request cannot be signed"}
	}
	req, err := http.NewRequestWithContext(ctx, k.method, target, bytes.NewReader(k.body))
	if err != nil {
		return answer{}, &Error{Op: k.op, Detail: "the request cannot be built"}
	}
	for name, value := range signed.Headers {
		req.Header.Set(name, value)
	}
	req.Header.Set("Authorization", signed.Authorization)
	req.Header.Set("User-Agent", "push-relay-rotate")
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return answer{}, &Error{Op: k.op, Detail: "the context ended during the request"}
		}
		return answer{}, &Error{Op: k.op, Detail: "the request failed (connection, TLS or timeout)"}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readBounded(resp.Body, maxBody)
	if err != nil {
		return answer{}, &Error{Op: k.op, Status: resp.StatusCode, Detail: "the answer could not be read or is too large"}
	}
	return answer{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	buf, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > limit {
		wipe(buf)
		return nil, errors.New("too large")
	}
	return buf, nil
}

// failure maps a non-2xx answer to an *Error with the service's error code, read from
// the X-Amzn-ErrorType header, a JSON "__type" or an XML <Code>. The message is never
// read.
func failure(op string, a answer) *Error {
	code := cleanCode(a.header.Get("X-Amzn-Errortype"))
	if code == "" {
		var doc struct {
			Type string `json:"__type"`
		}
		if json.Unmarshal(a.body, &doc) == nil {
			code = cleanCode(doc.Type)
		}
	}
	if code == "" {
		var doc struct {
			Code string `xml:"Error>Code"`
		}
		if xml.Unmarshal(a.body, &doc) == nil {
			code = cleanCode(doc.Code)
		}
	}
	return &Error{Op: op, Status: a.status, Code: code}
}

// cleanCode reduces a service error type to its bare code: "a.b#Code" and
// "Code:http://..." become "Code". Anything that is not a plain code is dropped.
func cleanCode(s string) string {
	if i := strings.LastIndexByte(s, '#'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	if !codePattern.MatchString(s) {
		return ""
	}
	return s
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func ok(status int) bool { return status >= 200 && status < 300 }

// validRegion reports whether s looks like a region name.
func validRegion(s string) bool { return regionPattern.MatchString(s) }
