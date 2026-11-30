// Package ssmkeys is the cloud key source of the relay: it reads the relay's keys
// from AWS Systems Manager Parameter Store.
//
// It implements the method
//
//	Keys(ctx context.Context, keyType string) (map[string][]byte, error)
//
// (kid -> key bytes), which the key port of internal/ports declares. The package
// does not import the port; the wiring connects the two.
//
// It uses the standard library only. The one API call it needs,
// GetParametersByPath, is a signed HTTPS POST (AWS Signature Version 4, see the
// internal sigv4 package), so a cloud SDK would add a large dependency tree for
// no benefit.
//
// The adapter is for the AWS Lambda function runtime only: its single credential
// source reads the environment variables the runtime sets. Other runtimes use the
// env or file key sources. It reads on every call and keeps no key material
// between calls; caching and refresh belong to the application layer. It writes
// to no log and to no file.
//
// See docs/adapters/ssmkeys.md for configuration, IAM permissions, failure modes
// and what is not verified.
package ssmkeys

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/ssmkeys/internal/sigv4"
)

const (
	service     = "ssm"
	target      = "AmazonSSM.GetParametersByPath"
	contentType = "application/x-amz-json-1.1"
	// pageSize is the largest MaxResults the API accepts.
	pageSize = 10

	defaultTimeout       = 10 * time.Second
	defaultMaxPages      = 10
	defaultMaxParameters = 50
	defaultMaxBodyBytes  = 512 << 10
	// An error answer is a few hundred bytes; more is not read.
	maxErrorBodyBytes = 64 << 10
)

// Config is what New needs. The wiring fills it from the function's environment:
// Region from AWS_REGION (RegionFromEnv), PathPrefix from RELAY_KEY_SSM_PATH,
// KeyTypes from RELAY_KEY_TYPES (ParseKeyTypes).
type Config struct {
	// Region is the AWS region of the function and of the parameters.
	Region string
	// PathPrefix is the instance's parameter path, for example
	// "/push-relay/studyatrium": absolute, no trailing slash.
	PathPrefix string
	// KeyTypes is the allow-list: the key types this function may read.
	KeyTypes []string
	// Credentials provides the signing credentials; NewEnvCredentials in production.
	Credentials CredentialProvider
}

// Option adjusts a Source.
type Option func(*options) error

type options struct {
	timeout       time.Duration
	maxPages      int
	maxParameters int
	maxBodyBytes  int64
	testBaseURL   string
	testRoots     *x509.CertPool
}

// WithTimeout sets the time one request may take, from dial to the last byte of
// the answer. The default is 10 seconds. The context of the call applies as well.
func WithTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return errors.New("the timeout must be positive")
		}
		o.timeout = d
		return nil
	}
}

// WithMaxPages bounds the number of requests of one Keys call. The default is 10.
func WithMaxPages(n int) Option {
	return func(o *options) error {
		if n < 1 {
			return errors.New("the page bound must be at least 1")
		}
		o.maxPages = n
		return nil
	}
}

// WithMaxParameters bounds the number of parameters one Keys call accepts. The
// default is 50.
func WithMaxParameters(n int) Option {
	return func(o *options) error {
		if n < 1 {
			return errors.New("the parameter bound must be at least 1")
		}
		o.maxParameters = n
		return nil
	}
}

// WithMaxResponseBytes bounds the size of one answer. The default is 512 KiB.
func WithMaxResponseBytes(n int64) Option {
	return func(o *options) error {
		if n < 1 || n > 16<<20 {
			return errors.New("the size bound must be between 1 byte and 16 MiB")
		}
		o.maxBodyBytes = n
		return nil
	}
}

// WithTestEndpoint replaces the endpoint "https://ssm.<region>.amazonaws.com/"
// with baseURL and trusts roots instead of the system roots. It exists for tests
// against a local fake; production wiring must not call it, and nothing in this
// package reads it from the environment or from a file: the only way to set it is
// this call in Go code. baseURL must be https. The certificate check stays on.
func WithTestEndpoint(baseURL string, roots *x509.CertPool) Option {
	return func(o *options) error {
		u, err := url.Parse(baseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("the test endpoint must be a plain https URL")
		}
		o.testBaseURL = strings.TrimRight(baseURL, "/") + "/"
		o.testRoots = roots
		return nil
	}
}

// Source reads keys from Parameter Store. It is safe for concurrent use and
// holds no key material.
type Source struct {
	url        string
	host       string
	region     string
	pathPrefix string
	types      map[string]keyFormat
	creds      CredentialProvider
	client     *http.Client
	maxPages   int
	maxParams  int
	maxBody    int64
	now        func() time.Time
}

// New validates the configuration and returns a Source. It makes no request.
func New(cfg Config, opts ...Option) (*Source, error) {
	o := options{
		timeout:       defaultTimeout,
		maxPages:      defaultMaxPages,
		maxParameters: defaultMaxParameters,
		maxBodyBytes:  defaultMaxBodyBytes,
	}
	for _, opt := range opts {
		if err := opt(&o); err != nil {
			return nil, newError(KindInvalidConfig, err.Error())
		}
	}
	if !regionPattern.MatchString(cfg.Region) {
		return nil, newError(KindInvalidConfig, "the region is not a valid region name")
	}
	if err := validatePrefix(cfg.PathPrefix); err != nil {
		return nil, newError(KindInvalidConfig, "RELAY_KEY_SSM_PATH: "+err.Error())
	}
	if cfg.Credentials == nil {
		return nil, newError(KindInvalidConfig, "no credential provider")
	}
	if len(cfg.KeyTypes) == 0 {
		return nil, newError(KindInvalidConfig, "RELAY_KEY_TYPES lists no key type")
	}
	types := make(map[string]keyFormat, len(cfg.KeyTypes))
	for _, t := range cfg.KeyTypes {
		format, known := keyTypes[t]
		if !validKeyType(t) || !known {
			return nil, newError(KindInvalidConfig, fmt.Sprintf("RELAY_KEY_TYPES: %q is not a known key type", clip(t)))
		}
		if _, dup := types[t]; dup {
			return nil, newError(KindInvalidConfig, fmt.Sprintf("RELAY_KEY_TYPES: %q is listed twice", t))
		}
		types[t] = format
	}

	endpoint := "https://ssm." + cfg.Region + ".amazonaws.com/"
	var roots *x509.CertPool // nil: the system roots
	if o.testBaseURL != "" {
		endpoint, roots = o.testBaseURL, o.testRoots
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, newError(KindInvalidConfig, "the endpoint is not a URL")
	}
	return &Source{
		url:        endpoint,
		host:       u.Host,
		region:     cfg.Region,
		pathPrefix: cfg.PathPrefix,
		types:      types,
		creds:      cfg.Credentials,
		client:     newHTTPClient(o.timeout, roots),
		maxPages:   o.maxPages,
		maxParams:  o.maxParameters,
		maxBody:    o.maxBodyBytes,
		now:        time.Now,
	}, nil
}

// ParseKeyTypes splits the value of RELAY_KEY_TYPES (a comma-separated list of
// key type names) into a list. Spaces around names are ignored; an empty name is
// an error. Whether a name is known is checked by New.
func ParseKeyTypes(csv string) ([]string, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, newError(KindInvalidConfig, "RELAY_KEY_TYPES is empty")
	}
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, newError(KindInvalidConfig, "RELAY_KEY_TYPES has an empty entry")
		}
		out = append(out, p)
	}
	return out, nil
}

// newHTTPClient builds the one client of the adapter: TLS 1.2 or newer with the
// system roots (or the given test roots), no proxy from the environment, no
// redirect followed, no compression, no connection reuse (the function is frozen
// between invocations, and one read happens every few minutes), and bounded
// timeouts.
func newHTTPClient(timeout time.Duration, roots *x509.CertPool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 32 << 10,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		ForceAttemptHTTP2:      true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Keys reads every key of keyType and returns them by kid. keyType must be in
// the allow-list given to New; any other value is refused before a request is
// made. The map and the slices in it are fresh and belong to the caller. An
// empty result is the error ErrNoKeys, not an empty map.
//
// The call fails as a whole: one parameter that is not a SecureString, has a bad
// name or a bad value makes it return an error and no key.
func (s *Source) Keys(ctx context.Context, keyType string) (map[string][]byte, error) {
	format, ok := s.types[keyType]
	if !ok {
		// The text is echoed only when it has the shape of a key type name.
		shown := "<not a key type name>"
		if validKeyType(keyType) {
			shown = fmt.Sprintf("%q", keyType)
		}
		return nil, newError(KindKeyTypeNotAllowed, shown+" is not in this function's key types")
	}
	if err := ctx.Err(); err != nil {
		return nil, &Error{Kind: KindCanceled, Detail: "context ended before the request", cause: err}
	}
	path := s.pathPrefix + "/" + keyType

	keys := make(map[string][]byte)
	fail := func(err error) (map[string][]byte, error) {
		for _, k := range keys {
			zero(k)
		}
		return nil, err
	}
	var (
		token     string
		seenToken = map[string]bool{}
		count     int
	)
	for pageNo := 1; ; pageNo++ {
		if pageNo > s.maxPages {
			return fail(newError(KindLimit, fmt.Sprintf("more than %d pages for key type %q", s.maxPages, keyType)))
		}
		page, err := s.fetchPage(ctx, path, token)
		if err != nil {
			return fail(err)
		}
		count += len(page.Parameters)
		if count > s.maxParams {
			wipePage(&page)
			return fail(newError(KindLimit, fmt.Sprintf("more than %d parameters for key type %q", s.maxParams, keyType)))
		}
		for i := range page.Parameters {
			p := &page.Parameters[i]
			err := s.accept(path, keyType, p, format, keys)
			zero(p.Value)
			p.Value = nil
			if err != nil {
				wipePage(&page)
				return fail(err)
			}
		}
		if page.NextToken == "" {
			break
		}
		if seenToken[page.NextToken] {
			return fail(newError(KindProtocol, "the service repeated a continuation token"))
		}
		seenToken[page.NextToken] = true
		token = page.NextToken
	}
	if len(keys) == 0 {
		return nil, newError(KindNoKeys, fmt.Sprintf("no parameter under the path of key type %q", keyType))
	}
	return keys, nil
}

// accept validates one parameter and stores its decoded key in keys.
func (s *Source) accept(path, keyType string, p *rawParameter, format keyFormat, keys map[string][]byte) error {
	name := clip(p.Name)
	kid, err := kidOf(path, p.Name)
	if err != nil {
		return newError(KindInvalidKey, fmt.Sprintf("parameter %q: %s", name, err))
	}
	// A String parameter holds the key unencrypted: an operator mistake that must
	// not be accepted silently.
	if p.Type != "SecureString" {
		return newError(KindInsecureParameter, fmt.Sprintf("parameter %q has type %q, not SecureString", name, clip(p.Type)))
	}
	if _, dup := keys[kid]; dup {
		return newError(KindInvalidKey, fmt.Sprintf("parameter %q appears twice", name))
	}
	key, err := decodeValue(p.Value, format)
	if err != nil {
		return newError(KindInvalidKey, fmt.Sprintf("parameter %q of key type %q: %s", name, keyType, err))
	}
	keys[kid] = key
	return nil
}

type requestBody struct {
	Path           string `json:"Path"`
	Recursive      bool   `json:"Recursive"`
	WithDecryption bool   `json:"WithDecryption"`
	MaxResults     int    `json:"MaxResults"`
	NextToken      string `json:"NextToken,omitempty"`
}

// fetchPage makes one signed request and returns the parsed page.
func (s *Source) fetchPage(ctx context.Context, path, token string) (rawPage, error) {
	creds, err := s.creds.Credentials(ctx)
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			return rawPage{}, err
		}
		return rawPage{}, newError(KindCredentials, "the credential provider failed")
	}
	body, err := json.Marshal(requestBody{Path: path, Recursive: false, WithDecryption: true, MaxResults: pageSize, NextToken: token})
	if err != nil {
		return rawPage{}, newError(KindInvalidRequest, "the request body cannot be built")
	}
	signed, err := sigv4.Sign(sigv4.Request{
		Method:  http.MethodPost,
		Host:    s.host,
		Path:    "/",
		Headers: map[string]string{"content-type": contentType, "x-amz-target": target},
		Body:    body,
	}, sigv4.Scope{Region: s.region, Service: service, Time: s.now()},
		sigv4.Credentials{AccessKeyID: creds.AccessKeyID, SecretAccessKey: creds.SecretAccessKey, SessionToken: creds.SessionToken})
	if err != nil {
		// The signer's errors name the field, never the value.
		return rawPage{}, newError(KindCredentials, "the request cannot be signed with the given credentials")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return rawPage{}, newError(KindInvalidConfig, "the request cannot be built")
	}
	for name, value := range signed.Headers {
		req.Header.Set(name, value)
	}
	req.Header.Set("Authorization", signed.Authorization)
	req.Header.Set("User-Agent", "push-relay-ssmkeys")

	resp, err := s.client.Do(req)
	if err != nil {
		return rawPage{}, classifyTransport(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return rawPage{}, &Error{Kind: KindProtocol, Status: resp.StatusCode, Detail: "a redirect is not followed"}
	}
	if resp.StatusCode != http.StatusOK {
		return rawPage{}, s.errorAnswer(resp)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || !strings.EqualFold(mt, contentType) {
		return rawPage{}, &Error{Kind: KindProtocol, Status: resp.StatusCode, Detail: "unexpected content type"}
	}
	buf, tooBig, err := readBounded(resp.Body, s.maxBody)
	defer zero(buf)
	if err != nil {
		return rawPage{}, classifyTransport(ctx, err)
	}
	if tooBig {
		return rawPage{}, &Error{Kind: KindLimit, Status: resp.StatusCode, Detail: "the answer is larger than the bound"}
	}
	page, err := parsePage(buf)
	if err != nil {
		return rawPage{}, &Error{Kind: KindProtocol, Status: resp.StatusCode, Detail: err.Error()}
	}
	return page, nil
}

// errorAnswer maps a non-200 answer. The code comes from the X-Amzn-ErrorType
// header or the __type (or code) field of the JSON body; the service's free-text
// message is never read into an error.
func (s *Source) errorAnswer(resp *http.Response) error {
	code := sanitizeCode(resp.Header.Get("X-Amzn-Errortype"))
	if code == "" {
		buf, tooBig, err := readBounded(resp.Body, maxErrorBodyBytes)
		defer zero(buf)
		if err == nil && !tooBig {
			var doc struct {
				Type string `json:"__type"`
				Code string `json:"code"`
			}
			if json.Unmarshal(buf, &doc) == nil {
				code = sanitizeCode(doc.Type)
				if code == "" {
					code = sanitizeCode(doc.Code)
				}
			}
		}
	}
	return serviceError(resp.StatusCode, code)
}

// readBounded reads at most max bytes into one pre-sized buffer (so no grown
// copy is left behind) and reports whether the body was longer.
func readBounded(r io.Reader, max int64) (buf []byte, tooBig bool, err error) {
	buf = make([]byte, max+1)
	n, err := io.ReadFull(r, buf)
	switch {
	case err == nil: // buffer full: longer than max
		return buf, true, nil
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return buf[:n], false, nil
	default:
		return buf[:n], false, err
	}
}

// classifyTransport turns an error of the HTTP client into an *Error without
// carrying its text, which may name an address.
func classifyTransport(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		return &Error{Kind: KindCanceled, Detail: "the context ended during the request", cause: cerr}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return newError(KindTransport, "the request timed out")
	}
	var certErr x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	if errors.As(err, &certErr) || errors.As(err, &hostErr) {
		return newError(KindProtocol, "the server certificate was not accepted")
	}
	return newError(KindTransport, "the request failed (connection or TLS)")
}

// clip shortens a caller or service supplied string for an error text.
func clip(s string) string {
	const limit = 64
	if len(s) > limit {
		return s[:limit] + "..."
	}
	return s
}
