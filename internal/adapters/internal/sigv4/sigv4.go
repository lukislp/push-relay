// Package sigv4 implements AWS Signature Version 4 for one kind of request: an
// HTTPS call with a body that is known in full (no streaming, no presigning, no
// chunked payload). It is pure: it reads no clock, no environment and no
// network, and it writes nothing.
//
// It is deliberately small and lives below internal/adapters, so only the
// adapters can depend on it: the relay's key source (ssmkeys) and the rotation
// tool's adapter (awsrotate). It is not suitable for Amazon S3, whose
// canonical path is encoded once instead of twice.
//
// Reference: "Create a signed AWS API request",
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Algorithm is the value of the algorithm field of the Authorization header.
const Algorithm = "AWS4-HMAC-SHA256"

// Credentials are the keys a request is signed with. Its formatting verbs print
// no secret, so a value that is formatted by mistake does not leak.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	// SessionToken is sent as x-amz-security-token and signed. Empty means
	// long-term credentials, for which no header is added.
	SessionToken string
}

const redacted = "sigv4.Credentials{redacted}"

// String returns a fixed text without any secret.
func (Credentials) String() string { return redacted }

// GoString is String, for %#v.
func (Credentials) GoString() string { return redacted }

// Format prints the fixed text for every verb.
func (Credentials) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// Request is what is signed. Host, x-amz-date and x-amz-security-token are set
// by Sign and must not appear in Headers.
type Request struct {
	// Method is the HTTP method in upper case.
	Method string
	// Host is the value of the Host header, with the port when it is not the default.
	Host string
	// Path is the absolute path as it appears on the wire (already
	// percent-encoded once); the empty string means "/". Sign encodes each
	// segment a second time, as AWS requires for every service but S3.
	Path string
	// Query holds the query parameters unencoded.
	Query url.Values
	// Headers are the headers to sign besides the ones Sign adds: content-type
	// and x-amz-target for Systems Manager.
	Headers map[string]string
	// Body is the exact payload.
	Body []byte
	// ContentSHA256Header adds and signs x-amz-content-sha256, which S3-style
	// services require. Systems Manager does not.
	ContentSHA256Header bool
}

// Scope names where and when a signature is valid.
type Scope struct {
	Region  string
	Service string
	Time    time.Time
}

// Signed is the result of Sign.
type Signed struct {
	// Authorization is the value of the Authorization header.
	Authorization string
	// AmzDate is the value of the x-amz-date header.
	AmzDate string
	// SignedHeaders is the semicolon-separated list of signed header names.
	SignedHeaders string
	// Headers holds every header that was signed except host: the given ones
	// plus x-amz-date, x-amz-security-token and x-amz-content-sha256 when they
	// apply, with canonical (lower-case) names. The caller sends exactly these,
	// plus Authorization; the HTTP client derives Host from the URL.
	Headers map[string]string
}

// Errors of Sign. They never contain a credential.
var (
	// ErrInvalid means the request, the scope or the credentials cannot be signed.
	ErrInvalid = errors.New("sigv4: invalid input")
)

// Sign signs r. The date is formatted in UTC.
func Sign(r Request, s Scope, c Credentials) (Signed, error) {
	if err := validate(r, s, c); err != nil {
		return Signed{}, err
	}
	amzDate := FormatDate(s.Time)
	dateStamp := amzDate[:8]
	payloadHash := hexSHA256(r.Body)

	headers := make(map[string]string, len(r.Headers)+4)
	for name, value := range r.Headers {
		headers[strings.ToLower(name)] = value
	}
	headers["x-amz-date"] = amzDate
	if c.SessionToken != "" {
		headers["x-amz-security-token"] = c.SessionToken
	}
	if r.ContentSHA256Header {
		headers["x-amz-content-sha256"] = payloadHash
	}
	sent := make(map[string]string, len(headers))
	for name, value := range headers {
		sent[name] = value
	}
	headers["host"] = r.Host

	canonical, signedHeaders := CanonicalRequest(r.Method, r.Path, r.Query, headers, payloadHash)
	scope := dateStamp + "/" + s.Region + "/" + s.Service + "/aws4_request"
	toSign := StringToSign(amzDate, scope, canonical)
	key := SigningKey(c.SecretAccessKey, dateStamp, s.Region, s.Service)
	signature := hex.EncodeToString(hmacSHA256(key, []byte(toSign)))
	zero(key)

	return Signed{
		Authorization: Algorithm + " Credential=" + c.AccessKeyID + "/" + scope +
			", SignedHeaders=" + signedHeaders + ", Signature=" + signature,
		AmzDate:       amzDate,
		SignedHeaders: signedHeaders,
		Headers:       sent,
	}, nil
}

// FormatDate formats t as the compact ISO 8601 form of x-amz-date, in UTC.
func FormatDate(t time.Time) string { return t.UTC().Format("20060102T150405Z") }

// CanonicalRequest builds the canonical request of the documentation and the
// list of signed header names. headers must contain host; names are lower-cased
// and values trimmed and collapsed here.
func CanonicalRequest(method, path string, query url.Values, headers map[string]string, payloadHash string) (canonical, signedHeaders string) {
	names := make([]string, 0, len(headers))
	values := make(map[string]string, len(headers))
	for name, value := range headers {
		lower := strings.ToLower(name)
		names = append(names, lower)
		values[lower] = strings.Join(strings.Fields(value), " ")
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, name := range names {
		ch.WriteString(name + ":" + values[name] + "\n")
	}
	signedHeaders = strings.Join(names, ";")
	canonical = strings.Join([]string{
		method,
		canonicalPath(path),
		canonicalQuery(query),
		ch.String(),
		signedHeaders,
		payloadHash,
	}, "\n")
	return canonical, signedHeaders
}

// StringToSign builds the string to sign.
func StringToSign(amzDate, scope, canonicalRequest string) string {
	return strings.Join([]string{Algorithm, amzDate, scope, hexSHA256([]byte(canonicalRequest))}, "\n")
}

// SigningKey derives the signing key. The caller should zero it after use.
func SigningKey(secretAccessKey, dateStamp, region, service string) []byte {
	secret := []byte("AWS4" + secretAccessKey)
	kDate := hmacSHA256(secret, []byte(dateStamp))
	zero(secret)
	kRegion := hmacSHA256(kDate, []byte(region))
	zero(kDate)
	kService := hmacSHA256(kRegion, []byte(service))
	zero(kRegion)
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	zero(kService)
	return kSigning
}

func validate(r Request, s Scope, c Credentials) error {
	switch {
	case r.Method == "" || strings.ToUpper(r.Method) != r.Method:
		return fmt.Errorf("%w: method", ErrInvalid)
	case !headerSafe(r.Host) || r.Host == "":
		return fmt.Errorf("%w: host", ErrInvalid)
	case r.Path != "" && !strings.HasPrefix(r.Path, "/"):
		return fmt.Errorf("%w: path", ErrInvalid)
	case s.Region == "" || s.Service == "" || s.Time.IsZero():
		return fmt.Errorf("%w: scope", ErrInvalid)
	case !scopeSafe(s.Region) || !scopeSafe(s.Service):
		return fmt.Errorf("%w: scope", ErrInvalid)
	case c.AccessKeyID == "" || c.SecretAccessKey == "":
		return fmt.Errorf("%w: credentials", ErrInvalid)
	case strings.ContainsAny(c.AccessKeyID, "/ \t\r\n,="):
		return fmt.Errorf("%w: credentials", ErrInvalid)
	case !headerSafe(c.SessionToken) || !headerSafe(c.SecretAccessKey):
		return fmt.Errorf("%w: credentials", ErrInvalid)
	}
	for name, value := range r.Headers {
		lower := strings.ToLower(name)
		if lower == "" || !headerNameSafe(lower) || !headerSafe(value) {
			return fmt.Errorf("%w: header", ErrInvalid)
		}
		switch lower {
		case "host", "x-amz-date", "x-amz-security-token", "x-amz-content-sha256", "authorization":
			return fmt.Errorf("%w: header %s is set by Sign", ErrInvalid, lower)
		}
	}
	return nil
}

// headerSafe reports whether v can be a header value: no control characters.
func headerSafe(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			return false
		}
	}
	return true
}

func headerNameSafe(n string) bool {
	for i := 0; i < len(n); i++ {
		c := n[i]
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func scopeSafe(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// canonicalPath encodes every segment of the on-wire path once more.
func canonicalPath(path string) string {
	if path == "" || path == "/" {
		return "/"
	}
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		segments[i] = uriEncode(segment)
	}
	return strings.Join(segments, "/")
}

func canonicalQuery(q url.Values) string {
	type pair struct{ name, value string }
	var pairs []pair
	for name, values := range q {
		for _, value := range values {
			pairs = append(pairs, pair{uriEncode(name), uriEncode(value)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].name != pairs[j].name {
			return pairs[i].name < pairs[j].name
		}
		return pairs[i].value < pairs[j].value
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.name + "=" + p.value
	}
	return strings.Join(parts, "&")
}

// uriEncode is UriEncode of the documentation: everything except the unreserved
// characters A-Z a-z 0-9 - . _ ~ is encoded as %XX with upper-case hex.
func uriEncode(s string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&15])
	}
	return b.String()
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// zero overwrites b. Go gives no guarantee that no other copy exists (see the
// adapter's documentation); this removes the one the code controls.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
