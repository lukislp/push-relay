package ssmkeys

import (
	"errors"
	"strconv"
	"strings"
)

// Kind classifies an error of the adapter. Callers branch on it with errors.Is
// and the sentinels below, or on Retryable.
type Kind int

// The kinds. The comment of each says whether a retry can help; Retryable
// reports the same.
const (
	// KindInvalidConfig: the configuration given to New is unusable. Programmer
	// or operator error; not retryable.
	KindInvalidConfig Kind = iota + 1
	// KindKeyTypeNotAllowed: the key type is not in the allow-list. Refused
	// before any request. Not retryable.
	KindKeyTypeNotAllowed
	// KindCredentials: the function's credentials are missing or malformed in
	// the environment. Not retryable by itself; the runtime has to provide them.
	KindCredentials
	// KindAccessDenied: Parameter Store or KMS refused the caller. Not retryable.
	KindAccessDenied
	// KindRejectedCredentials: the service did not accept the credentials or the
	// signature. Not retryable.
	KindRejectedCredentials
	// KindExpiredToken: the session token has expired. Retryable, because the
	// credentials are read again on every call.
	KindExpiredToken
	// KindThrottled: the service asked for a lower request rate. Retryable with backoff.
	KindThrottled
	// KindUnavailable: a 5xx answer or a service-side timeout. Retryable with backoff.
	KindUnavailable
	// KindKMSKey: the key that encrypts the parameters cannot be used (not
	// found, disabled, pending deletion or import). Operator action; not retryable.
	KindKMSKey
	// KindInvalidRequest: the service called the request invalid. A bug in this
	// adapter or in its configuration; not retryable.
	KindInvalidRequest
	// KindTransport: the request did not complete (connection, TLS, client
	// timeout). Retryable.
	KindTransport
	// KindCanceled: the caller's context ended. Not retryable by this adapter.
	KindCanceled
	// KindProtocol: the answer is not what the service sends (status, content
	// type, redirect, malformed JSON, too large). Not retryable.
	KindProtocol
	// KindLimit: more pages, parameters or bytes than the configured bounds.
	// Not retryable.
	KindLimit
	// KindNoKeys: no parameter exists under the path of the key type. The caller
	// decides (a first deployment without keys is not a transport problem).
	// Not retryable by itself.
	KindNoKeys
	// KindInsecureParameter: a parameter is not a SecureString. Not retryable.
	KindInsecureParameter
	// KindInvalidKey: a parameter has a bad name, kid or value. Not retryable.
	KindInvalidKey
)

var kindNames = map[Kind]string{
	KindInvalidConfig:       "invalid configuration",
	KindKeyTypeNotAllowed:   "key type not allowed",
	KindCredentials:         "credentials unavailable",
	KindAccessDenied:        "access denied",
	KindRejectedCredentials: "credentials rejected",
	KindExpiredToken:        "session token expired",
	KindThrottled:           "throttled",
	KindUnavailable:         "service unavailable",
	KindKMSKey:              "encryption key unusable",
	KindInvalidRequest:      "request invalid",
	KindTransport:           "request failed",
	KindCanceled:            "canceled",
	KindProtocol:            "unexpected answer",
	KindLimit:               "limit exceeded",
	KindNoKeys:              "no keys found",
	KindInsecureParameter:   "parameter is not a SecureString",
	KindInvalidKey:          "parameter is not a valid key",
}

// String returns a short description of the kind.
func (k Kind) String() string {
	if s, ok := kindNames[k]; ok {
		return s
	}
	return "unknown"
}

// Retryable reports whether trying again later can succeed without a change
// by a person.
func (k Kind) Retryable() bool {
	switch k {
	case KindExpiredToken, KindThrottled, KindUnavailable, KindTransport:
		return true
	default:
		return false
	}
}

// Error is the error type of the adapter. Its text names the kind, optionally
// the HTTP status, the service's error code, a parameter name or a key type. It
// never contains a parameter value, a credential, a request or an
// Authorization header, and never the service's free-text message.
type Error struct {
	Kind Kind
	// Status is the HTTP status of the answer, 0 when there was none.
	Status int
	// Code is the service's error code (for example "ThrottlingException"),
	// sanitised to letters and digits; empty when there was none.
	Code string
	// Detail is a short fixed explanation; it may name a parameter or a key type.
	Detail string
	cause  error
}

// Error implements error.
func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("ssmkeys: ")
	b.WriteString(e.Kind.String())
	if e.Detail != "" {
		b.WriteString(": ")
		b.WriteString(e.Detail)
	}
	if e.Status != 0 {
		b.WriteString(" (HTTP " + strconv.Itoa(e.Status))
		if e.Code != "" {
			b.WriteString(", " + e.Code)
		}
		b.WriteString(")")
	} else if e.Code != "" {
		b.WriteString(" (" + e.Code + ")")
	}
	return b.String()
}

// Unwrap returns the underlying error of a transport failure or a cancelled
// context, for errors.Is(err, context.Canceled) and the like. The cause is
// sanitised first: it never carries a URL or a header.
func (e *Error) Unwrap() error { return e.cause }

// Is makes errors.Is(err, ErrThrottled) work: an *Error matches a sentinel of
// the same Kind.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok || t == nil {
		return false
	}
	return t.Kind == e.Kind && t.Status == 0 && t.Code == "" && t.Detail == ""
}

// Retryable reports whether the error is of a retryable Kind.
func (e *Error) Retryable() bool { return e.Kind.Retryable() }

// Sentinels for errors.Is. Each matches every *Error of its Kind.
var (
	ErrInvalidConfig       = &Error{Kind: KindInvalidConfig}
	ErrKeyTypeNotAllowed   = &Error{Kind: KindKeyTypeNotAllowed}
	ErrCredentials         = &Error{Kind: KindCredentials}
	ErrAccessDenied        = &Error{Kind: KindAccessDenied}
	ErrRejectedCredentials = &Error{Kind: KindRejectedCredentials}
	ErrExpiredToken        = &Error{Kind: KindExpiredToken}
	ErrThrottled           = &Error{Kind: KindThrottled}
	ErrUnavailable         = &Error{Kind: KindUnavailable}
	ErrKMSKey              = &Error{Kind: KindKMSKey}
	ErrInvalidRequest      = &Error{Kind: KindInvalidRequest}
	ErrTransport           = &Error{Kind: KindTransport}
	ErrCanceled            = &Error{Kind: KindCanceled}
	ErrProtocol            = &Error{Kind: KindProtocol}
	ErrLimit               = &Error{Kind: KindLimit}
	ErrNoKeys              = &Error{Kind: KindNoKeys}
	ErrInsecureParameter   = &Error{Kind: KindInsecureParameter}
	ErrInvalidKey          = &Error{Kind: KindInvalidKey}
)

// Retryable reports whether err is an *Error of a retryable kind. Any other
// error is not retryable.
func Retryable(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Retryable()
}

func newError(kind Kind, detail string) *Error { return &Error{Kind: kind, Detail: detail} }

// serviceError maps an error answer of the JSON protocol to an *Error. Only the
// HTTP status and the sanitised code are used.
//
// The codes are the ones listed for GetParametersByPath and the common errors of
// Systems Manager:
// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html
// https://docs.aws.amazon.com/systems-manager/latest/APIReference/CommonErrors.html
func serviceError(status int, code string) *Error {
	kind := KindProtocol
	switch code {
	case "AccessDeniedException", "AccessDenied", "NotAuthorized", "OptInRequired":
		kind = KindAccessDenied
	case "ExpiredTokenException", "ExpiredToken":
		kind = KindExpiredToken
	case "UnrecognizedClientException", "InvalidClientTokenId", "InvalidSignatureException",
		"SignatureDoesNotMatch", "IncompleteSignature", "MissingAuthenticationToken":
		kind = KindRejectedCredentials
	case "ThrottlingException", "Throttling", "ThrottledException", "TooManyRequestsException",
		"RequestLimitExceeded", "ProvisionedThroughputExceededException":
		kind = KindThrottled
	case "InternalServerError", "InternalFailure", "ServiceUnavailable", "ServiceUnavailableException",
		"RequestTimeoutException":
		kind = KindUnavailable
	case "InvalidKeyId":
		kind = KindKMSKey
	case "InvalidNextToken", "ValidationException", "ValidationError", "InvalidFilterKey",
		"InvalidFilterOption", "InvalidFilterValue", "UnknownOperationException",
		"MalformedHttpRequestException", "SerializationException", "RequestEntityTooLargeException":
		kind = KindInvalidRequest
	}
	if kind == KindProtocol {
		// An unknown or missing code: decide by status.
		switch {
		case status == 429:
			kind = KindThrottled
		case status >= 500:
			kind = KindUnavailable
		case status == 401 || status == 403:
			kind = KindAccessDenied
		case status == 408:
			kind = KindUnavailable
		case status >= 400:
			kind = KindInvalidRequest
		}
	}
	return &Error{Kind: kind, Status: status, Code: code}
}

// sanitizeCode normalises the error code of the JSON protocol: the part after
// the last '#' (a namespace prefix) and before the first ':' (a URI suffix) is
// kept, and the result must be 1..64 letters or digits, else it is dropped.
// https://smithy.io/2.0/aws/protocols/aws-json-1_1-protocol.html
func sanitizeCode(raw string) string {
	if len(raw) > 512 {
		return ""
	}
	if i := strings.IndexByte(raw, ':'); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.LastIndexByte(raw, '#'); i >= 0 {
		raw = raw[i+1:]
	}
	if raw == "" || len(raw) > 64 {
		return ""
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return ""
		}
	}
	return raw
}
