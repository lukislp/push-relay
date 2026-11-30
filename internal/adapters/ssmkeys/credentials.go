package ssmkeys

import (
	"context"
	"fmt"
	"os"
	"regexp"
)

// Credentials are the keys the requests are signed with. Its formatting verbs
// print no secret.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

const redactedText = "ssmkeys.Credentials{redacted}"

// String returns a fixed text without any secret.
func (Credentials) String() string { return redactedText }

// GoString is String, for %#v.
func (Credentials) GoString() string { return redactedText }

// Format prints the fixed text for every verb.
func (Credentials) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redactedText)) }

// CredentialProvider hands out the credentials for one request. The adapter
// calls it before every request and never keeps the result, so a provider can
// return fresh values whenever the runtime has rotated them.
type CredentialProvider interface {
	Credentials(ctx context.Context) (Credentials, error)
}

// Names of the environment variables the Lambda runtime sets from the
// function's execution role.
// https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html#configuration-envvars-runtime
const (
	EnvAccessKeyID     = "AWS_ACCESS_KEY_ID"
	EnvSecretAccessKey = "AWS_SECRET_ACCESS_KEY" //nolint:gosec // G101: the name of an environment variable, not a credential
	EnvSessionToken    = "AWS_SESSION_TOKEN"     //nolint:gosec // G101: the name of an environment variable, not a credential
	EnvRegion          = "AWS_REGION"
)

// EnvCredentials reads the credentials from the environment of an AWS Lambda
// function, on every call. It is the adapter's only credential source and it is
// meant for the function runtime only: no file, no instance metadata service, no
// web identity, no profile. Any other runtime (a container, a laptop) uses the
// env or file key sources instead of this adapter.
//
// The values are read on every call because the documentation lists them as
// the access keys "obtained from the function's execution role", which are
// temporary credentials. It does not say whether the variables of a running
// environment are updated in place; reading them each time costs nothing and
// is correct either way. See docs/adapters/ssmkeys.md.
type EnvCredentials struct {
	lookup func(string) (string, bool)
}

// NewEnvCredentials returns a provider that reads the process environment.
func NewEnvCredentials() *EnvCredentials { return &EnvCredentials{lookup: os.LookupEnv} }

// NewEnvCredentialsFrom returns a provider that reads through lookup; tests use
// it to avoid touching the process environment.
func NewEnvCredentialsFrom(lookup func(string) (string, bool)) *EnvCredentials {
	return &EnvCredentials{lookup: lookup}
}

var (
	accessKeyIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)
	// The secret is base64-like text of 16..128 visible ASCII characters; the
	// documented example has 40.
	secretKeyPattern = regexp.MustCompile(`^[\x21-\x7e]{16,128}$`)
	regionPattern    = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
)

// validSessionToken: a session token is longer than the other values and its
// length is not documented; 16..4096 visible ASCII characters are accepted. (A
// regular expression cannot count that far.)
func validSessionToken(v string) bool {
	if len(v) < 16 || len(v) > 4096 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// Credentials implements CredentialProvider. A missing or malformed variable
// yields an error that names the variable and never its value.
func (p *EnvCredentials) Credentials(ctx context.Context) (Credentials, error) {
	if err := ctx.Err(); err != nil {
		return Credentials{}, &Error{Kind: KindCanceled, Detail: "context ended before the credentials were read", cause: err}
	}
	var c Credentials
	for _, f := range []struct {
		name  string
		valid func(string) bool
		dst   *string
	}{
		{EnvAccessKeyID, accessKeyIDPattern.MatchString, &c.AccessKeyID},
		{EnvSecretAccessKey, secretKeyPattern.MatchString, &c.SecretAccessKey},
		{EnvSessionToken, validSessionToken, &c.SessionToken},
	} {
		v, ok := p.lookup(f.name)
		switch {
		case !ok || v == "":
			return Credentials{}, newError(KindCredentials, f.name+" is not set")
		case !f.valid(v):
			return Credentials{}, newError(KindCredentials, f.name+" is malformed")
		}
		*f.dst = v
	}
	return c, nil
}

// RegionFromEnv returns the region of the function from AWS_REGION, validated.
// The region does not rotate; the wiring reads it once and passes it in Config.
func RegionFromEnv() (string, error) { return regionFrom(os.LookupEnv) }

func regionFrom(lookup func(string) (string, bool)) (string, error) {
	v, ok := lookup(EnvRegion)
	switch {
	case !ok || v == "":
		return "", newError(KindInvalidConfig, EnvRegion+" is not set")
	case !regionPattern.MatchString(v):
		return "", newError(KindInvalidConfig, EnvRegion+" is malformed")
	}
	return v, nil
}
