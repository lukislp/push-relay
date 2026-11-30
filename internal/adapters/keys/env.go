package keys

import (
	"context"
	"fmt"
	"strings"

	"github.com/lukislp/push-relay/internal/ports"
)

// EnvPrefix starts the name of every key variable.
const EnvPrefix = "RELAY_KEY_"

// Env is a ports.KeySource over environment variables, one variable per key type and
// kid. The name is
//
//	RELAY_KEY_<TYPE>__<KID>
//
// where <TYPE> is the key type in upper case with '-' written as '_' (ticket is TICKET,
// device-ref is DEVICE_REF, apns-production is APNS_PRODUCTION), then two underscores,
// then the kid verbatim, case included. The value is the key in the encoding described
// in the package comment. Example, with a kid of the form the runbook suggests:
//
//	RELAY_KEY_TICKET__20261201-1=<44 characters of base64>
//
// A kid with '-' cannot be exported by most shells; set such a variable from a Compose
// file or an env file, or choose kids of letters, digits and '_' for this source. The
// highest kid in byte order signs either way.
//
// An environment is visible to every process of the same user and often to
// `docker inspect`: this source is for local runs and tests, not for production.
type Env struct {
	environ func() []string
}

// NewEnv returns a source that reads environ, usually os.Environ.
func NewEnv(environ func() []string) *Env { return &Env{environ: environ} }

// Keys implements ports.KeySource.
func (e *Env) Keys(_ context.Context, keyType string) (map[string][]byte, error) {
	if !ports.ValidKeyType(keyType) {
		return nil, ErrBadKeyType
	}
	prefix := EnvPrefix + strings.ToUpper(strings.ReplaceAll(keyType, "-", "_")) + "__"
	out := map[string][]byte{}
	for _, entry := range e.environ() {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || !strings.HasPrefix(name, prefix) {
			continue
		}
		kid := name[len(prefix):]
		if !validKID(kid) {
			return nil, keyError(ErrBadKID, name)
		}
		if _, dup := out[kid]; dup {
			return nil, keyError(ErrBadKID, name+" is set twice")
		}
		key, err := decodeValue(keyType, []byte(value), false)
		if err != nil {
			return nil, keyError(err, name)
		}
		out[kid] = key
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: %s", ports.ErrNoKeys, prefix+"<KID>")
	}
	return out, nil
}
