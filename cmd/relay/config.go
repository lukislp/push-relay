package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/httpserver"
	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
	"github.com/lukislp/push-relay/internal/relay"
)

// Names of the environment variables the relay reads. PUSH_RELAY_ADDR predates the
// others; the RELAY_* names of the function are set by infra/modules/aws-lambda-instance.
const (
	envAddr        = "PUSH_RELAY_ADDR"
	envFunction    = "RELAY_FUNCTION"
	envProfilePath = "RELAY_PROFILE_PATH"
	envKeySSMPath  = "RELAY_KEY_SSM_PATH"
	envKeyTypes    = "RELAY_KEY_TYPES"
	envPublicHost  = "RELAY_PUBLIC_HOST"
	envKeySource   = "RELAY_KEY_SOURCE"
	envKeyFileRoot = "RELAY_KEY_FILE_ROOT"
	envKeyRefresh  = "RELAY_KEY_REFRESH"
)

// Key source names.
const (
	sourceEnv  = "env"
	sourceFile = "file"
	sourceSSM  = "ssm"
)

const (
	defaultAddr   = ":8080"
	minKeyRefresh = 10 * time.Second
	maxKeyRefresh = 24 * time.Hour
)

// config is the validated configuration of one instance. It is read from the
// environment only; nothing is read from a file but the profile and the key files.
type config struct {
	// Addr is the listen address.
	Addr string
	// PublicHost is the host name servers sign: the public name of this instance.
	PublicHost string
	// Function selects the route group this instance serves.
	Function httpserver.Group
	// ProfilePath is the profile document of the app.
	ProfilePath string
	// KeySource names the key source: env, file or ssm.
	KeySource string
	// KeyFileRoot is the root directory of the file key source.
	KeyFileRoot string
	// KeyRefresh is how long a loaded key ring is used before the source is asked again.
	KeyRefresh time.Duration
}

// requiredKeyTypes returns the key types the served routes need: the register routes
// need the three rings, the push route the ticket ring only.
func requiredKeyTypes(g httpserver.Group) []string {
	switch g {
	case httpserver.GroupPush:
		return []string{ports.KeyTypeTicket}
	default:
		return []string{ports.KeyTypeTicket, ports.KeyTypeChallenge, ports.KeyTypeDeviceRef}
	}
}

// requiredPurposes is requiredKeyTypes for the application layer's health check.
func requiredPurposes(g httpserver.Group) []core.Purpose {
	if g == httpserver.GroupPush {
		return []core.Purpose{core.PurposeTicket}
	}
	return []core.Purpose{core.PurposeTicket, core.PurposeChallenge, core.PurposeDeviceRef}
}

// loadConfig reads and validates the configuration. It reports every problem at once,
// one per line, so a deployment is fixed in one round. Error text names variables and
// the defect, never a value that could be a secret.
func loadConfig(getenv func(string) string) (config, error) {
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	c := config{
		Addr:        orDefault(getenv(envAddr), defaultAddr),
		PublicHost:  getenv(envPublicHost),
		ProfilePath: getenv(envProfilePath),
		KeySource:   getenv(envKeySource),
		KeyFileRoot: getenv(envKeyFileRoot),
		KeyRefresh:  relay.DefaultKeyRefresh,
	}

	if host, port, err := net.SplitHostPort(c.Addr); err != nil {
		bad("%s must be host:port or :port", envAddr)
	} else if p, perr := strconv.Atoi(port); perr != nil || p < 0 || p > 65535 || strings.ContainsAny(host, " \t") {
		bad("%s has an invalid port", envAddr)
	}

	if c.PublicHost == "" {
		bad("%s is required: the host name servers sign, for example push.example.org", envPublicHost)
	} else if !core.ValidHost(c.PublicHost) {
		bad("%s must be a host name (letters, digits, '.', '-', ':', '[', ']'; at most 255 characters)", envPublicHost)
	}

	c.Function = httpserver.GroupAll
	if v := getenv(envFunction); v != "" {
		g, ok := httpserver.ParseGroup(v)
		if !ok {
			bad("%s must be register, push or all", envFunction)
		}
		c.Function = g
	}

	if c.ProfilePath == "" {
		bad("%s is required: the path of the app profile", envProfilePath)
	}

	switch c.KeySource {
	case "":
		bad("%s is required: env or file (ssm is named for the cloud key source, which this build does not contain)", envKeySource)
	case sourceEnv:
	case sourceFile:
		if c.KeyFileRoot == "" {
			bad("%s is required with %s=file", envKeyFileRoot, envKeySource)
		}
	case sourceSSM:
		if getenv(envKeySSMPath) == "" {
			bad("%s is required with %s=ssm", envKeySSMPath, envKeySource)
		}
		bad("key source ssm is not part of this build: use env or file")
	default:
		bad("%s must be env or file", envKeySource)
	}

	if v := getenv(envKeyRefresh); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < minKeyRefresh || d > maxKeyRefresh {
			bad("%s must be a duration between %s and %s, for example 10m", envKeyRefresh, minKeyRefresh, maxKeyRefresh)
		} else {
			c.KeyRefresh = d
		}
	}

	if v := getenv(envKeyTypes); v != "" {
		listed := map[string]bool{}
		for _, name := range strings.Split(v, ",") {
			name = strings.TrimSpace(name)
			if !ports.ValidKeyType(name) {
				bad("%s holds a malformed key type name", envKeyTypes)
				continue
			}
			listed[name] = true
		}
		for _, need := range requiredKeyTypes(c.Function) {
			if !listed[need] {
				bad("%s lacks the key type %q that the function %q needs", envKeyTypes, need, c.Function)
			}
		}
	}

	if len(problems) > 0 {
		return config{}, fmt.Errorf("invalid configuration:\n  - %s", strings.Join(problems, "\n  - "))
	}
	return c, nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
