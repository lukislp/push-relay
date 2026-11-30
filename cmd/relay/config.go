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

// Names of the environment variables the relay reads. Every one carries the prefix RELAY_,
// except AWS_REGION, which the Lambda runtime sets and the cloud key source needs. The
// variables of the function are set by infra/modules/aws-lambda-instance.
const (
	envAddr        = "RELAY_ADDR"
	envFunction    = "RELAY_FUNCTION"
	envProfilePath = "RELAY_PROFILE_PATH"
	envKeySSMPath  = "RELAY_KEY_SSM_PATH"
	envKeyTypes    = "RELAY_KEY_TYPES"
	envPublicHost  = "RELAY_PUBLIC_HOST"
	envKeySource   = "RELAY_KEY_SOURCE"
	envKeyFileRoot = "RELAY_KEY_FILE_ROOT"
	envKeyRefresh  = "RELAY_KEY_REFRESH"
	envAWSRegion   = "AWS_REGION"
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
	// KeySSMPath is the parameter path of the cloud key source.
	KeySSMPath string
	// AWSRegion is the region of the cloud key source (the function's own region).
	AWSRegion string
	// KeyTypes lists the key types the function may read (RELAY_KEY_TYPES). It is the
	// allow-list of the cloud key source and is required with it.
	KeyTypes []string
	// KeyRefresh is how long a loaded key ring is used before the source is asked again.
	KeyRefresh time.Duration
}

// requiredKeyTypes returns the key types the served routes need from the application layer:
// the register routes need the three rings, the push route the ticket ring only. The
// provider key types of a push gateway come on top of this (see build).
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

// servesRegister and servesPush say which adapters a route group needs: register routes
// need the attestation verifier, the push route needs the gateway. "all" (one process
// serving both, for local runs) needs both.
func servesRegister(g httpserver.Group) bool { return g != httpserver.GroupPush }
func servesPush(g httpserver.Group) bool     { return g != httpserver.GroupRegister }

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
	} else if c.PublicHost != strings.ToLower(c.PublicHost) || strings.HasSuffix(c.PublicHost, ":443") {
		bad("%s must be written as servers sign it: lower case, and without a port when it is the default one of https (contract README, section 6.1)", envPublicHost)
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

	if v := getenv(envKeyTypes); v != "" {
		for _, name := range strings.Split(v, ",") {
			name = strings.TrimSpace(name)
			if !ports.ValidKeyType(name) {
				bad("%s holds a malformed key type name", envKeyTypes)
				continue
			}
			c.KeyTypes = append(c.KeyTypes, name)
		}
	}

	switch c.KeySource {
	case "":
		bad("%s is required: env, file or ssm", envKeySource)
	case sourceEnv:
	case sourceFile:
		if c.KeyFileRoot == "" {
			bad("%s is required with %s=file", envKeyFileRoot, envKeySource)
		}
	case sourceSSM:
		c.KeySSMPath, c.AWSRegion = getenv(envKeySSMPath), getenv(envAWSRegion)
		if c.KeySSMPath == "" {
			bad("%s is required with %s=ssm: the parameter path of the instance's keys", envKeySSMPath, envKeySource)
		}
		if c.AWSRegion == "" {
			bad("%s is required with %s=ssm: the runtime of a function sets it", envAWSRegion, envKeySource)
		}
		if len(c.KeyTypes) == 0 {
			bad("%s is required with %s=ssm: the key types the function may read, as an allow-list", envKeyTypes, envKeySource)
		}
	default:
		bad("%s must be env, file or ssm", envKeySource)
	}

	if v := getenv(envKeyRefresh); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < minKeyRefresh || d > maxKeyRefresh {
			bad("%s must be a duration between %s and %s, for example 10m", envKeyRefresh, minKeyRefresh, maxKeyRefresh)
		} else {
			c.KeyRefresh = d
		}
	}

	if len(c.KeyTypes) > 0 {
		listed := map[string]bool{}
		for _, name := range c.KeyTypes {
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
