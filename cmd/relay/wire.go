package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/apns"
	"github.com/lukislp/push-relay/internal/adapters/appattest"
	"github.com/lukislp/push-relay/internal/adapters/httpserver"
	"github.com/lukislp/push-relay/internal/adapters/keys"
	"github.com/lukislp/push-relay/internal/adapters/ssmkeys"
	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
	"github.com/lukislp/push-relay/internal/relay"
)

// The adapters meet the ports here, and a build fails when one stops fitting.
var (
	_ ports.AttestationVerifier = (*appattest.Verifier)(nil)
	_ ports.PushGateway         = (*apns.Gateway)(nil)
	_ ports.KeySource           = (*ssmkeys.Source)(nil)
	_ ports.KeySource           = (*keys.Env)(nil)
)

// gatewayOverallTimeout bounds one delivery, retry included. It stays below the default
// timeout of a function (10 seconds, infra/modules/aws-lambda-instance), so a slow
// provider is answered with a typed result instead of the platform cutting the call off.
const gatewayOverallTimeout = 8 * time.Second

// runtime is what the process hands the wiring: its environment, clock and randomness.
type runtime struct {
	environ func() []string
	clock   ports.Clock
	rnd     io.Reader
}

// seams are the injection points of tests. They exist as fields of an unexported type in
// this package, so nothing in the configuration, the environment or a file can reach them;
// the zero value is the production setup. A scan in the tests keeps production code from
// naming the test options of the adapters.
type seams struct {
	// keySource wraps the key source the configuration selected, for a test that records
	// which key types are asked for.
	keySource func(ports.KeySource) ports.KeySource
	// apns are the test options of the gateway (endpoint, root certificates).
	apns apns.Options
	// ssm are the test options of the cloud key source.
	ssm []ssmkeys.Option
	// credentials replaces the environment credential provider of the cloud key source.
	credentials ssmkeys.CredentialProvider
	// verifier replaces the attestation verifier of every platform. The real verifier trusts
	// only the embedded root of the provider, so a test of the whole flow needs a stand-in.
	verifier ports.AttestationVerifier
}

// gateway is a push gateway plus what the wiring needs to know about it.
type gateway interface {
	ports.PushGateway
	// KeyTypes are the provider key types the gateway asks its key source for.
	KeyTypes() []string
	// Ready reports whether the gateway can sign for the provider it serves, without calling it.
	Ready(ctx context.Context) error
}

// readier is the optional readiness statement of a verifier.
type readier interface {
	Ready(ctx context.Context) error
}

// platformAdapters builds the adapters of one platform. A platform is one more entry.
type platformAdapters struct {
	verifier func(rt runtime) ports.AttestationVerifier
	gateway  func(p *core.Profile, keys ports.KeySource, rt runtime, sm seams) (gateway, error)
}

var platforms = map[core.Platform]platformAdapters{
	core.PlatformIOS: {
		verifier: func(rt runtime) ports.AttestationVerifier { return appattest.New(rt.clock) },
		gateway:  newAPNSGateway(core.PlatformIOS),
	},
	// Mac Catalyst: the attestation must carry Apple's macOS key policy; the push goes through
	// the same provider and topic as the iOS app.
	core.PlatformMacOS: {
		verifier: func(rt runtime) ports.AttestationVerifier { return appattest.NewMacOS(rt.clock) },
		gateway:  newAPNSGateway(core.PlatformMacOS),
	},
}

// assembly is the result of the wiring: the handler and the parts a test inspects.
type assembly struct {
	handler   http.Handler
	gateways  relay.Gateways
	verifiers relay.Verifiers
	source    ports.KeySource
}

// assemble reads the profile, selects the key source and builds exactly the adapters the
// route group of the configuration needs:
//
//   - register routes (and "all"): the attestation verifier of every platform of the profile;
//     no gateway is built and no provider key type is ever asked for;
//   - the push route (and "all"): the push gateway of every platform of the profile; no
//     verifier is built and the challenge and device reference keys are never asked for.
func assemble(cfg config, rt runtime, sm seams) (*assembly, error) {
	profile, err := loadProfile(cfg.ProfilePath)
	if err != nil {
		return nil, err
	}
	source, err := newKeySource(cfg, rt, sm)
	if err != nil {
		return nil, err
	}
	if sm.keySource != nil {
		source = sm.keySource(source)
	}
	rings := relay.NewKeyRings(source, rt.clock, cfg.KeyRefresh)

	verifiers, gateways := relay.Verifiers{}, relay.Gateways{}
	var probes []relay.Probe
	var problems []string
	// A platform the profile names but no adapter set serves would be accepted by the
	// profile and then fail at its first registration: refuse to start instead.
	for _, platform := range core.Platforms() {
		if _, named := profile.Platform(platform); !named {
			continue
		}
		if _, wired := platforms[platform]; !wired {
			problems = append(problems, fmt.Sprintf("the profile names the platform %q, which this build does not serve", platform))
		}
	}
	for platform, adapters := range platforms {
		if _, ok := profile.Platform(platform); !ok {
			continue
		}
		if servesRegister(cfg.Function) {
			v := adapters.verifier(rt)
			if sm.verifier != nil {
				v = sm.verifier
			}
			verifiers[platform] = v
			if r, ok := v.(readier); ok {
				probes = append(probes, r.Ready)
			}
		}
		if servesPush(cfg.Function) {
			gw, err := adapters.gateway(profile, source, rt, sm)
			if err != nil {
				problems = append(problems, err.Error())
				continue
			}
			// The cloud source reads only the key types it was told to; a gateway that needs
			// another would fail at its first delivery, so refuse to start instead.
			if cfg.KeySource == sourceSSM {
				for _, t := range gw.KeyTypes() {
					if !slices.Contains(cfg.KeyTypes, t) {
						problems = append(problems, fmt.Sprintf("%s lacks the key type %q that the push gateway of the profile needs", envKeyTypes, t))
					}
				}
			}
			gateways[platform] = gw
			probes = append(probes, gw.Ready)
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("invalid delivery configuration:\n  - %s", strings.Join(problems, "\n  - "))
	}

	push, err := relay.NewPush(profile, rings, rt.clock, cfg.PublicHost, gateways)
	if err != nil {
		return nil, err
	}
	handler, err := httpserver.Handler(cfg.Function, httpserver.Deps{
		Challenge: relay.NewChallenge(rings, rt.clock, rt.rnd),
		Register:  relay.NewRegister(profile, rings, rt.clock, rt.rnd, verifiers),
		Push:      push,
		Apps:      relay.NewAppInfo(profile),
		Health:    relay.NewHealth(profile, rings, requiredPurposes(cfg.Function)...).WithProbes(probes...),
	})
	if err != nil {
		return nil, err
	}
	return &assembly{handler: handler, gateways: gateways, verifiers: verifiers, source: source}, nil
}

// newKeySource selects the key source named by the configuration. The cloud source is
// built only for RELAY_KEY_SOURCE=ssm: nothing selects it implicitly, and its test
// endpoint is reachable only through the seams of a test.
func newKeySource(cfg config, rt runtime, sm seams) (ports.KeySource, error) {
	switch cfg.KeySource {
	case sourceEnv:
		return keys.NewEnv(rt.environ), nil
	case sourceFile:
		return keys.NewFile(cfg.KeyFileRoot)
	case sourceSSM:
		var creds ssmkeys.CredentialProvider = ssmkeys.NewEnvCredentials()
		if sm.credentials != nil {
			creds = sm.credentials
		}
		src, err := ssmkeys.New(ssmkeys.Config{
			Region:      cfg.AWSRegion,
			PathPrefix:  cfg.KeySSMPath,
			KeyTypes:    cfg.KeyTypes,
			Credentials: creds,
		}, sm.ssm...)
		if err != nil {
			return nil, err
		}
		return src, nil
	}
	return nil, errors.New("unknown key source")
}

// newAPNSGateway returns the builder of the one long-lived gateway of an Apple platform:
// identity and environments from the platform entry of the profile, everything else from its
// delivery settings (apns.ConfigFromProfile).
func newAPNSGateway(platform core.Platform) func(*core.Profile, ports.KeySource, runtime, seams) (gateway, error) {
	return func(p *core.Profile, keys ports.KeySource, rt runtime, sm seams) (gateway, error) {
		cfg, err := apns.ConfigFromProfile(p, platform)
		if err != nil {
			return nil, err
		}
		cfg.Timeouts.Overall = gatewayOverallTimeout
		return apns.New(cfg, keys, rt.clock, sm.apns)
	}
}
