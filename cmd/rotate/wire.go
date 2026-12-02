package main

import (
	"crypto/x509"
	"io"

	"github.com/lukislp/push-relay/internal/adapters/awsrotate"
	"github.com/lukislp/push-relay/internal/adapters/cfworker"
	"github.com/lukislp/push-relay/internal/adapters/edgeprobe"
	"github.com/lukislp/push-relay/internal/adapters/ghactions"
	"github.com/lukislp/push-relay/internal/adapters/system"
	"github.com/lukislp/push-relay/internal/rotationports"
	"github.com/lukislp/push-relay/internal/rotator"
)

// environment is what the wiring takes from the host. Tests replace the endpoints with
// local TLS fakes; production uses the real ones.
type environment struct {
	getenv    func(string) string
	clock     rotationports.Clock
	random    io.Reader
	awsCreds  awsrotate.CredentialSource
	awsOpts   []awsrotate.Option
	cfOpts    []cfworker.Option
	edgeRoots *x509.CertPool
}

func productionEnv(getenv func(string) string) environment {
	return environment{
		getenv:   getenv,
		clock:    system.Clock{},
		random:   system.Random(),
		awsCreds: awsrotate.NewEnvCredentials(),
	}
}

type assembly struct {
	rotator  *rotator.Rotator
	output   *ghactions.Output
	refusing *rotator.Refusing
	deps     rotator.Deps
}

// assemble builds the adapters for the run's scope. A dry run gets the readers and, in
// place of every writer, one Refusing that answers every write with an error: it
// cannot change anything, by construction.
func assemble(cfg runConfig, env environment, stdout io.Writer) (assembly, error) {
	out := ghactions.New(stdout, cfg.Actions)
	client, err := awsrotate.NewClient(env.awsCreds, env.awsOpts...)
	if err != nil {
		return assembly{}, err
	}
	edge, err := edgeprobe.New(edgeprobe.Config{Host: cfg.EdgeHost, App: cfg.App, Now: env.clock.Now, Random: env.random}, env.edgeRoots)
	if err != nil {
		return assembly{}, err
	}
	lock, err := awsrotate.NewRunLock(client, cfg.KeyPathPrefix+"/"+cfg.App, cfg.Regions[0])
	if err != nil {
		return assembly{}, err
	}
	refusing := &rotator.Refusing{}
	deps := rotator.Deps{Clock: env.clock, Random: env.random, Reporter: out, Masker: out, Edge: edge, Lock: lock}

	if cfg.Scope != rotator.ScopeEdge {
		store, err := awsrotate.NewKeyStore(client, cfg.KeyPathPrefix+"/"+cfg.App)
		if err != nil {
			return assembly{}, err
		}
		deps.KeyMetadata, deps.KeyWriter = store, store
		if cfg.DryRun {
			deps.KeyWriter = refusing
		}
	}
	if cfg.Scope != rotator.ScopeRelay {
		user, err := awsrotate.NewEdgeUser(client, cfg.NamePrefix+"-"+cfg.App+"-edge")
		if err != nil {
			return assembly{}, err
		}
		functions, err := awsrotate.NewFunctions(client, cfg.NamePrefix+"-"+cfg.App, cfg.Regions)
		if err != nil {
			return assembly{}, err
		}
		worker, err := cfworker.New(cfworker.Config{
			AccountID: cfg.CFAccountID, Script: cfg.WorkerName, Token: env.getenv(cfworker.EnvToken),
		}, env.cfOpts...)
		if err != nil {
			return assembly{}, err
		}
		deps.AccessKeys, deps.AccessKeyWriter = user, user
		deps.Endpoints, deps.Prober = functions, functions
		deps.EdgeConfig, deps.EdgeWriter = worker, worker
		if cfg.DryRun {
			deps.AccessKeyWriter, deps.Prober, deps.EdgeWriter = refusing, refusing, refusing
		}
	}
	r, err := rotator.New(deps, rotator.Options{
		Scope: cfg.Scope, Force: cfg.Force, DryRun: cfg.DryRun, Policy: cfg.policy(), Regions: cfg.Regions, Holder: cfg.Holder,
	}, rotator.DefaultTiming())
	if err != nil {
		return assembly{}, err
	}
	return assembly{rotator: r, output: out, refusing: refusing, deps: deps}, nil
}

var errNoTopic = awsrotate.ErrNoTopic

func buildAlarm(cfg alertConfig, env environment) (*awsrotate.Alarm, error) {
	client, err := awsrotate.NewClient(env.awsCreds, env.awsOpts...)
	if err != nil {
		return nil, err
	}
	return awsrotate.NewAlarm(client, cfg.TopicARN)
}
