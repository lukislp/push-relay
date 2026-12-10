package main

import (
	"path/filepath"
	"testing"

	"github.com/lukislp/push-relay/internal/adapters/apns"
	"github.com/lukislp/push-relay/internal/core"
)

// TestEveryCommittedProfileIsOneTheRelayStartsWith loads every profiles/<app>.json the way
// the binary does and builds the gateway configuration from it, so a profile that a
// function would refuse at start fails here, before a deployment. The file name must be
// the app id: the deploy workflow finds the profile by it.
func TestEveryCommittedProfileIsOneTheRelayStartsWith(t *testing.T) {
	files, err := filepath.Glob("../../profiles/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no profile found: the path of the profiles directory changed")
	}
	for _, file := range files {
		name := filepath.Base(file)
		t.Run(name, func(t *testing.T) {
			p, err := loadProfile(file)
			if err != nil {
				t.Fatalf("the profile is refused: %v", err)
			}
			if got := p.AppID() + ".json"; got != name {
				t.Errorf("the file is named %s but its app id asks for %s", name, got)
			}
			if _, ok := p.Platform(core.PlatformIOS); ok {
				if _, err := apns.ConfigFromProfile(p, core.PlatformIOS); err != nil {
					t.Errorf("the push gateway refuses the profile: %v", err)
				}
			}
		})
	}
}
