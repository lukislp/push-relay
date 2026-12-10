package appattest

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"sort"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

// The verifier is the attestation port's implementation; a build that stops satisfying it fails here.
var _ ports.AttestationVerifier = (*Verifier)(nil)

// proofVerdicts says, for every exported failure of the package, whether it is a verdict on
// the proof (it must match ports.ErrProofInvalid, which the application layer turns into a
// refusal of the request) or a fault of the relay (it must not: no verdict was possible, the
// request is answered as unavailable). A new sentinel has to be added here on purpose.
var proofVerdicts = map[string]bool{
	"ErrIdentity":       false, // the relay's own configuration, not the device
	"ErrTooLarge":       true,
	"ErrMalformed":      true,
	"ErrFormat":         true,
	"ErrCertChain":      true,
	"ErrCertValidity":   true,
	"ErrNonceExtension": true,
	"ErrNonceMismatch":  true,
	"ErrAuthData":       true,
	"ErrPublicKey":      true,
	"ErrRPID":           true,
	"ErrCounter":        true,
	"ErrEnvironment":    true,
	"ErrCredentialID":   true,
	"ErrExtensions":     true,
	"ErrKeyPolicy":      true,
	"ErrSignature":      true,
}

var sentinels = map[string]*Error{
	"ErrIdentity": ErrIdentity, "ErrTooLarge": ErrTooLarge, "ErrMalformed": ErrMalformed, "ErrFormat": ErrFormat,
	"ErrCertChain": ErrCertChain, "ErrCertValidity": ErrCertValidity, "ErrNonceExtension": ErrNonceExtension,
	"ErrNonceMismatch": ErrNonceMismatch, "ErrAuthData": ErrAuthData, "ErrPublicKey": ErrPublicKey,
	"ErrRPID": ErrRPID, "ErrCounter": ErrCounter, "ErrEnvironment": ErrEnvironment,
	"ErrCredentialID": ErrCredentialID, "ErrExtensions": ErrExtensions, "ErrKeyPolicy": ErrKeyPolicy, "ErrSignature": ErrSignature,
}

// TestEveryExportedFailureIsClassifiedAsProofVerdictOrFault is the exhaustiveness check: the
// tables above name exactly the exported failures that errors.go declares.
func TestEveryExportedFailureIsClassifiedAsProofVerdictOrFault(t *testing.T) {
	var declared []string
	for name, f := range productionFiles(t) {
		if name != "errors.go" {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for _, id := range spec.Names {
				if id.IsExported() && id.Name != "_" {
					declared = append(declared, id.Name)
				}
			}
			return true
		})
	}
	sort.Strings(declared)
	var classified, mapped []string
	for name := range proofVerdicts {
		classified = append(classified, name)
	}
	for name := range sentinels {
		mapped = append(mapped, name)
	}
	sort.Strings(classified)
	sort.Strings(mapped)
	if fmt.Sprint(declared) != fmt.Sprint(classified) || fmt.Sprint(declared) != fmt.Sprint(mapped) {
		t.Fatalf("errors.go declares %v, the verdict table has %v, the sentinel table has %v: classify every failure",
			declared, classified, mapped)
	}
}

func TestAFailedProofMatchesTheProofInvalidSentinelAndAFaultDoesNot(t *testing.T) {
	for name, err := range sentinels {
		if got := errors.Is(err, ports.ErrProofInvalid); got != proofVerdicts[name] {
			t.Errorf("errors.Is(%s, ports.ErrProofInvalid) = %v, want %v", name, got, proofVerdicts[name])
		}
		// Wrapping keeps the mapping, and the sentinel itself stays matchable.
		wrapped := fmt.Errorf("context: %w", err)
		if errors.Is(wrapped, ports.ErrProofInvalid) != proofVerdicts[name] || !errors.Is(wrapped, err) {
			t.Errorf("%s: wrapping changed the mapping", name)
		}
	}
}

func TestContextErrorsAndForeignErrorsAreNeverAProofVerdict(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	v := New(nil)
	if _, err := v.VerifyAttestation(ctx, []byte{1}, [32]byte{}, prodApp()); !errors.Is(err, context.Canceled) || errors.Is(err, ports.ErrProofInvalid) {
		t.Errorf("a cancelled attestation returned %v: it must be the context error and no verdict", err)
	}
	if err := v.VerifyAssertion(ctx, []byte{1}, [32]byte{}, make([]byte, PublicKeyLen), prodApp()); !errors.Is(err, context.Canceled) || errors.Is(err, ports.ErrProofInvalid) {
		t.Errorf("a cancelled assertion returned %v: it must be the context error and no verdict", err)
	}
	if errors.Is(errors.New("something else"), ports.ErrProofInvalid) {
		t.Error("a foreign error matches the proof sentinel")
	}
}

// TestEveryFailureOfTheVerifierItselfIsAProofVerdictExceptTheIdentity runs the real entry
// points with bad inputs: a broken proof is a verdict, a broken identity is a fault.
func TestEveryFailureOfTheVerifierItselfIsAProofVerdictExceptTheIdentity(t *testing.T) {
	v := New(nil)
	var h [32]byte
	_, err := v.VerifyAttestation(context.Background(), []byte("not cbor"), h, prodApp())
	if !errors.Is(err, ports.ErrProofInvalid) {
		t.Errorf("a garbage attestation returned %v, want a proof verdict", err)
	}
	err = v.VerifyAssertion(context.Background(), []byte("not cbor"), h, make([]byte, PublicKeyLen), prodApp())
	if !errors.Is(err, ports.ErrProofInvalid) {
		t.Errorf("a garbage assertion returned %v, want a proof verdict", err)
	}
	_, err = v.VerifyAttestation(context.Background(), []byte("x"), h, ports.AppIdentity{Environment: core.EnvProduction})
	if !errors.Is(err, ErrIdentity) || errors.Is(err, ports.ErrProofInvalid) {
		t.Errorf("an empty identity returned %v, want ErrIdentity and no proof verdict", err)
	}
}
