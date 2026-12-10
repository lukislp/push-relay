package appattest

import (
	"crypto/x509"
	"encoding/asn1"
)

// oidKeyPolicy is the credential certificate extension that Apple adds only on
// macOS (OID 1.2.840.113635.100.8.6). It carries the key's access control policy,
// whose content states the security configuration of the Mac (system integrity
// protection and the security level).
var oidKeyPolicy = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 6}

// keyPolicy is the platform specific check of the credential certificate. It
// runs after the chain verified, so the extensions it reads are Apple's.
type keyPolicy func(leaf *x509.Certificate) error

// rejectKeyPolicy is the policy of iOS: the extension exists on macOS only, so
// an attestation that carries it is not from an iPhone or iPad and must not
// register as one. Without this check a Mac with system integrity protection
// switched off could attest and be accepted as platform ios, because the
// verifier otherwise ignores extensions it does not know.
func rejectKeyPolicy(leaf *x509.Certificate) error {
	for _, e := range leaf.Extensions {
		if e.Id.Equal(oidKeyPolicy) {
			return ErrKeyPolicy
		}
	}
	return nil
}
