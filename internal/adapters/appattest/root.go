package appattest

import (
	"crypto/x509"
	_ "embed" // the root certificate is part of the binary
	"encoding/pem"
	"sync"
)

// appleRootPEM is the Apple App Attestation Root CA, downloaded from
// https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem.
// The file has the extension .crt because the repository ignores *.pem; its
// content is the PEM text. TestEmbeddedRootFingerprint pins its SHA-256
// fingerprint, so a swapped file fails the build.
//
//go:embed apple_app_attestation_root_ca.crt
var appleRootPEM []byte

// appleRoots returns the pool holding only the embedded Apple root. This is the
// only place a trust anchor is created for a production Verifier.
var appleRoots = sync.OnceValue(func() *x509.CertPool {
	block, _ := pem.Decode(appleRootPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		panic("appattest: embedded root is not a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		panic("appattest: embedded root does not parse")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
})
