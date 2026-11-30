package appattest

import (
	"crypto/subtle"
	"encoding/binary"

	"github.com/lukislp/push-relay/internal/core"
)

// formatName is the only attestation statement format App Attest uses.
const formatName = "apple-appattest"

// Authenticator data layout (Apple's field list, in order):
//
//	rpIdHash (32) | flags (1) | counter (4, big endian)                    assertion: end here
//	| aaguid (16) | credentialIdLength (2, big endian) | credentialId (n)
//	| COSE public key (77 for P-256) | extensions (CBOR map, optional)    attestation
const (
	rpIDHashLen   = 32
	flagsLen      = 1
	counterLen    = 4
	aaguidLen     = 16
	credIDLenLen  = 2
	keyIDLen      = 32
	assertionBase = rpIDHashLen + flagsLen + counterLen
	attestBase    = assertionBase + aaguidLen + credIDLenLen
)

// The aaguid values (Apple: "Verify that the authenticator data's aaguid
// field is either appattestdevelop ... or appattest followed by seven 0x00
// bytes"). Apple's page "Preparing to use the App Attest service" calls the
// development value appattestsandbox; both name the same environment, so both
// are accepted for it.
var (
	aaguidProduction         = [aaguidLen]byte{'a', 'p', 'p', 'a', 't', 't', 'e', 's', 't'}
	aaguidDevelopment        = [aaguidLen]byte{'a', 'p', 'p', 'a', 't', 't', 'e', 's', 't', 'd', 'e', 'v', 'e', 'l', 'o', 'p'}
	aaguidDevelopmentSandbox = [aaguidLen]byte{'a', 'p', 'p', 'a', 't', 't', 'e', 's', 't', 's', 'a', 'n', 'd', 'b', 'o', 'x'}
)

// aaguidMatches reports whether got is the aaguid of env.
func aaguidMatches(env core.Environment, got [aaguidLen]byte) bool {
	switch env {
	case core.EnvProduction:
		return got == aaguidProduction
	case core.EnvDevelopment:
		return got == aaguidDevelopment || got == aaguidDevelopmentSandbox
	}
	return false
}

// attestedData is the authenticator data of an attestation, parsed.
type attestedData struct {
	rpIDHash     [rpIDHashLen]byte
	counter      uint32
	aaguid       [aaguidLen]byte
	credentialID []byte
	key          coseKey
	extensions   []byte
}

// parseAttestedData splits the authenticator data of an attestation. Every
// offset is checked against the length before it is used.
func parseAttestedData(b []byte) (attestedData, error) {
	var d attestedData
	if len(b) < attestBase {
		return d, ErrAuthData
	}
	copy(d.rpIDHash[:], b[:rpIDHashLen])
	d.counter = binary.BigEndian.Uint32(b[rpIDHashLen+flagsLen : assertionBase])
	copy(d.aaguid[:], b[assertionBase:assertionBase+aaguidLen])
	credLen := int(binary.BigEndian.Uint16(b[assertionBase+aaguidLen : attestBase]))
	if credLen != keyIDLen || len(b)-attestBase < credLen {
		return attestedData{}, ErrAuthData
	}
	d.credentialID = b[attestBase : attestBase+credLen]
	key, rest, err := decodeCOSEKey(b[attestBase+credLen:])
	if err != nil {
		return attestedData{}, err
	}
	d.key = key
	d.extensions = rest
	return d, nil
}

// assertedData is the authenticator data of an assertion, parsed.
type assertedData struct {
	rpIDHash   [rpIDHashLen]byte
	counter    uint32
	extensions []byte
}

// parseAssertedData splits the authenticator data of an assertion: the first
// 37 bytes, optionally followed by the extensions map.
func parseAssertedData(b []byte) (assertedData, error) {
	var d assertedData
	if len(b) < assertionBase {
		return d, ErrAuthData
	}
	copy(d.rpIDHash[:], b[:rpIDHashLen])
	d.counter = binary.BigEndian.Uint32(b[rpIDHashLen+flagsLen : assertionBase])
	d.extensions = b[assertionBase:]
	return d, nil
}

// equal compares two byte strings in constant time.
func equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }
