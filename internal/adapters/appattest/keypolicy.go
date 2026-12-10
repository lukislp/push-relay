package appattest

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
)

// oidKeyPolicy is the credential certificate extension that Apple adds only on
// macOS (OID 1.2.840.113635.100.8.6). It carries the key's access control policy,
// whose content states the security configuration of the Mac (system integrity
// protection and the security level).
var oidKeyPolicy = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 6}

// keyPolicy is the platform specific check of the credential certificate. It
// runs after the chain verified, so the extensions it reads are Apple's.
type keyPolicy func(leaf *x509.Certificate) error

// macOSKeyPolicy is the only value Apple accepts: "decode the DER-encoded ASN.1
// sequence, extract the single octet string that it contains" and compare it with
// this constant (base64 below). It encodes the key's access control list for a Mac
// with system integrity protection and the Full Security boot policy, and Apple
// states it does not change across macOS versions.
const macOSKeyPolicyBase64 = "MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB"

var macOSKeyPolicy = func() []byte {
	b, err := base64.StdEncoding.DecodeString(macOSKeyPolicyBase64)
	if err != nil {
		panic("appattest: the macOS key policy constant is not base64")
	}
	return b
}()

// keyPolicyExtension is the DER of the extension value: a SEQUENCE holding the
// policy as an OCTET STRING inside an explicit context tag 3.
type keyPolicyExtension struct {
	Policy []byte `asn1:"explicit,tag:3"`
}

// requireMacOSKeyPolicy is the policy of macOS: the extension is present exactly
// once, is a strictly DER encoded SEQUENCE { [3] { OCTET STRING } } with nothing
// after it, and the octet string is byte for byte Apple's constant. A Mac with
// system integrity protection off or a reduced security level produces another
// value and is refused, like a missing or malformed extension.
//
// The extension is not critical on Apple's certificates. A critical one would be
// refused earlier, with the chain, because the chain verification does not
// understand it; failing closed is the right outcome for that unexpected change.
func requireMacOSKeyPolicy(leaf *x509.Certificate) error {
	var value []byte
	found := false
	for _, e := range leaf.Extensions {
		if e.Id.Equal(oidKeyPolicy) {
			if found {
				return ErrKeyPolicy
			}
			found, value = true, e.Value
		}
	}
	if !found {
		return ErrKeyPolicy
	}
	var ext keyPolicyExtension
	rest, err := asn1.Unmarshal(value, &ext)
	if err != nil || len(rest) != 0 || !equal(ext.Policy, macOSKeyPolicy) {
		return ErrKeyPolicy
	}
	return nil
}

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
