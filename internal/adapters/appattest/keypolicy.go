package appattest

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
)

// oidKeyPolicy is the credential certificate extension that Apple adds on macOS
// (and iPadOS carries it too; OID 1.2.840.113635.100.8.6). It carries the key's access control policy,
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

// single parses b as exactly one DER element of the given class, tag and form, with nothing
// after it, and returns its content. Go's decoder does not check that an explicitly tagged
// element is all there is inside its tag, so every layer is taken apart on its own here.
func single(b []byte, class, tag int, compound bool) ([]byte, bool) {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(b, &v)
	if err != nil || len(rest) != 0 || v.Class != class || v.Tag != tag || v.IsCompound != compound {
		return nil, false
	}
	return v.Bytes, true
}

// macOSKeyPolicyOf extracts the policy from the extension value: SEQUENCE { [3] EXPLICIT { OCTET STRING } },
// each layer holding exactly one element.
func macOSKeyPolicyOf(value []byte) ([]byte, bool) {
	inner, ok := single(value, asn1.ClassUniversal, asn1.TagSequence, true)
	if !ok {
		return nil, false
	}
	inner, ok = single(inner, asn1.ClassContextSpecific, 3, true)
	if !ok {
		return nil, false
	}
	return single(inner, asn1.ClassUniversal, asn1.TagOctetString, false)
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
	policy, ok := macOSKeyPolicyOf(value)
	if !ok || !equal(policy, macOSKeyPolicy) {
		return ErrKeyPolicy
	}
	return nil
}

// ignoreKeyPolicy is the policy of iOS: the extension is not interpreted. A real
// iPad attestation (iPadOS, observed 2026-12-18) carries it as well, so its presence
// says nothing about the platform, and refusing it made every fresh iPad
// registration fail with bad_attestation. Accepted remaining risk: a Mac with
// system integrity protection switched off could register as platform ios; it then
// only receives pushes for its own registration (ADR 0003).
func ignoreKeyPolicy(*x509.Certificate) error { return nil }
