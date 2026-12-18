package appattest

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/lukislp/push-relay/internal/ports"
)

// TestAnIOSAttestationWithTheKeyPolicyExtensionIsAccepted: iPadOS attestations carry
// the extension too (observed on a real iPad, 2026-12-18), so the ios verifier does
// not interpret it, whatever its value. Every other step of the object is valid.
func TestAnIOSAttestationWithTheKeyPolicyExtensionIsAccepted(t *testing.T) {
	a := newAuthority(t)
	for name, value := range map[string][]byte{
		"well formed value": {0x30, 0x04, 0xa3, 0x02, 0x04, 0x00},
		"empty value":       {},
		"garbage value":     {0xff, 0x00, 0x01},
	} {
		t.Run(name, func(t *testing.T) {
			h := hashOf("key policy " + name)
			s := newAttestSpec(t, prodApp(), h)
			s.extraExts = []pkix.Extension{{Id: oidKeyPolicy, Value: value}}
			if _, err := attest(a, a.attestation(t, s), h, prodApp()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAnIOSAttestationWithoutTheMacOSKeyPolicyStillVerifies(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("no key policy")
	s := newAttestSpec(t, prodApp(), h)
	// Other Apple extensions on the leaf do not matter.
	s.extraExts = []pkix.Extension{
		{Id: oidAppleExtension(5), Value: []byte{0x04, 0x01, 0x00}},
		{Id: oidAppleExtension(7), Value: []byte{0x04, 0x01, 0x00}},
	}
	if _, err := attest(a, a.attestation(t, s), h, prodApp()); err != nil {
		t.Fatal(err)
	}
}

// keyPolicyExtension is how the tests build the extension value Apple produces.
type keyPolicyExtension struct {
	Policy []byte `asn1:"explicit,tag:3"`
}

// macosPolicyExt is the extension Apple puts on a Mac's credential certificate:
// SEQUENCE { [3] { OCTET STRING policy } }.
func macosPolicyExt(t testing.TB, policy []byte) pkix.Extension {
	t.Helper()
	b, err := derMarshal(keyPolicyExtension{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oidKeyPolicy, Value: b}
}

func attestMacOS(t *testing.T, a *authority, exts []pkix.Extension) error {
	t.Helper()
	h := hashOf("macos " + t.Name())
	s := newAttestSpec(t, prodApp(), h)
	s.extraExts = exts
	_, err := a.macosVerifier().VerifyAttestation(context.Background(), a.attestation(t, s), h, prodApp())
	return err
}

func TestTheMacOSConstantIsAppleOne(t *testing.T) {
	want, err := base64.StdEncoding.DecodeString("MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB")
	if err != nil || !bytes.Equal(macOSKeyPolicy, want) || len(macOSKeyPolicy) != 66 {
		t.Fatalf("the constant is %x", macOSKeyPolicy)
	}
	// The wire form seen on a real Mac: 30 46 a3 44 04 42 <66 bytes>.
	ext := macosPolicyExt(t, macOSKeyPolicy)
	if !bytes.HasPrefix(ext.Value, []byte{0x30, 0x46, 0xa3, 0x44, 0x04, 0x42}) || len(ext.Value) != 72 {
		t.Fatalf("the extension value is %x", ext.Value)
	}
}

func TestAMacOSAttestationWithAppleKeyPolicyVerifies(t *testing.T) {
	a := newAuthority(t)
	if err := attestMacOS(t, a, []pkix.Extension{macosPolicyExt(t, macOSKeyPolicy)}); err != nil {
		t.Fatal(err)
	}
}

// TestAMacOSAttestationIsRefusedUnlessTheKeyPolicyIsExactlyApples tries every way the
// extension can be absent, wrong or malformed. Each attestation is otherwise valid.
func TestAMacOSAttestationIsRefusedUnlessTheKeyPolicyIsExactlyApples(t *testing.T) {
	flipped := bytes.Clone(macOSKeyPolicy)
	flipped[len(flipped)-1] ^= 1
	good := macosPolicyExt(t, macOSKeyPolicy).Value
	// DER builders without hand-written lengths.
	tlv := func(class, tag int, compound bool, content []byte) []byte {
		b, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: content})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	seq := func(content ...[]byte) []byte {
		return tlv(asn1.ClassUniversal, asn1.TagSequence, true, bytes.Join(content, nil))
	}
	ctx := func(tag int, content ...[]byte) []byte {
		return tlv(asn1.ClassContextSpecific, tag, true, bytes.Join(content, nil))
	}
	octets := func(b []byte) []byte { return tlv(asn1.ClassUniversal, asn1.TagOctetString, false, b) }
	octet := octets(macOSKeyPolicy)

	ext := func(v []byte) []pkix.Extension { return []pkix.Extension{{Id: oidKeyPolicy, Value: v}} }

	for name, exts := range map[string][]pkix.Extension{
		"missing":                  nil,
		"other apple extensions":   {{Id: oidAppleExtension(5), Value: []byte{0x04, 0x00}}, {Id: oidAppleExtension(7), Value: []byte{0x04, 0x00}}},
		"one bit different":        {macosPolicyExt(t, flipped)},
		"one byte shorter":         {macosPolicyExt(t, macOSKeyPolicy[:len(macOSKeyPolicy)-1])},
		"one byte longer":          {macosPolicyExt(t, append(bytes.Clone(macOSKeyPolicy), 0))},
		"empty policy":             {macosPolicyExt(t, nil)},
		"empty value":              ext(nil),
		"garbage value":            ext([]byte{0xff, 0x00, 0x01}),
		"wrong context tag":        ext(seq(ctx(2, octet))),
		"no context tag":           ext(seq(octet)),
		"trailing byte":            ext(append(bytes.Clone(good), 0x00)),
		"two octet strings":        ext(seq(ctx(3, octet, octet))),
		"a text form of the value": ext(seq(ctx(3, octets([]byte(macOSKeyPolicyBase64))))),
		// BER, not DER: the length of the sequence in the long form.
		"non-minimal length": ext(append([]byte{0x30, 0x81, 0x46}, good[2:]...)),
		// An extension twice, both Apple's: the certificate is ambiguous.
		"duplicate": {macosPolicyExt(t, macOSKeyPolicy), macosPolicyExt(t, macOSKeyPolicy)},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAuthority(t)
			err := attestMacOS(t, a, exts)
			if err == nil {
				t.Fatal("the attestation verified")
			}
			if !errors.Is(err, ports.ErrProofInvalid) {
				t.Fatalf("error %v is not a proof verdict", err)
			}
			// All but the duplicate reach the policy; Go may refuse a duplicate while
			// parsing the certificate, which is a verdict as well.
			if name != "duplicate" {
				wantErr(t, err, ErrKeyPolicy)
			}
		})
	}
}

func TestTheIOSVerifierAcceptsAttestationsThatTheMacOSVerifierAccepts(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("both")
	s := newAttestSpec(t, prodApp(), h)
	s.extraExts = []pkix.Extension{macosPolicyExt(t, macOSKeyPolicy)}
	raw := a.attestation(t, s)
	if _, err := a.macosVerifier().VerifyAttestation(context.Background(), raw, h, prodApp()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.verifier().VerifyAttestation(context.Background(), raw, h, prodApp()); err != nil {
		t.Fatal(err)
	}
}

func TestTheVerifiersReportReady(t *testing.T) {
	for name, v := range map[string]*Verifier{"ios": New(nil), "macos": NewMacOS(nil)} {
		if err := v.Ready(context.Background()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (&Verifier{clock: testClock{testNow}, roots: appleRoots()}).Ready(context.Background()); err == nil {
		t.Error("a verifier without a key policy is ready")
	}
}
