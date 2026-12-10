package appattest

import (
	"crypto/x509/pkix"
	"testing"
)

// TestAnIOSAttestationWithTheMacOSKeyPolicyIsRejected: the extension exists on
// macOS only, so an attestation that carries it (with any value, critical or
// not) must not register as ios. Every other step of the object is valid.
func TestAnIOSAttestationWithTheMacOSKeyPolicyIsRejected(t *testing.T) {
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
			_, err := attest(a, a.attestation(t, s), h, prodApp())
			wantErr(t, err, ErrKeyPolicy)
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
