package appattest

import (
	"bytes"
	"testing"
)

// The strict decoding rules (cbor.go). Each defect is paired with a control
// that has no defect and gets past the decoder, so the rejection is known to
// come from the defect and nothing else.

// minimalAttestation is a well-formed object whose members are junk beyond the
// decoder: it fails at the certificate step, never in the decoder.
func minimalAttestation(extra ...[]byte) []byte {
	pairs := [][]byte{
		kv(tstr("fmt"), tstr(formatName)),
		kv(tstr("attStmt"), mapOf(
			kv(tstr("x5c"), arrayOf(bstr([]byte{1}))),
			kv(tstr("receipt"), bstr([]byte{1})),
		)),
		kv(tstr("authData"), bstr([]byte{1})),
	}
	return mapOf(append(pairs, extra...)...)
}

func TestStrictDecodingOfTheAttestationObject(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("strict")
	run := func(raw []byte) error {
		_, err := attest(a, raw, h, prodApp())
		return err
	}

	// The control passes the decoder and stops at the certificate.
	wantErr(t, run(minimalAttestation()), ErrCertChain)
	// Unknown members are ignored, even with nesting up to the limit.
	wantErr(t, run(minimalAttestation(kv(tstr("future"), arrayOf(arrayOf(uintv(1)))))), ErrCertChain)

	deep := uintv(1)
	for range 5 {
		deep = arrayOf(deep)
	}
	longMap := make([][]byte, 0, 20)
	for i := range 20 {
		longMap = append(longMap, kv(uintv(i), uintv(i)))
	}
	longArray := make([][]byte, 17)
	for i := range longArray {
		longArray[i] = bstr([]byte{1})
	}
	sound := minimalAttestation()

	for name, tc := range map[string][]byte{
		"a duplicate map key": mapOf(
			kv(tstr("fmt"), tstr(formatName)),
			kv(tstr("fmt"), tstr(formatName)),
			kv(tstr("attStmt"), mapOf(kv(tstr("x5c"), arrayOf(bstr([]byte{1}))), kv(tstr("receipt"), bstr([]byte{1})))),
			kv(tstr("authData"), bstr([]byte{1})),
		),
		"a duplicate key in the statement": mapOf(
			kv(tstr("fmt"), tstr(formatName)),
			kv(tstr("attStmt"), mapOf(
				kv(tstr("x5c"), arrayOf(bstr([]byte{1}))),
				kv(tstr("x5c"), arrayOf(bstr([]byte{1}))),
				kv(tstr("receipt"), bstr([]byte{1})))),
			kv(tstr("authData"), bstr([]byte{1})),
		),
		"an indefinite-length map": append(append([]byte{0xbf}, sound[1:]...), 0xff),
		"an indefinite-length byte string": mapOf(
			kv(tstr("fmt"), tstr(formatName)),
			kv(tstr("attStmt"), mapOf(kv(tstr("x5c"), arrayOf(bstr([]byte{1}))), kv(tstr("receipt"), bstr([]byte{1})))),
			kv(tstr("authData"), []byte{0x5f, 0x41, 0x01, 0xff}),
		),
		"a tag around the object": append([]byte{0xc1}, sound...),
		"a tag around a member": mapOf(
			kv(tstr("fmt"), tstr(formatName)),
			kv(tstr("attStmt"), mapOf(kv(tstr("x5c"), arrayOf(bstr([]byte{1}))), kv(tstr("receipt"), bstr([]byte{1})))),
			kv(tstr("authData"), append([]byte{0xc2}, bstr([]byte{1})...)),
		),
		"trailing bytes":              append(append([]byte{}, sound...), 0x00),
		"a second object":             append(append([]byte{}, sound...), sound...),
		"nesting beyond four levels":  minimalAttestation(kv(tstr("future"), deep)),
		"more than 16 map pairs":      minimalAttestation(longMap...),
		"more than 16 array elements": mapOf(kv(tstr("fmt"), tstr(formatName)), kv(tstr("attStmt"), mapOf(kv(tstr("x5c"), arrayOf(longArray...)), kv(tstr("receipt"), bstr([]byte{1})))), kv(tstr("authData"), bstr([]byte{1}))),
		"invalid UTF-8 in the format": mapOf(kv(tstr("fmt"), append([]byte{0x63}, 0xff, 0xfe, 0xfd)), kv(tstr("attStmt"), mapOf(kv(tstr("x5c"), arrayOf(bstr([]byte{1}))), kv(tstr("receipt"), bstr([]byte{1})))), kv(tstr("authData"), bstr([]byte{1}))),
		"authData as text":            mapOf(kv(tstr("fmt"), tstr(formatName)), kv(tstr("attStmt"), mapOf(kv(tstr("x5c"), arrayOf(bstr([]byte{1}))), kv(tstr("receipt"), bstr([]byte{1})))), kv(tstr("authData"), tstr("x"))),
		"x5c as a byte string":        mapOf(kv(tstr("fmt"), tstr(formatName)), kv(tstr("attStmt"), mapOf(kv(tstr("x5c"), bstr([]byte{1})), kv(tstr("receipt"), bstr([]byte{1})))), kv(tstr("authData"), bstr([]byte{1}))),
		"an array instead of a map":   arrayOf(tstr(formatName)),
		"a bare integer":              uintv(1),
		"a truncated object":          sound[:len(sound)-1],
		"an empty map":                mapOf(),
		"keys in other case":          mapOf(kv(tstr("FMT"), tstr(formatName)), kv(tstr("attStmt"), mapOf(kv(tstr("x5c"), arrayOf(bstr([]byte{1}))), kv(tstr("receipt"), bstr([]byte{1})))), kv(tstr("authData"), bstr([]byte{1}))),
	} {
		t.Run(name, func(t *testing.T) {
			wantErr(t, run(tc), ErrMalformed)
		})
	}
}

func TestStrictDecodingOfTheAssertionObject(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("strict")
	pub := publicBytes(t, mustKey(t))
	sound := mapOf(kv(tstr("signature"), bstr([]byte{1})), kv(tstr("authenticatorData"), bstr(bytes.Repeat([]byte{1}, 37))))
	run := func(raw []byte) error { return assertWith(a, raw, h, pub, prodApp()) }

	wantErr(t, run(sound), ErrSignature) // the control passes the decoder
	for name, tc := range map[string][]byte{
		"a duplicate map key": mapOf(
			kv(tstr("signature"), bstr([]byte{1})),
			kv(tstr("signature"), bstr([]byte{2})),
			kv(tstr("authenticatorData"), bstr(bytes.Repeat([]byte{1}, 37))),
		),
		"an indefinite-length map": append(append([]byte{0xbf}, sound[1:]...), 0xff),
		"a tag around the object":  append([]byte{0xc1}, sound...),
		"trailing bytes":           append(append([]byte{}, sound...), 0x00),
		"signature as text":        mapOf(kv(tstr("signature"), tstr("x")), kv(tstr("authenticatorData"), bstr(bytes.Repeat([]byte{1}, 37)))),
		"a truncated object":       sound[:len(sound)-1],
	} {
		t.Run(name, func(t *testing.T) {
			wantErr(t, run(tc), ErrMalformed)
		})
	}
}

func TestStrictDecodingOfTheCredentialKey(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("cosekey")
	key := mustKey(t)
	keyStart := attestBase + keyIDLen
	pb := publicBytes(t, key)
	cose := func(pairs ...[]byte) []byte {
		return mapOf(pairs...)
	}
	base := func(extra ...[]byte) []byte {
		pairs := [][]byte{
			kv(uintv(1), uintv(2)),
			kv(uintv(3), []byte{0x26}),
			kv([]byte{0x20}, uintv(1)),
			kv([]byte{0x21}, bstr(pb[1:33])),
			kv([]byte{0x22}, bstr(pb[33:])),
		}
		return cose(append(pairs, extra...)...)
	}
	withKey := func(k []byte) func([]byte) []byte {
		return func(b []byte) []byte { return append(append([]byte{}, b[:keyStart]...), k...) }
	}

	t.Run("the hand-built key is the same as the generated one", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.key = key
		s.extensions = []byte{}
		s.editAuthData = withKey(base())
		if _, err := attest(a, a.attestation(t, s), h, prodApp()); err != nil {
			t.Fatal(err)
		}
	})
	for name, k := range map[string][]byte{
		"an extra member":          base(kv(uintv(9), uintv(9))),
		"a duplicate member":       cose(kv(uintv(1), uintv(2)), kv(uintv(1), uintv(2)), kv(uintv(3), []byte{0x26}), kv([]byte{0x20}, uintv(1)), kv([]byte{0x21}, bstr(pb[1:33])), kv([]byte{0x22}, bstr(pb[33:]))),
		"an indefinite-length key": append(append([]byte{0xbf}, base()[1:]...), 0xff),
		"a tagged key":             append([]byte{0xc1}, base()...),
		"no members":               cose(),
		"a key that is no map":     uintv(1),
	} {
		t.Run(name, func(t *testing.T) {
			s := newAttestSpec(t, prodApp(), h)
			s.key = key
			s.extensions = []byte{}
			s.editAuthData = withKey(k)
			_, err := attest(a, a.attestation(t, s), h, prodApp())
			if name == "no members" {
				wantErr(t, err, ErrPublicKey)
				return
			}
			wantErr(t, err, ErrAuthData)
		})
	}
}
