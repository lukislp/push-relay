package appattest

import (
	"math"

	"github.com/fxamacker/cbor/v2"
)

// strictOptions are the decoder rules for everything this package decodes.
// App Attest objects use none of the features that are switched off here, so
// an input that needs them is not an App Attest object:
//   - no duplicate map keys: a duplicated key could show a different value to
//     this decoder than to another one;
//   - no indefinite lengths: the objects Apple produces have definite lengths
//     (the sample in Apple's validation guide does), and an unbounded item has
//     no place in a bounded parser;
//   - no tags;
//   - at most 4 levels of nesting (attestation object, statement, array: 3),
//     16 array elements and 16 map pairs, which are the decoder's minimum
//     settings;
//   - invalid UTF-8 in text is an error.
//
// Unknown members of the attestation and assertion objects are ignored: they
// are not covered by anything the verification trusts, so they cannot change
// the verdict.
func strictOptions() cbor.DecOptions {
	return cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   4,
		MaxArrayElements:  16,
		MaxMapPairs:       16,
		UTF8:              cbor.UTF8RejectInvalid,
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
		NaN:               cbor.NaNDecodeForbidden,
		Inf:               cbor.InfDecodeForbidden,
	}
}

var (
	// decoder decodes the attestation object, the assertion object and the
	// extensions map.
	decoder = mustDecMode(strictOptions())
	// keyDecoder decodes the COSE key: the same rules, and no member besides
	// the five a P-256 key has.
	keyDecoder = mustDecMode(func() cbor.DecOptions {
		o := strictOptions()
		o.ExtraReturnErrors = cbor.ExtraDecErrorUnknownField
		return o
	}())
)

func mustDecMode(o cbor.DecOptions) cbor.DecMode {
	dm, err := o.DecMode()
	if err != nil {
		panic("appattest: decoder options rejected: " + err.Error())
	}
	return dm
}

// attestationObject is the decoded attestation object (Apple: "To verify and
// decode the attestation object ..."). Missing members stay zero and are
// rejected by the caller.
type attestationObject struct {
	Fmt     string `cbor:"fmt"`
	AttStmt struct {
		X5C     [][]byte `cbor:"x5c"`
		Receipt []byte   `cbor:"receipt"`
	} `cbor:"attStmt"`
	AuthData []byte `cbor:"authData"`
}

// assertionObject is the decoded assertion object.
type assertionObject struct {
	Signature         []byte `cbor:"signature"`
	AuthenticatorData []byte `cbor:"authenticatorData"`
}

// decodeAttestation checks the size, then decodes and checks the shape.
func decodeAttestation(b []byte) (attestationObject, error) {
	var o attestationObject
	if len(b) > MaxAttestationBytes {
		return o, ErrTooLarge
	}
	if err := decoder.Unmarshal(b, &o); err != nil {
		return attestationObject{}, ErrMalformed
	}
	// Apple documents a credential certificate followed by the intermediate.
	// More than 4 certificates is not an App Attest chain.
	if len(o.AttStmt.X5C) < 1 || len(o.AttStmt.X5C) > 4 || len(o.AttStmt.Receipt) == 0 || len(o.AuthData) == 0 || o.Fmt == "" {
		return attestationObject{}, ErrMalformed
	}
	for _, c := range o.AttStmt.X5C {
		if len(c) == 0 {
			return attestationObject{}, ErrMalformed
		}
	}
	if o.Fmt != formatName {
		return attestationObject{}, ErrFormat
	}
	return o, nil
}

// decodeAssertion checks the size, then decodes and checks the shape.
func decodeAssertion(b []byte) (assertionObject, error) {
	var o assertionObject
	if len(b) > MaxAssertionBytes {
		return o, ErrTooLarge
	}
	if err := decoder.Unmarshal(b, &o); err != nil {
		return assertionObject{}, ErrMalformed
	}
	if len(o.Signature) == 0 || len(o.AuthenticatorData) == 0 {
		return assertionObject{}, ErrMalformed
	}
	return o, nil
}

// coseKey is the credential public key in the authenticator data (RFC 8152
// COSE_Key, 77 bytes for P-256 per Apple's field list).
type coseKey struct {
	Kty int64  `cbor:"1,keyasint"`
	Alg int64  `cbor:"3,keyasint"`
	Crv int64  `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

// COSE constants for an ES256 key on P-256.
const (
	coseKtyEC2   = 2
	coseAlgES256 = -7
	coseCrvP256  = 1
)

// decodeCOSEKey decodes the first CBOR item of b as the credential public key
// and returns it with the bytes that follow (the extensions).
func decodeCOSEKey(b []byte) (key coseKey, rest []byte, err error) {
	rest, err = keyDecoder.UnmarshalFirst(b, &key)
	if err != nil {
		return coseKey{}, nil, ErrAuthData
	}
	return key, rest, nil
}

// Extension names inside the authenticator data's extensions map.
const (
	extValidationCategory = "apple_validation_category_01"
	extBundleVersion      = "apple_bundle_version_01"
	maxBundleVersionLen   = 256
)

// checkExtensions decodes the extensions CBOR map that may follow the
// authenticator data and checks the shape of the two values Apple documents:
// apple_validation_category_01, a 32-bit unsigned value (the sample in
// Apple's validation guide carries it as a 4-byte string; an unsigned integer
// is accepted as well), and apple_bundle_version_01, a text string. Empty
// extensions are fine: Apple's attestations before the validation steps
// existed carry none. Which values are acceptable is not documented beyond
// the sample, so no value is enforced.
func checkExtensions(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	var ext map[string]cbor.RawMessage
	if err := decoder.Unmarshal(b, &ext); err != nil {
		return ErrExtensions
	}
	if raw, ok := ext[extValidationCategory]; ok {
		var v any
		if err := decoder.Unmarshal(raw, &v); err != nil {
			return ErrExtensions
		}
		switch n := v.(type) {
		case uint64:
			if n > math.MaxUint32 {
				return ErrExtensions
			}
		case []byte:
			if len(n) != 4 {
				return ErrExtensions
			}
		default:
			return ErrExtensions
		}
	}
	if raw, ok := ext[extBundleVersion]; ok {
		var s string
		if err := decoder.Unmarshal(raw, &s); err != nil || len(s) > maxBundleVersionLen {
			return ErrExtensions
		}
	}
	return nil
}
