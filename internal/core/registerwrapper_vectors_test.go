package core

// The register wrapper against contract/relay.v1/vectors/register_request.json,
// and its fuzz target. `go test` runs the vectors as the seed corpus; to fuzz for real:
//
//	go test ./internal/core -run '^$' -fuzz '^FuzzParseRegisterRequest$' -fuzztime 60s

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"
)

type registerVectorCase struct {
	Name       string `json:"name"`
	Body       string `json:"body"`
	Valid      bool   `json:"valid"`
	Renewal    *bool  `json:"renewal"`
	Challenge  string `json:"challenge"`
	RequestB64 string `json:"request_b64"`
	ProofB64   string `json:"proof_b64"`
	HashHex    string `json:"attestation_hash_hex"`
	Result     any    `json:"result"`
}

func loadRegisterVectors(t testing.TB) []registerVectorCase {
	t.Helper()
	var doc struct {
		Parse []registerVectorCase `json:"parse"`
	}
	if err := json.Unmarshal(readContract(t, "vectors/register_request.json"), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Parse) == 0 {
		t.Fatal("no cases")
	}
	return doc.Parse
}

func TestVectorsRegisterRequest(t *testing.T) {
	for _, c := range loadRegisterVectors(t) {
		t.Run(c.Name, func(t *testing.T) {
			got, err := ParseRegisterRequest([]byte(c.Body))
			if !c.Valid {
				if got := failureJSON(t, err); !reflect.DeepEqual(got, c.Result) {
					t.Fatalf("got %v, want result %v", got, c.Result)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			wantRequest, _ := decodeB64(c.RequestB64, 1<<20)
			wantProof, _ := decodeB64(c.ProofB64, 1<<20)
			proof := got.Attestation
			if *c.Renewal {
				proof = got.Assertion
			}
			if got.Challenge != c.Challenge || !bytes.Equal(got.Request, wantRequest) || !bytes.Equal(proof, wantProof) || got.IsRenewal() != *c.Renewal {
				t.Fatalf("parsed %s, want the vector's values", got)
			}
			sum := AttestationHash(got.Challenge, got.Request)
			if hex.EncodeToString(sum[:]) != c.HashHex {
				t.Fatalf("attestation hash %x, want %s", sum, c.HashHex)
			}
		})
	}
}

func FuzzParseRegisterRequest(f *testing.F) {
	for _, c := range loadRegisterVectors(f) {
		f.Add([]byte(c.Body))
	}
	f.Add([]byte(`{"challenge":"c","request":"AA","attestation":"AA","assertion":"AA"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := ParseRegisterRequest(body)
		if err != nil {
			if failureOf(err) == nil || failureOf(err).Result.Code != ResultRejected {
				t.Fatalf("error %v is not a rejected failure", err)
			}
			return
		}
		// An accepted wrapper has exactly one proof, bounded parts and a stable reading.
		if (got.Attestation == nil) == (got.Assertion == nil) || len(got.Request) == 0 || len(got.Request) > MaxRegistrationBytes {
			t.Fatalf("accepted a wrapper with an inconsistent shape: %s", got)
		}
		again, err := ParseRegisterRequest(body)
		if err != nil || again.Challenge != got.Challenge || !bytes.Equal(again.Request, got.Request) {
			t.Fatal("a second reading differs from the first")
		}
	})
}
