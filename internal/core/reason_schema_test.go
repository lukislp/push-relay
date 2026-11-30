package core

import (
	"encoding/json"
	"sort"
	"testing"
)

// TestResultSchemaListsExactlyTheReasonsTheRelayCanWrite keeps contract/relay.v1/result.schema.json
// and the Go constants from drifting apart: a reason added to one and not the other fails here.
// The schema has two `rejected` branches: the reasons the edge worker shares with the relay (the
// edge's own test compares its list with the first branch) and the reasons only the register
// endpoint gives.
func TestResultSchemaListsExactlyTheReasonsTheRelayCanWrite(t *testing.T) {
	var schema struct {
		OneOf []struct {
			Properties struct {
				Reason struct {
					Enum []string `json:"enum"`
				} `json:"reason"`
			} `json:"properties"`
		} `json:"oneOf"`
	}
	if err := json.Unmarshal(readContract(t, "result.schema.json"), &schema); err != nil {
		t.Fatal(err)
	}
	var inSchema []string
	for _, alt := range schema.OneOf {
		inSchema = append(inSchema, alt.Properties.Reason.Enum...)
	}

	var want []string
	for _, r := range []Reason{
		ReasonTooLarge, ReasonMalformed, ReasonDuplicateKey, ReasonUnknownField, ReasonBadPublicKey, ReasonBadSignature,
		ReasonUnsupportedVersion, ReasonAppMismatch, ReasonTypeNotAllowed, ReasonUrgencyNotAllowed, ReasonBadID,
		ReasonBadDelivery, ReasonBadBody, ReasonBadState, ReasonEventNotAllowed, ReasonBadPlatform, ReasonBadEnvironment,
		ReasonBadToken, ReasonBadServerID, ReasonBadTicket, ReasonBadChallenge, ReasonChallengeExpired,
		ReasonBadAttestation, ReasonBadAssertion,
	} {
		want = append(want, string(r))
	}
	sort.Strings(want)
	sort.Strings(inSchema)
	if len(want) != len(inSchema) {
		t.Fatalf("the schema lists %d reasons, the code %d:\nschema: %v\ncode:   %v", len(inSchema), len(want), inSchema, want)
	}
	for i := range want {
		if want[i] != inSchema[i] {
			t.Fatalf("reason lists differ at %d: schema %q, code %q", i, inSchema[i], want[i])
		}
	}
}
