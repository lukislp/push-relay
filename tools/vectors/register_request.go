package main

// Vectors of the register wrapper, the body of POST /v1/register (README, section 4.1):
//
//	{"challenge":"c1.…","request":"<b64 of the exact registration bytes>","attestation":"<b64>"}
//	{"challenge":"c1.…","request":"<b64>","assertion":"<b64>"}
//
// Like every generator in this package it does not import the relay's core.

import (
	"bytes"
	"strings"
)

const (
	maxRegisterBytes    = 16384
	maxRegistrationSize = 4096
	maxAttestationSize  = 8192
	maxAssertionSize    = 2048
)

func genRegisterRequest() any {
	type parseCase struct {
		Name         string         `json:"name"`
		Description  string         `json:"description"`
		Body         string         `json:"body"`
		Valid        bool           `json:"valid"`
		Renewal      *bool          `json:"renewal,omitempty"`
		Challenge    string         `json:"challenge,omitempty"`
		RequestB64   string         `json:"request_b64,omitempty"`
		ProofB64     string         `json:"proof_b64,omitempty"`
		HashHex      string         `json:"attestation_hash_hex,omitempty"`
		Result       map[string]any `json:"result,omitempty"`
		RequestBytes string         `json:"request_text,omitempty"`
	}
	challenge := refChallenge("k1", challengeKeys["k1"], derive("challenge nonce 1")[:16], t0+300)
	registration := compact(map[string]any{"app": appID, "platform": "ios", "env": "production", "token": deviceToken,
		"types": []string{"alert", "background"}, "server_id": serverIDOfA})
	// A renewal carries the previous ticket (the same one registration.json uses) in the registration.
	renewalRegistration := compact(map[string]any{"app": appID, "platform": "ios", "env": "production", "token": deviceToken,
		"types": []string{"alert", "background"}, "server_id": serverIDOfA,
		"ticket": defaultTicket().seal(ticketKeys, "k1", "reg_renewal")})
	attestation := derive("attestation object")
	assertion := derive("assertion object")

	// build writes a wrapper by hand so that member order and spelling are exactly what the vector says.
	build := func(members ...string) string { return "{" + strings.Join(members, ",") + "}" }
	str := func(name, value string) string { return `"` + name + `":"` + value + `"` }
	ch := str("challenge", challenge)
	req := func(raw string) string { return str("request", b64e([]byte(raw))) }
	att := str("attestation", b64e(attestation))
	asr := str("assertion", b64e(assertion))

	ok := func(name, desc, body, request, proof string, renewal bool) parseCase {
		return parseCase{Name: name, Description: desc, Body: body, Valid: true, Renewal: boolp(renewal), Challenge: challenge,
			RequestB64: b64e([]byte(request)), ProofB64: proof, HashHex: hashHex(challenge, request), RequestBytes: request}
	}
	bad := func(name, desc, body, reason string) parseCase {
		return parseCase{Name: name, Description: desc, Body: body, Result: rejected(reason)}
	}
	spaced := strings.Replace(registration, ",", " ,\r\n  ", 1)
	huge := func(n int) string { return b64e(bytes.Repeat([]byte{'x'}, n)) }

	cases := []parseCase{
		ok("first_registration", "An attestation, no assertion.", build(ch, req(registration), att), registration, b64e(attestation), false),
		ok("renewal", "An assertion, no attestation; the registration carries the previous ticket.", build(ch, req(renewalRegistration), asr), renewalRegistration, b64e(assertion), true),
		ok("member_order_does_not_matter", "The members in another order.", build(att, req(registration), ch), registration, b64e(attestation), false),
		ok("request_bytes_are_kept_exactly", "Whitespace and a CR LF inside the registration are part of the bytes the proof covers: the hash is over the decoded request, never over a re-serialisation.",
			build(ch, req(spaced), att), spaced, b64e(attestation), false),
		bad("not_json", "Not JSON.", "nope", "malformed"),
		bad("not_an_object", "A JSON array.", "[]", "malformed"),
		bad("trailing_data", "A second value after the object.", build(ch, req(registration), att)+" {}", "malformed"),
		bad("duplicate_member", "request twice.", build(ch, req(registration), req(registration), att), "duplicate_key"),
		bad("unknown_member", "A member the contract does not define.", build(ch, req(registration), att, `"extra":1`), "unknown_field"),
		bad("member_name_case", "Member names match exactly: 'Challenge' is unknown.", build(`"Challenge":"`+challenge+`"`, req(registration), att), "unknown_field"),
		bad("null_member", "null is never accepted as 'absent'.", build(ch, `"request":null`, att), "malformed"),
		bad("challenge_missing", "No challenge.", build(req(registration), att), "malformed"),
		bad("challenge_not_a_string", "A number.", build(`"challenge":1`, req(registration), att), "malformed"),
		bad("request_missing", "No request.", build(ch, att), "malformed"),
		bad("request_standard_alphabet", "The standard base64 alphabet, which the contract forbids.", build(ch, str("request", "ab+/"), att), "malformed"),
		bad("request_padded", "base64 padding characters.", build(ch, str("request", b64e([]byte(registration))+"=="), att), "malformed"),
		bad("request_line_feed_inside", "A line feed inside the base64 text, which some decoders skip silently.", build(ch, str("request", `AAAA\nAAAA`), att), "malformed"),
		bad("request_trailing_bits", "Non-zero unused bits in the last character: a second spelling of the same bytes.", build(ch, str("request", "AB"), att), "malformed"),
		bad("request_empty", "An empty request.", build(ch, str("request", ""), att), "malformed"),
		bad("request_too_large", "4097 decoded bytes.", build(ch, str("request", huge(maxRegistrationSize+1)), att), "too_large"),
		bad("attestation_too_large", "8193 decoded bytes.", build(ch, req(registration), str("attestation", huge(maxAttestationSize+1))), "too_large"),
		bad("assertion_too_large", "2049 decoded bytes.", build(ch, req(registration), str("assertion", huge(maxAssertionSize+1))), "too_large"),
		bad("proof_missing", "Neither an attestation nor an assertion.", build(ch, req(registration)), "malformed"),
		bad("both_proofs", "An attestation and an assertion.", build(ch, req(registration), att, asr), "malformed"),
		bad("wrapper_too_large", "16385 bytes, one over the limit; refused before anything is parsed.", build(ch, req(registration), att)+strings.Repeat(" ", maxRegisterBytes+1-len(build(ch, req(registration), att))), "too_large"),
	}
	return struct {
		Warning     string      `json:"warning"`
		Description string      `json:"description"`
		Parse       []parseCase `json:"parse"`
	}{
		warning,
		"The body of POST /v1/register (README, section 4.1). 'valid' cases give the decoded request bytes as request_b64 (and request_text), the proof as proof_b64, whether it is a renewal, and the " +
			"attestation hash SHA-256(challenge || 0x0A || decoded request bytes) in hex. Refused cases give the result the relay writes. The limits are 16384 bytes for the wrapper and 4096, 8192 and 2048 decoded bytes for request, attestation and assertion.",
		cases,
	}
}
