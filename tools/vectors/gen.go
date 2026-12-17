package main

// Generator of the relay.v1 test vectors. Every input is derived from fixed
// labels, so the output is byte-for-byte reproducible; the test in this package
// fails when the checked-in files differ from what this code produces.
//
// Every key in the output is TEST ONLY: it is derived from a public label and
// protects nothing.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
)

const (
	// t0 is "now" in most vectors, as in the example envelope of ADR 0001.
	t0 int64 = 1795467000
	// testHost is the host name signed in the vectors.
	testHost       = "push.example.test"
	exampleProfile = "example-profile.json"
	restricted     = "vectors/profiles/restricted-profile.json"
	macosProfile   = "vectors/profiles/macos-profile.json"
	appID          = "example-app"
	day            = int64(86400)
)

// Warning is written at the top of every vector file.
const warning = "TEST ONLY. Every key, seed, token and nonce in this file is derived from a public label and protects nothing. Produced by tools/vectors; do not edit by hand."

// Fixed test material.
var (
	serverA = ed25519.NewKeyFromSeed(derive("server A seed"))
	serverB = ed25519.NewKeyFromSeed(derive("server B seed"))

	ticketKeys    = map[string][]byte{"k0": derive("ticket key k0"), "k1": derive("ticket key k1")}
	foreignKeys   = map[string][]byte{"k0": derive("foreign ticket key k0"), "k1": derive("foreign ticket key k1")}
	challengeKeys = map[string][]byte{"k0": derive("challenge key k0"), "k1": derive("challenge key k1")}
	refKeys       = map[string][]byte{"k0": derive("device_ref key k0"), "k1": derive("device_ref key k1")}
	contentKey    = derive("content key")

	deviceToken = hex.EncodeToString(derive("device token 1"))
	laToken     = hex.EncodeToString(derive("live activity token 1"))
	attestedKey = append([]byte{0x04}, append(derive("attested x"), derive("attested y")...)...)
	envelopeID  = b64e(derive("envelope id")[:16])
	pubA        = serverA.Public().(ed25519.PublicKey)
	pubB        = serverB.Public().(ed25519.PublicKey)
	serverIDOfA = serverID(pubA)
	serverIDOfB = serverID(pubB)
)

func serverID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return b64e(sum[:])
}

func signedMessage(host string, body []byte) []byte {
	return append([]byte("relay.v1\n"+host+"\n"), body...)
}

// marshal writes v as indented JSON with a trailing newline and no HTML escaping.
func marshal(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// compact marshals v as compact JSON without HTML escaping or trailing newline.
func compact(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func result(code string, extra ...any) map[string]any {
	m := map[string]any{"result": code}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i].(string)] = extra[i+1]
	}
	return m
}

func rejected(reason string) map[string]any { return result("rejected", "reason", reason) }

// generate returns every vector file by its path below the vectors directory.
func generate() map[string][]byte {
	return map[string][]byte{
		"keys.json":             marshal(genKeys()),
		"signature.json":        marshal(genSignature()),
		"challenge.json":        marshal(genChallenge()),
		"ticket.json":           marshal(genTicket()),
		"device_ref.json":       marshal(genDeviceRef()),
		"registration.json":     marshal(genRegistration()),
		"register_request.json": marshal(genRegisterRequest()),
		"envelope.json":         marshal(genEnvelope()),
		"content.json":          marshal(genContent()),
	}
}

// ---- keys -------------------------------------------------------------

type ringDoc struct {
	Current string            `json:"current"`
	KeysHex map[string]string `json:"keys_hex"`
}

func ring(keys map[string][]byte) ringDoc {
	m := map[string]string{}
	for kid, k := range keys {
		m[kid] = hex.EncodeToString(k)
	}
	return ringDoc{Current: "k1", KeysHex: m}
}

func genKeys() any {
	type serverDoc struct {
		SeedHex   string `json:"seed_hex"`
		PublicB64 string `json:"public_b64"`
		ServerID  string `json:"server_id"`
	}
	return struct {
		Warning    string             `json:"warning"`
		Derivation string             `json:"derivation"`
		Host       string             `json:"host"`
		T0         int64              `json:"t0"`
		ServerA    serverDoc          `json:"server_a"`
		ServerB    serverDoc          `json:"server_b"`
		Rings      map[string]ringDoc `json:"rings"`
		ContentKey string             `json:"content_key_hex"`
	}{
		Warning: warning,
		Derivation: "Every 32-byte value is SHA-256('relay.v1 TEST ONLY ' || label). The Ed25519 seeds are derived from the labels " +
			"'server A seed' and 'server B seed'. A server id is b64(SHA-256(public key)).",
		Host:    testHost,
		T0:      t0,
		ServerA: serverDoc{hex.EncodeToString(derive("server A seed")), b64e(pubA), serverIDOfA},
		ServerB: serverDoc{hex.EncodeToString(derive("server B seed")), b64e(pubB), serverIDOfB},
		Rings: map[string]ringDoc{
			"ticket":         ring(ticketKeys),
			"foreign_ticket": ring(foreignKeys),
			"challenge":      ring(challengeKeys),
			"device_ref":     ring(refKeys),
		},
		ContentKey: hex.EncodeToString(contentKey),
	}
}

// ---- signature --------------------------------------------------------

type sigCase struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Host        string         `json:"host"`
	Body        string         `json:"body,omitempty"`
	BodyB64     string         `json:"body_b64,omitempty"`
	Signature   string         `json:"signature"`
	Valid       bool           `json:"valid"`
	ServerID    string         `json:"server_id,omitempty"`
	Result      map[string]any `json:"result,omitempty"`
}

// ed25519 group order L.
var groupOrder, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

func malleate(sig []byte) []byte {
	// S is the little-endian second half; S + L is a second encoding of the same scalar.
	s := new(big.Int).SetBytes(reverse(sig[32:]))
	s.Add(s, groupOrder)
	out := append([]byte(nil), sig[:32]...)
	sb := s.Bytes()
	le := make([]byte, 32)
	copy(le, reverse(sb))
	return append(out, le...)
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

func genSignature() any {
	body := compact(map[string]any{"pub": b64e(pubA), "v": 1})
	sig := ed25519.Sign(serverA, signedMessage(testHost, []byte(body)))
	good := func(name, desc string, c sigCase) sigCase {
		c.Name, c.Description = name, desc
		if c.Host == "" {
			c.Host = testHost
		}
		return c
	}
	bad := func(reason string) map[string]any { return rejected(reason) }
	flip := func(s string) string { // change one character of the body, keeping valid JSON
		return strings.Replace(s, `"v":1`, `"v":2`, 1)
	}
	otherSig := ed25519.Sign(serverB, signedMessage(testHost, []byte(body)))
	padded := body + strings.Repeat(" ", 8193-len(body))
	cases := []sigCase{
		good("valid", "A correct signature by the key named in pub.", sigCase{Body: body, Signature: b64e(sig), Valid: true, ServerID: serverIDOfA}),
		good("tampered_body", "The body changed after signing.", sigCase{Body: flip(body), Signature: b64e(sig), Result: bad("bad_signature")}),
		good("tampered_host", "The host in the request differs from the host that was signed.", sigCase{Host: "other.example.test", Body: body, Signature: b64e(sig), Result: bad("bad_signature")}),
		good("signature_by_another_key", "Signed by server B, but pub names server A.", sigCase{Body: body, Signature: b64e(otherSig), Result: bad("bad_signature")}),
		good("malleated_s", "The scalar S replaced by S+L, a second encoding of the same signature. Must be rejected: RFC 8032 requires S < L.", sigCase{Body: body, Signature: b64e(malleate(sig)), Result: bad("bad_signature")}),
		good("signature_empty", "Empty Relay-Signature header.", sigCase{Body: body, Signature: "", Result: bad("bad_signature")}),
		good("signature_too_short", "Signature of 63 bytes.", sigCase{Body: body, Signature: b64e(sig[:63]), Result: bad("bad_signature")}),
		good("signature_with_padding", "The signature with base64 padding characters, which the contract forbids.", sigCase{Body: body, Signature: b64e(sig) + "==", Result: bad("bad_signature")}),
		good("signature_with_newline", "The signature with an embedded line feed, which some base64 decoders skip silently.", sigCase{Body: body, Signature: b64e(sig)[:40] + "\n" + b64e(sig)[40:], Result: bad("bad_signature")}),
		good("signature_standard_alphabet", "86 characters of '+', which belong to the standard base64 alphabet, not to base64url.", sigCase{Body: body, Signature: strings.Repeat("+", 86), Result: bad("bad_signature")}),
		good("host_default_port_signed", "The server signed the host with the default port of https ("+testHost+":443) although the URL names no port. The signed host is the authority as written in the URL, lower case, WITHOUT the port when it is the default one of the scheme; the relay verifies against "+testHost+" and the signature does not verify.", sigCase{Body: body, Signature: b64e(ed25519.Sign(serverA, signedMessage(testHost+":443", []byte(body)))), Result: bad("bad_signature")}),
		good("host_upper_case_signed", "The server signed the host in upper case. The signed host is lower case, as the URL is normalised; the signature does not verify.", sigCase{Body: body, Signature: b64e(ed25519.Sign(serverA, signedMessage(strings.ToUpper(testHost), []byte(body)))), Result: bad("bad_signature")}),
		good("host_with_newline", "A host that contains the delimiter of the signed message.", sigCase{Host: "push.example.test\nx", Body: body, Signature: b64e(sig), Result: bad("bad_signature")}),
		good("pub_missing", "No pub member.", sigCase{Body: `{"v":1}`, Signature: b64e(sig), Result: bad("bad_public_key")}),
		good("pub_wrong_length", "pub is 31 bytes.", sigCase{Body: compact(map[string]any{"pub": b64e(pubA[:31])}), Signature: b64e(sig), Result: bad("bad_public_key")}),
		good("pub_not_a_string", "pub is a number.", sigCase{Body: `{"pub":1}`, Signature: b64e(sig), Result: bad("bad_public_key")}),
		good("duplicate_pub", "pub appears twice; the two readings (first wins, last wins) would name different keys.", sigCase{Body: `{"pub":"` + b64e(pubB) + `","pub":"` + b64e(pubA) + `","v":1}`, Signature: b64e(sig), Result: bad("duplicate_key")}),
		good("not_json", "The body is not JSON.", sigCase{Body: "not json", Signature: b64e(sig), Result: bad("malformed")}),
		good("not_an_object", "The body is a JSON array.", sigCase{Body: "[]", Signature: b64e(sig), Result: bad("malformed")}),
		good("trailing_data", "A second JSON value after the first.", sigCase{Body: body + " {}", Signature: b64e(sig), Result: bad("malformed")}),
		good("invalid_utf8", "A string holding the byte 0xFF.", sigCase{BodyB64: b64e(append(append([]byte(`{"pub":"`+b64e(pubA)+`","x":"`), 0xff), []byte(`"}`)...)), Signature: b64e(sig), Result: bad("malformed")}),
		good("too_large", "8193 bytes, one over the limit; refused before anything is parsed.", sigCase{Body: padded, Signature: b64e(sig), Result: bad("too_large")}),
	}
	return struct {
		Warning     string    `json:"warning"`
		Description string    `json:"description"`
		Message     string    `json:"signed_message"`
		Cases       []sigCase `json:"cases"`
	}{
		warning,
		"Signature check of VerifySignature (README, 'Signature'). Signing key: keys.json server_a. A case is valid when the signature verifies over the signed message; otherwise result is the answer the relay gives. body_b64 replaces body when the body is not valid UTF-8.",
		`"relay.v1\n" || host || "\n" || body`,
		cases,
	}
}

// ---- challenge --------------------------------------------------------

type challengeCase struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Challenge   string `json:"challenge"`
	Now         int64  `json:"now"`
	Expect      string `json:"expect"`
}

func genChallenge() any {
	nonce1 := derive("challenge nonce 1")[:16]
	exp := t0 + 300
	valid := refChallenge("k1", challengeKeys["k1"], nonce1, exp)
	parts := strings.Split(valid, ".")
	oldKid := refChallenge("k0", challengeKeys["k0"], nonce1, exp)
	tamperedPayload := refChallenge("k1", challengeKeys["k1"], nonce1, exp+1000)
	tp := strings.Split(tamperedPayload, ".")
	mislabelled := refChallenge("k1", challengeKeys["k0"], nonce1, exp) // MAC by k0, labelled k1
	cases := []challengeCase{
		{"valid", "Fresh challenge, one second old.", valid, t0 + 1, "valid"},
		{"valid_last_second", "Still valid one second before the expiry.", valid, exp - 1, "valid"},
		{"expired_at_expiry", "Expired at the expiry second itself.", valid, exp, "expired"},
		{"expired_long_ago", "Authentic but long expired.", valid, exp + day, "expired"},
		{"valid_with_previous_key", "Signed with k0, which the ring still holds, so it is accepted.", oldKid, t0 + 1, "valid"},
		{"bad_mac_payload_changed", "The expiry was extended after issue; the MAC no longer matches.", strings.Join([]string{parts[0], parts[1], tp[2], parts[3]}, "."), t0 + 1, "bad_mac"},
		{"bad_mac_wrong_key", "MAC computed with another key of the ring than the kid says.", mislabelled, t0 + 1, "bad_mac"},
		{"unknown_kid", "The kid is not in the ring.", strings.Replace(valid, ".k1.", ".k9.", 1), t0 + 1, "unknown_kid"},
		{"malformed_empty", "Empty string.", "", t0, "malformed"},
		{"malformed_prefix", "Wrong version tag.", "c2." + strings.TrimPrefix(valid, "c1."), t0 + 1, "malformed"},
		{"malformed_three_parts", "One part missing.", strings.Join(parts[:3], "."), t0 + 1, "malformed"},
		{"malformed_five_parts", "One part too many.", valid + ".x", t0 + 1, "malformed"},
		{"malformed_payload_short", "Payload of 23 bytes.", strings.Join([]string{parts[0], parts[1], b64e(make([]byte, 23)), parts[3]}, "."), t0 + 1, "malformed"},
		{"malformed_mac_short", "MAC of 31 bytes.", strings.Join([]string{parts[0], parts[1], parts[2], b64e(make([]byte, 31))}, "."), t0 + 1, "malformed"},
		{"malformed_base64", "Characters outside the base64url alphabet.", strings.Join([]string{parts[0], parts[1], "!!!!", parts[3]}, "."), t0 + 1, "malformed"},
		{"malformed_kid_empty", "Empty kid.", strings.Join([]string{parts[0], "", parts[2], parts[3]}, "."), t0 + 1, "malformed"},
	}
	return struct {
		Warning     string          `json:"warning"`
		Description string          `json:"description"`
		Ring        string          `json:"ring"`
		Issue       []issueCase     `json:"issue"`
		Verify      []challengeCase `json:"verify"`
	}{
		warning,
		"Challenge issue and verify (README, 'Challenge'). Ring: keys.json rings.challenge. Lifetime 300 seconds. Verify expects one of valid, malformed, unknown_kid, bad_mac, expired, checked in that order.",
		"challenge",
		[]issueCase{{"issue_k1", "Issue with the current key (k1).", "k1", hex.EncodeToString(nonce1), t0, valid}},
		cases,
	}
}

type issueCase struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	KID         string `json:"kid"`
	NonceHex    string `json:"nonce_hex"`
	Now         int64  `json:"now"`
	Expect      string `json:"expect_challenge"`
}

// ---- ticket -----------------------------------------------------------

type ticketDoc struct {
	App         string   `json:"app"`
	Platform    string   `json:"platform"`
	Env         string   `json:"env"`
	Token       string   `json:"token"`
	Types       []string `json:"types"`
	ServerID    string   `json:"server_id"`
	AttestedKey string   `json:"attested_key"`
	IAT         int64    `json:"iat"`
	EXP         int64    `json:"exp"`
}

// payload returns the plaintext of the ticket, in the member order of the contract.
func (t ticketDoc) payload() string {
	return compact(struct {
		V        int      `json:"v"`
		App      string   `json:"app"`
		Platform string   `json:"platform"`
		Env      string   `json:"env"`
		Token    string   `json:"token"`
		Types    []string `json:"types"`
		ServerID string   `json:"server_id"`
		Key      string   `json:"key"`
		IAT      int64    `json:"iat"`
		EXP      int64    `json:"exp"`
	}{1, t.App, t.Platform, t.Env, t.Token, t.Types, t.ServerID, t.AttestedKey, t.IAT, t.EXP})
}

func defaultTicket() ticketDoc {
	iat := t0 - day
	return ticketDoc{appID, "ios", "production", deviceToken, []string{"alert", "background", "liveactivity"},
		serverIDOfA, b64e(attestedKey), iat, iat + 30*day}
}

// seal seals the ticket under the named key of keys with a nonce derived from label.
func (t ticketDoc) seal(keys map[string][]byte, kid, label string) string {
	return refSealTicket(kid, keys[kid], derive("ticket nonce " + label)[:12], []byte(t.payload()))
}

type sealCase struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	KID         string    `json:"kid"`
	NonceHex    string    `json:"nonce_hex"`
	Ticket      ticketDoc `json:"ticket"`
	PayloadJSON string    `json:"payload_json"`
	Expect      string    `json:"expect_ticket"`
}

type openCase struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Ring        string     `json:"ring"`
	Ticket      string     `json:"ticket"`
	Now         int64      `json:"now"`
	Expect      string     `json:"expect"`
	Content     *ticketDoc `json:"content,omitempty"`
	Renewable   *bool      `json:"renewable,omitempty"`
}

func boolp(b bool) *bool { return &b }

func genTicket() any {
	tk := defaultTicket()
	two := defaultTicket()
	two.Env, two.Types = "development", []string{"alert", "liveactivity"}
	seals := []sealCase{
		{"seal_default", "All three types, production.", "k1", hex.EncodeToString(derive("ticket nonce seal_default")[:12]), tk, tk.payload(), tk.seal(ticketKeys, "k1", "seal_default")},
		{"seal_two_types", "Two types, development.", "k1", hex.EncodeToString(derive("ticket nonce seal_two_types")[:12]), two, two.payload(), two.seal(ticketKeys, "k1", "seal_two_types")},
	}
	valid := tk.seal(ticketKeys, "k1", "open_valid")
	oldKey := tk.seal(ticketKeys, "k0", "open_old_key")
	expired := func(label string, ago int64) string {
		t := tk
		t.IAT, t.EXP = t0-ago-30*day, t0-ago
		return t.seal(ticketKeys, "k1", label)
	}
	tamper := func(s string) string { // flip the last character of the sealed blob
		last := s[len(s)-1]
		r := byte('A')
		if last == 'A' {
			r = 'B'
		}
		return s[:len(s)-1] + string(r)
	}
	opens := []openCase{
		{"valid", "Opens with the current key.", "ticket", valid, t0, "valid", &tk, boolp(true)},
		{"valid_with_previous_key", "Sealed with k0, which the ring still holds.", "ticket", oldKey, t0, "valid", &tk, boolp(true)},
		{"valid_last_second", "One second before the expiry.", "ticket", valid, tk.EXP - 1, "valid", &tk, boolp(true)},
		{"expired_at_expiry", "Expired at the expiry second.", "ticket", valid, tk.EXP, "expired", &tk, boolp(true)},
		{"expired_renewable_59_days", "Expired 59 days ago: still renewable.", "ticket", expired("open_exp59", 59*day), t0, "expired", expiredDoc(tk, 59*day), boolp(true)},
		{"expired_not_renewable_61_days", "Expired 61 days ago: the app must attest again.", "ticket", expired("open_exp61", 61*day), t0, "expired", expiredDoc(tk, 61*day), boolp(false)},
		{"wrong_ring", "Sealed under another ring that has the same kids.", "ticket", tk.seal(foreignKeys, "k1", "open_foreign"), t0, "invalid", nil, nil},
		{"tampered_ciphertext", "Last character of the sealed blob changed.", "ticket", tamper(valid), t0, "invalid", nil, nil},
		{"kid_swapped", "kid changed to another kid of the ring: the AAD no longer matches.", "ticket", strings.Replace(valid, ".k1.", ".k0.", 1), t0, "invalid", nil, nil},
		{"unknown_kid", "kid not in the ring.", "ticket", strings.Replace(valid, ".k1.", ".k9.", 1), t0, "unknown_kid", nil, nil},
		{"malformed_prefix", "Wrong version tag.", "ticket", "t2." + strings.TrimPrefix(valid, "t1."), t0, "malformed", nil, nil},
		{"malformed_two_parts", "No blob.", "ticket", "t1.k1", t0, "malformed", nil, nil},
		{"malformed_blob_too_short", "Blob of 27 bytes: shorter than nonce and tag.", "ticket", "t1.k1." + b64e(make([]byte, 27)), t0, "malformed", nil, nil},
		{"malformed_base64", "Characters outside the alphabet.", "ticket", "t1.k1.!!!", t0, "malformed", nil, nil},
		{"malformed_empty", "Empty string.", "ticket", "", t0, "malformed", nil, nil},
	}
	return struct {
		Warning     string     `json:"warning"`
		Description string     `json:"description"`
		Ring        string     `json:"ring"`
		Seal        []sealCase `json:"seal"`
		Open        []openCase `json:"open"`
	}{
		warning,
		"Ticket seal and open (README, 'Ticket'). Ring: keys.json rings.ticket (open cases with ring 'foreign_ticket' are not used; wrong_ring is sealed with it and opened with 'ticket'). " +
			"Seal vectors fix the nonce so the exact string is reproducible; payload_json is the plaintext. Readers of a ticket must not depend on member order. " +
			"expect is valid, expired (authentic, returned with the content), invalid, unknown_kid or malformed. renewable is true when now is before expiry + 60 days.",
		"ticket",
		seals,
		opens,
	}
}

func expiredDoc(t ticketDoc, ago int64) *ticketDoc {
	t.IAT, t.EXP = t0-ago-30*day, t0-ago
	return &t
}

// ---- device_ref -------------------------------------------------------

func genDeviceRef() any {
	type c struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		KeyHex      string `json:"key_hex"`
		ServerID    string `json:"server_id"`
		Token       string `json:"token"`
		DeviceRef   string `json:"device_ref"`
	}
	other := hex.EncodeToString(derive("device token 2"))
	k1, k0 := hex.EncodeToString(refKeys["k1"]), hex.EncodeToString(refKeys["k0"])
	return struct {
		Warning     string `json:"warning"`
		Description string `json:"description"`
		Cases       []c    `json:"cases"`
	}{
		warning,
		"device_ref = b64(HMAC-SHA-256(key, server_id || 0x00 || token)), the token as its lower-case hex text (README, 'Device reference'). " +
			"The same token under two servers gives two references, and under two keys gives two references.",
		[]c{
			{"k1_serverA_token1", "Reference key k1, server A, first token.", k1, serverIDOfA, deviceToken, refDeviceRef(refKeys["k1"], serverIDOfA, deviceToken)},
			{"k1_serverB_token1", "The same token and key for server B: a different reference, so two servers cannot tell they hold one device.", k1, serverIDOfB, deviceToken, refDeviceRef(refKeys["k1"], serverIDOfB, deviceToken)},
			{"k0_serverA_token1", "The same token and server under key k0: a different reference.", k0, serverIDOfA, deviceToken, refDeviceRef(refKeys["k0"], serverIDOfA, deviceToken)},
			{"k1_serverA_token2", "Another token under k1 and server A.", k1, serverIDOfA, other, refDeviceRef(refKeys["k1"], serverIDOfA, other)},
		},
	}
}

// ---- registration -----------------------------------------------------

func genRegistration() any {
	type regCase struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Profile     string         `json:"profile"`
		Body        string         `json:"body"`
		Valid       bool           `json:"valid"`
		Registered  map[string]any `json:"registration,omitempty"`
		Result      map[string]any `json:"result,omitempty"`
	}
	type hashCase struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Challenge   string `json:"challenge"`
		Body        string `json:"body"`
		SHA256Hex   string `json:"sha256_hex"`
	}
	base := func() map[string]any {
		return map[string]any{"app": appID, "platform": "ios", "env": "production", "token": deviceToken,
			"types": []string{"alert", "background"}, "server_id": serverIDOfA}
	}
	with := func(mod func(map[string]any)) string {
		m := base()
		mod(m)
		return compact(m)
	}
	okReg := func(mod func(map[string]any)) map[string]any {
		m := base()
		m["ticket"] = ""
		if mod != nil {
			mod(m)
		}
		return m
	}
	oldTicket := defaultTicket().seal(ticketKeys, "k1", "reg_renewal")
	cases := []regCase{
		{"valid_first_registration", "Minimal registration.", exampleProfile, with(func(map[string]any) {}), true, okReg(nil), nil},
		{"valid_renewal", "Carries the previous ticket.", exampleProfile, with(func(m map[string]any) { m["ticket"] = oldTicket }), true, okReg(func(m map[string]any) { m["ticket"] = oldTicket }), nil},
		{"token_canonicalised", "Upper-case hex is accepted and returned in lower case.", exampleProfile, with(func(m map[string]any) { m["token"] = strings.ToUpper(deviceToken) }), true, okReg(nil), nil},
		{"valid_macos_registration", "A macOS device of a profile that serves macos.", macosProfile, with(func(m map[string]any) { m["platform"] = "macos" }), true, okReg(func(m map[string]any) { m["platform"] = "macos" }), nil},
		{"macos_not_served", "A macOS registration for a profile that serves ios only.", exampleProfile, with(func(m map[string]any) { m["platform"] = "macos" }), false, nil, rejected("bad_platform")},
		{"macos_liveactivity_not_allowed", "macos has no Live Activities, although the profile allows the type for ios.", macosProfile, with(func(m map[string]any) {
			m["platform"] = "macos"
			m["types"] = []string{"alert", "liveactivity"}
		}), false, nil, rejected("type_not_allowed")},
		{"ios_liveactivity_in_macos_profile", "ios keeps Live Activities in a profile that also serves macos.", macosProfile, with(func(m map[string]any) { m["types"] = []string{"alert", "liveactivity"} }), true, okReg(func(m map[string]any) { m["types"] = []string{"alert", "liveactivity"} }), nil},
		{"app_mismatch", "The body names another app.", exampleProfile, with(func(m map[string]any) { m["app"] = "other-app" }), false, nil, rejected("app_mismatch")},
		{"platform_unknown", "A platform the contract does not know.", exampleProfile, with(func(m map[string]any) { m["platform"] = "android" }), false, nil, rejected("bad_platform")},
		{"environment_unknown", "An environment that does not exist.", exampleProfile, with(func(m map[string]any) { m["env"] = "staging" }), false, nil, rejected("bad_environment")},
		{"environment_not_accepted", "development, with a profile that accepts production only.", restricted, with(func(m map[string]any) { m["env"] = "development" }), false, nil, rejected("bad_environment")},
		{"token_odd_length", "Hex of odd length.", exampleProfile, with(func(m map[string]any) { m["token"] = deviceToken[:63] }), false, nil, rejected("bad_token")},
		{"token_not_hex", "Characters outside hex.", exampleProfile, with(func(m map[string]any) { m["token"] = strings.Repeat("zz", 32) }), false, nil, rejected("bad_token")},
		{"token_too_short", "8 bytes.", exampleProfile, with(func(m map[string]any) { m["token"] = deviceToken[:16] }), false, nil, rejected("bad_token")},
		{"types_empty", "No type wanted.", exampleProfile, with(func(m map[string]any) { m["types"] = []string{} }), false, nil, rejected("type_not_allowed")},
		{"types_unknown", "A type the contract does not know.", exampleProfile, with(func(m map[string]any) { m["types"] = []string{"sms"} }), false, nil, rejected("type_not_allowed")},
		{"types_duplicate", "The same type twice.", exampleProfile, with(func(m map[string]any) { m["types"] = []string{"alert", "alert"} }), false, nil, rejected("type_not_allowed")},
		{"server_id_bad", "Not 32 bytes in base64url.", exampleProfile, with(func(m map[string]any) { m["server_id"] = "abc" }), false, nil, rejected("bad_server_id")},
		{"ticket_not_a_ticket", "A renewal ticket without the t1 tag.", exampleProfile, with(func(m map[string]any) { m["ticket"] = "hello" }), false, nil, rejected("bad_ticket")},
		{"unknown_member", "A member the contract does not define.", exampleProfile, with(func(m map[string]any) { m["extra"] = 1 }), false, nil, rejected("unknown_field")},
		{"member_name_case", "Member names match exactly: 'App' is unknown.", exampleProfile, strings.Replace(with(func(map[string]any) {}), `"app"`, `"App"`, 1), false, nil, rejected("unknown_field")},
		{"duplicate_member", "token twice.", exampleProfile, strings.Replace(with(func(map[string]any) {}), `"token":`, `"token":"00","token":`, 1), false, nil, rejected("duplicate_key")},
		{"null_member", "null is never accepted as 'absent'.", exampleProfile, strings.Replace(with(func(map[string]any) {}), `"types":["alert","background"]`, `"types":null`, 1), false, nil, rejected("malformed")},
		{"member_missing", "No token.", exampleProfile, with(func(m map[string]any) { delete(m, "token") }), false, nil, rejected("malformed")},
		{"not_an_object", "A JSON array.", exampleProfile, "[]", false, nil, rejected("malformed")},
		{"too_large", "4097 bytes.", exampleProfile, with(func(m map[string]any) { m["ticket"] = "t1." + strings.Repeat("A", 4090) }), false, nil, rejected("too_large")},
	}
	// too_large must really be 4097 bytes or more; the ticket string above makes the body larger than 4096.
	challenge := refChallenge("k1", challengeKeys["k1"], derive("challenge nonce 1")[:16], t0+300)
	body := with(func(map[string]any) {})
	hashes := []hashCase{
		{"compact_body", "Challenge, a line feed (0x0A), then the body bytes.", challenge, body, hashHex(challenge, body)},
		{"body_with_spaces", "A body with insignificant whitespace: hashed as received, never re-serialised.", challenge, strings.Replace(body, ",", " , ", 1), hashHex(challenge, strings.Replace(body, ",", " , ", 1))},
		{"body_with_trailing_newline", "A trailing line feed belongs to the body.", challenge, body + "\n", hashHex(challenge, body+"\n")},
		{"body_with_crlf", "CR LF inside the body stays as is.", challenge, strings.Replace(body, ",", ",\r\n", 1), hashHex(challenge, strings.Replace(body, ",", ",\r\n", 1))},
	}
	return struct {
		Warning     string     `json:"warning"`
		Description string     `json:"description"`
		Parse       []regCase  `json:"parse"`
		Hash        []hashCase `json:"hash"`
	}{
		warning,
		"Registration body parsing (README, 'Registration') and the attestation hash SHA-256(challenge || 0x0A || body). 'profile' is a file relative to contract/relay.v1/. registration lists the validated values; ticket is empty on a first registration.",
		cases,
		hashes,
	}
}

func hashHex(challenge, body string) string {
	sum := sha256.Sum256([]byte(challenge + "\n" + body))
	return hex.EncodeToString(sum[:])
}

// ---- content ----------------------------------------------------------

func genContent() any {
	type c struct {
		Name         string `json:"name"`
		Description  string `json:"description"`
		KeyHex       string `json:"key_hex"`
		App          string `json:"app_id"`
		Type         string `json:"type"`
		KID          string `json:"kid"`
		NonceHex     string `json:"nonce_hex"`
		Plaintext    string `json:"plaintext_json"`
		PaddedLength int    `json:"padded_length"`
		AADHex       string `json:"aad_hex"`
		E            string `json:"e"`
	}
	mk := func(name, desc, typ, kid, plain string) c {
		nonce := derive("content nonce " + name)[:12]
		e, err := refContentEncrypt(contentKey, nonce, appID, typ, kid, []byte(plain))
		if err != nil {
			panic(err)
		}
		padded, _ := padContent([]byte(plain))
		return c{name, desc, hex.EncodeToString(contentKey), appID, typ, kid, hex.EncodeToString(nonce), plain, len(padded),
			hex.EncodeToString(contentAAD(appID, typ, kid)), e}
	}
	long := compact(map[string]any{"title": "Long", "body": strings.Repeat("x", 600), "id": envelopeID})
	withID := func(m map[string]any) string { m["id"] = envelopeID; return compact(m) }
	// The compact plaintext of the longest body that still fits: title absent, id present.
	maxPlain := withID(map[string]any{"body": strings.Repeat("y", 2560-len(withID(map[string]any{"body": ""})))})
	cases := []c{
		mk("short", "A short alert with title, body and the envelope id, padded to 256 bytes.", "alert", "c1", compact(map[string]any{"title": "Hello", "body": "World", "id": envelopeID})),
		mk("unicode", "UTF-8 text; the length counts bytes, not characters.", "alert", "c1", compact(map[string]any{"title": "Grüße ☀", "body": "Mäher fertig", "id": envelopeID})),
		mk("over_one_block", "Compact plaintext of 640+ bytes pads to 768.", "alert", "c2", long),
		mk("maximum", "Compact plaintext of exactly 2560 bytes, the limit: a body and the id, no title.", "alert", "c1", maxPlain),
		mk("title_only", "A title without a body is a content.", "alert", "c1", withID(map[string]any{"title": "Only a title"})),
		mk("body_only", "A body without a title is a content.", "alert", "c1", withID(map[string]any{"body": "Only a body"})),
		mk("unknown_member_ignored", "A member the contract does not define is ignored by the reader, for forward compatibility.", "alert", "c1",
			withID(map[string]any{"title": "Hello", "body": "World", "future": map[string]any{"x": 1}})),
		mk("with_dest", "The optional dest member: a destination name (1 to 32 characters of a-z 0-9 -, starting with a letter) that tells the app which page a tap opens. Members in ascending order: body, dest, id, title.", "alert", "c1",
			withID(map[string]any{"title": "Mowing finished", "body": "The front lawn is done.", "dest": "mower-map"})),
		mk("dest_longest", "A dest of 32 characters is valid.", "alert", "c1",
			withID(map[string]any{"title": "Hello", "body": "World", "dest": "a" + strings.Repeat("b-0", 10) + "z"})),
		mk("dest_wrong_format_ignored", "A dest outside the format (here an upper-case letter and a slash) is ignored by the reader; the rest of the content is accepted.", "alert", "c1",
			withID(map[string]any{"title": "Hello", "body": "World", "dest": "Map/Zones"})),
		mk("dest_too_long_ignored", "A dest of 33 characters is ignored by the reader.", "alert", "c1",
			withID(map[string]any{"title": "Hello", "body": "World", "dest": "a" + strings.Repeat("b", 32)})),
		mk("dest_not_a_string_ignored", "A dest that is not a string is ignored by the reader; it never makes the whole alert fail.", "alert", "c1",
			withID(map[string]any{"title": "Hello", "body": "World", "dest": 7})),
	}
	type neg struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		KeyHex      string `json:"key_hex"`
		App         string `json:"app_id"`
		Type        string `json:"type"`
		KID         string `json:"kid"`
		E           string `json:"e"`
	}
	first := cases[0]
	negs := []neg{
		{"wrong_type", "AAD names another type: authentication fails.", first.KeyHex, appID, "background", "c1", first.E},
		{"wrong_kid", "AAD names another kid.", first.KeyHex, appID, "alert", "c9", first.E},
		{"wrong_app", "AAD names another app.", first.KeyHex, "other-app", "alert", "c1", first.E},
		{"wrong_key", "Another key.", hex.EncodeToString(derive("other content key")), appID, "alert", "c1", first.E},
		{"tampered", "One character of the ciphertext changed.", first.KeyHex, appID, "alert", "c1", first.E[:20] + swap(first.E[20]) + first.E[21:]},
	}
	// An over-limit plaintext has no ciphertext: an encrypter must refuse it. The input is recorded
	// so implementers can test that boundary.
	tooLong := withID(map[string]any{"body": strings.Repeat("z", 2561-len(withID(map[string]any{"body": ""})))})

	// Plaintexts that authenticate (they are encrypted under the right key and AAD) but that a
	// reader MUST refuse, because they break the layout or the JSON rules of the contract.
	type rej struct {
		Name         string `json:"name"`
		Description  string `json:"description"`
		KeyHex       string `json:"key_hex"`
		App          string `json:"app_id"`
		Type         string `json:"type"`
		KID          string `json:"kid"`
		NonceHex     string `json:"nonce_hex"`
		Plaintext    string `json:"plaintext_json"`
		PaddedLength int    `json:"padded_length"`
		E            string `json:"e"`
	}
	reject := func(name, desc, plain string) rej {
		nonce := derive("content nonce " + name)[:12]
		e, err := refContentEncrypt(contentKey, nonce, appID, "alert", "c1", []byte(plain))
		if err != nil {
			panic(err)
		}
		padded, _ := padContent([]byte(plain))
		return rej{name, desc, hex.EncodeToString(contentKey), appID, "alert", "c1", hex.EncodeToString(nonce), plain, len(padded), e}
	}
	readerReject := []rej{
		reject("reject_no_id", "No id member: the content is not bound to an envelope.", compact(map[string]any{"title": "Hello", "body": "World"})),
		reject("reject_id_not_a_string", "id is a number.", compact(map[string]any{"title": "Hello", "id": 7})),
		reject("reject_id_wrong_syntax", "id is a string but not an envelope id (22 characters, b64 of 16 bytes).", compact(map[string]any{"title": "Hello", "id": "not-an-envelope-id"})),
		reject("reject_neither_title_nor_body", "id alone is no content.", compact(map[string]any{"id": envelopeID})),
		reject("reject_only_unknown_members", "Unknown members do not make a content.", compact(map[string]any{"id": envelopeID, "future": "x"})),
		reject("reject_title_not_a_string", "title is a number.", compact(map[string]any{"title": 5, "body": "World", "id": envelopeID})),
		reject("reject_body_not_a_string", "body is an array.", compact(map[string]any{"title": "Hello", "body": []string{"World"}, "id": envelopeID})),
		reject("reject_title_null", "null is never accepted for a member.", `{"body":"World","id":"`+envelopeID+`","title":null}`),
		reject("reject_duplicate_member", "body appears twice; the two readings (first wins, last wins) would show different text.", `{"body":"one","body":"two","id":"`+envelopeID+`"}`),
	}
	return struct {
		Warning     string `json:"warning"`
		Description string `json:"description"`
		Layout      string `json:"plaintext_layout"`
		Padding     string `json:"padding"`
		Encrypt     []c    `json:"encrypt"`
		DecryptFail []neg  `json:"decrypt_fail"`
		ReaderRej   []rej  `json:"reader_reject"`
		TooLong     string `json:"refuse_plaintext_json"`
		TooLongLen  int    `json:"refuse_plaintext_bytes"`
	}{
		warning,
		"Content encryption of alert bodies (README, 'Content encryption'). e = b64(nonce(12) || ciphertext || tag(16)); AES-256-GCM; AAD = app_id || 0x00 || type || 0x00 || kid; the plaintext is compact JSON padded with trailing spaces (0x20) to a multiple of 256 bytes, at most 2560. " +
			"The relay never decrypts; these vectors are for the server and app libraries. A decrypter authenticates, then parses the padded text as JSON: trailing spaces are insignificant whitespace. " +
			"encrypt: contents a reader accepts. decrypt_fail: ciphertexts that must not authenticate. reader_reject: ciphertexts that authenticate but whose plaintext a reader must refuse.",
		"A JSON object with the string members title and body (each optional, at least one present), the optional string member dest (a destination name of 1 to 32 characters of a-z 0-9 -, starting with a letter; a reader ignores a dest of the wrong type or format and keeps the rest) and the string member id (required: the envelope's id, 22 characters of b64). " +
			"Members it does not define are ignored. The JSON rules of README section 1 apply: no duplicate member at any depth, no null member. The compact object is at most 2560 bytes.",
		"spaces (0x20) after the closing brace of the compact JSON object",
		cases,
		negs,
		readerReject,
		tooLong,
		len(tooLong),
	}
}

func swap(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}
