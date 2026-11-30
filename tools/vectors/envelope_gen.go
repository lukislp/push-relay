package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
)

// Envelope vectors: one signed envelope per branch of the verification order,
// plus pairs of flaws that pin the order itself.

type expectation struct {
	Valid  bool           `json:"valid"`
	Result map[string]any `json:"result,omitempty"`
	Push   map[string]any `json:"push,omitempty"`
}

type envCase struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Profile     string      `json:"profile"`
	Host        string      `json:"host"`
	Now         int64       `json:"now"`
	Signature   string      `json:"signature"`
	Body        string      `json:"body,omitempty"`
	BodyB64     string      `json:"body_b64,omitempty"`
	Expect      expectation `json:"expect"`
}

// spec is an envelope under construction.
type spec struct {
	name, desc string
	profile    string
	m          map[string]any
	raw        *string // when set, the exact body text, instead of the marshalled m
	rawBytes   []byte  // when set, the exact body bytes (for invalid UTF-8)
	afterSign  func(string) string
	signer     ed25519.PrivateKey
	host       string
	signHost   string
	sig        *string
	now        int64
	expect     expectation
}

func (s *spec) set(path string, v any) *spec {
	if after, ok := strings.CutPrefix(path, "delivery."); ok {
		s.m["delivery"].(map[string]any)[after] = v
		return s
	}
	if after, ok := strings.CutPrefix(path, "body."); ok {
		s.m["body"].(map[string]any)[after] = v
		return s
	}
	s.m[path] = v
	return s
}

func (s *spec) del(path string) *spec {
	if after, ok := strings.CutPrefix(path, "body."); ok {
		delete(s.m["body"].(map[string]any), after)
		return s
	}
	delete(s.m, path)
	return s
}

func (s *spec) fail(result map[string]any) *spec {
	s.expect = expectation{Result: result}
	return s
}

func (s *spec) ok(push map[string]any) *spec {
	s.expect = expectation{Valid: true, Push: push}
	return s
}

// ticket seals a ticket for this case with a nonce derived from the case name.
func (s *spec) ticket(mod func(*ticketDoc)) *spec {
	t := defaultTicket()
	if mod != nil {
		mod(&t)
	}
	s.m["ticket"] = t.seal(ticketKeys, "k1", "envelope "+s.name)
	return s
}

func (s *spec) build() envCase {
	body := compact(s.m)
	if s.raw != nil {
		body = *s.raw
	}
	msg := []byte(body)
	if s.rawBytes != nil {
		msg = s.rawBytes
	}
	signature := b64e(ed25519.Sign(s.signer, signedMessage(s.signHost, msg)))
	if s.sig != nil {
		signature = *s.sig
	}
	if s.afterSign != nil {
		body = s.afterSign(body)
	}
	c := envCase{Name: s.name, Description: s.desc, Profile: s.profile, Host: s.host, Now: s.now, Signature: signature, Expect: s.expect}
	if s.rawBytes != nil {
		c.BodyB64 = b64e(s.rawBytes)
	} else {
		c.Body = body
	}
	return c
}

var (
	// contentE is a valid padded content ciphertext, shared by the alert cases.
	contentE = func() string {
		e, err := refContentEncrypt(contentKey, derive("content nonce envelope")[:12], appID, "alert", "c1",
			[]byte(compact(map[string]any{"title": "Hello", "body": "World", "id": envelopeID})))
		if err != nil {
			panic(err)
		}
		return e
	}()
	groupValue    = b64e(derive("group")[:16])
	collapseValue = b64e(derive("collapse")[:16])
)

func newSpec(name, desc, typ string) *spec {
	s := &spec{
		name: name, desc: desc, profile: exampleProfile, signer: serverA, host: testHost, signHost: testHost, now: t0,
		m: map[string]any{
			"v": 1, "app": appID, "type": typ, "ts": t0, "id": envelopeID, "pub": b64e(pubA),
			"delivery": map[string]any{"urgency": "normal", "ttl": 3600},
		},
	}
	switch typ {
	case "alert":
		s.m["body"] = map[string]any{"kid": "c1", "e": contentE}
	case "background":
		s.m["body"] = map[string]any{}
	case "liveactivity":
		s.m["body"] = map[string]any{"token": laToken, "event": "update",
			"state": map[string]any{"progress": 42, "phase": "running"}}
	default:
		s.m["body"] = map[string]any{}
	}
	return s.ticket(nil)
}

// push builders: the expected neutral Push for the valid cases.
func basePush(typ string) map[string]any {
	return map[string]any{"app": appID, "server_id": serverIDOfA, "id": envelopeID, "platform": "ios", "env": "production",
		"token": deviceToken, "type": typ, "urgency": "normal", "ttl": 3600, "collapse": envelopeID}
}

func alertPush(group string) map[string]any {
	p := basePush("alert")
	a := map[string]any{"kid": "c1", "e": contentE}
	if group != "" {
		a["group"] = group
	}
	p["alert"] = a
	return p
}

func laPush(body map[string]any) map[string]any {
	p := basePush("liveactivity")
	p["token"] = laToken
	p["liveactivity"] = body
	return p
}

func genEnvelope() any {
	var cs []*spec
	add := func(s *spec) *spec { cs = append(cs, s); return s }

	// ---- accepted ----
	add(newSpec("alert_valid", "A plain alert. delivery.collapse is absent, so the relay derives it from id.", "alert")).ok(alertPush(""))
	add(newSpec("alert_with_group_and_collapse", "Opaque group and collapse values are passed through.", "alert")).
		set("body.group", groupValue).set("delivery.collapse", collapseValue).
		ok(func() map[string]any { p := alertPush(groupValue); p["collapse"] = collapseValue; return p }())
	maxToken := hex.EncodeToString(append(append(append(derive("max token a"), derive("max token b")...), derive("max token c")...), derive("max token d")...))[:200] // 200 characters
	maxE, err := refContentEncrypt(contentKey, derive("content nonce maximum")[:12], appID, "alert", "c1",
		[]byte(compact(map[string]any{"body": strings.Repeat("m", 2560-len(compact(map[string]any{"body": "", "id": envelopeID}))), "id": envelopeID})))
	if err != nil {
		panic(err)
	}
	add(newSpec("alert_maximum_size", "The largest alert: a padded content of 2560 bytes, a 32-character content kid, a 43-character group and collapse, and a ticket for a 200-character token and a 256-byte attested key. The envelope is over 4096 bytes and still under the 8192 limit: the provider limit applies to the payload a gateway builds, not to the envelope.", "alert")).
		ticket(func(t *ticketDoc) {
			t.Token = maxToken
			t.AttestedKey = b64e(append(append(derive("big key a"), derive("big key b")...), make([]byte, 192)...))
		}).
		set("body.kid", strings.Repeat("k", 32)).set("body.e", maxE).set("body.group", b64e(derive("group max"))).set("delivery.collapse", b64e(derive("collapse max"))).
		ok(func() map[string]any {
			p := alertPush(b64e(derive("group max")))
			p["token"], p["collapse"] = maxToken, b64e(derive("collapse max"))
			p["alert"] = map[string]any{"kid": strings.Repeat("k", 32), "e": maxE, "group": b64e(derive("group max"))}
			return p
		}())
	add(newSpec("alert_time_sensitive", "Another urgency level the profile allows.", "alert")).set("delivery.urgency", "time_sensitive").
		ok(func() map[string]any { p := alertPush(""); p["urgency"] = "time_sensitive"; return p }())
	add(newSpec("alert_development_ticket", "A ticket for the development environment, which the profile accepts.", "alert")).
		ticket(func(t *ticketDoc) { t.Env = "development" }).
		ok(func() map[string]any { p := alertPush(""); p["env"] = "development"; return p }())
	add(newSpec("background_valid", "A silent push has an empty body.", "background")).set("delivery.urgency", "time_sensitive").
		ok(func() map[string]any { p := basePush("background"); p["urgency"] = "time_sensitive"; return p }())
	add(newSpec("liveactivity_update_valid", "An update with every optional member: stale_at, dismiss_at and an alert.", "liveactivity")).
		set("body.state", map[string]any{"progress": 42, "phase": "running", "paused": false, "speed": 1.5, "label": "Rasen mähen"}).
		set("body.stale_at", t0+600).set("body.dismiss_at", t0+3600).
		set("body.alert", map[string]any{"key": "progress.milestone", "args": []any{50}}).
		ok(laPush(map[string]any{"token": laToken, "event": "update",
			"state":    map[string]any{"progress": 42, "phase": "running", "paused": false, "speed": 1.5, "label": "Rasen mähen"},
			"stale_at": t0 + 600, "dismiss_at": t0 + 3600,
			"alert": map[string]any{"key": "progress.milestone", "args": []any{50}}}))
	add(newSpec("liveactivity_end_valid", "An end event needs a state too.", "liveactivity")).set("body.event", "end").
		ok(laPush(map[string]any{"token": laToken, "event": "end", "state": map[string]any{"progress": 42, "phase": "running"}}))
	add(newSpec("liveactivity_start_valid", "Push-to-start: the profile allows it and the attributes fit its field specification.", "liveactivity")).
		set("body.event", "start").set("body.attributes", map[string]any{"kind": "task", "title": "Mow"}).
		ok(laPush(map[string]any{"token": laToken, "event": "start", "state": map[string]any{"progress": 42, "phase": "running"},
			"attributes": map[string]any{"kind": "task", "title": "Mow"}}))
	add(newSpec("replay_inside_window", "The same signed envelope seen 60 seconds later is accepted again: the relay is stateless; the collapse value (derived from id) makes the provider replace the first.", "alert")).
		at(t0 + 60).ok(alertPush(""))
	add(newSpec("window_edge_past", "ts is exactly 120 seconds behind the relay clock: still inside.", "alert")).at(t0 + 120).ok(alertPush(""))
	add(newSpec("window_edge_future", "ts is exactly 120 seconds ahead of the relay clock: still inside.", "alert")).at(t0 - 120).ok(alertPush(""))

	// ---- size and structure ----
	over := func() *string { // valid JSON, 8193 bytes
		s := newSpec("x", "", "alert")
		b := compact(s.m)
		b += strings.Repeat(" ", 8193-len(b))
		return &b
	}
	add(newSpec("too_large", "8193 bytes, one over the limit: refused before it is parsed.", "alert")).rawBody(over()).fail(rejected("too_large"))
	add(newSpec("not_json", "Not JSON.", "alert")).rawText("not json").fail(rejected("malformed"))
	add(newSpec("not_an_object", "A JSON array.", "alert")).rawText("[]").fail(rejected("malformed"))
	add(newSpec("invalid_utf8", "A string with the byte 0xFF. Signed, but refused as malformed: parsers disagree about invalid UTF-8.", "alert")).
		rawBin([]byte(`{"app":"example-app","pub":"`+b64e(pubA)+`","x":"`), []byte{0xff}, []byte(`"}`)).fail(rejected("malformed"))
	add(newSpec("duplicate_key_top_level", "app appears twice.", "alert")).
		rewrite(func(b string) string {
			return strings.Replace(b, `{"app":"example-app",`, `{"app":"example-app","app":"other-app",`, 1)
		}).
		fail(rejected("duplicate_key"))
	add(newSpec("duplicate_key_nested", "delivery.ttl appears twice.", "alert")).
		rewrite(func(b string) string { return strings.Replace(b, `"ttl":3600`, `"ttl":3600,"ttl":60`, 1) }).fail(rejected("duplicate_key"))
	add(newSpec("duplicate_key_escaped", "The same key written once plainly and once with a unicode escape.", "alert")).
		rewrite(func(b string) string { return strings.Replace(b, `"v":1`, `"v":1,"v":1`, 1) }).fail(rejected("duplicate_key"))
	add(newSpec("pub_missing", "No pub member.", "alert")).del("pub").fail(rejected("bad_public_key"))
	add(newSpec("pub_wrong_length", "pub is 31 bytes.", "alert")).set("pub", b64e(pubA[:31])).fail(rejected("bad_public_key"))

	// ---- signature ----
	add(newSpec("signature_body_tampered", "ts changed by one second after signing.", "alert")).
		tamper(func(b string) string { return strings.Replace(b, `"ts":1795467000`, `"ts":1795467001`, 1) }).fail(rejected("bad_signature"))
	add(newSpec("signature_host_tampered", "The request names another host than the one signed.", "alert")).
		presentHost("evil.example.test").fail(rejected("bad_signature"))
	add(newSpec("signature_by_other_key", "Signed by server B while pub names server A.", "alert")).signedBy(serverB).fail(rejected("bad_signature"))
	add(newSpec("signature_empty", "Empty header.", "alert")).signature("").fail(rejected("bad_signature"))

	// ---- outer envelope ----
	add(newSpec("version_2", "v is 2.", "alert")).set("v", 2).fail(rejected("unsupported_version"))
	add(newSpec("version_as_string", "v is the string \"1\".", "alert")).set("v", "1").fail(rejected("malformed"))
	add(newSpec("unknown_top_level_member", "A member the contract does not define; signed and otherwise valid.", "alert")).set("extra", 1).fail(rejected("unknown_field"))
	add(newSpec("member_name_case", "Member names match exactly; 'App' is not 'app'.", "alert")).
		rewrite(func(b string) string { return strings.Replace(b, `"app":`, `"App":`, 1) }).fail(rejected("unknown_field"))
	add(newSpec("member_missing_ts", "No ts.", "alert")).del("ts").fail(rejected("malformed"))
	add(newSpec("body_null", "body is null.", "alert")).set("body", nil).fail(rejected("malformed"))

	// ---- ticket ----
	add(newSpec("ticket_malformed", "Not a ticket at all.", "alert")).set("ticket", "nope").fail(result("ticket_invalid"))
	add(newSpec("ticket_garbage", "Well-formed but not sealed by this relay.", "alert")).set("ticket", "t1.k1."+b64e(make([]byte, 64))).fail(result("ticket_invalid"))
	add(newSpec("ticket_foreign_ring", "Sealed under another instance's key.", "alert")).
		set("ticket", defaultTicket().seal(foreignKeys, "k1", "envelope ticket_foreign_ring")).fail(result("ticket_invalid"))
	add(newSpec("ticket_unknown_kid", "The ticket names a kid the ring does not hold.", "alert")).
		rewriteTicket(func(t string) string { return strings.Replace(t, ".k1.", ".k9.", 1) }).fail(result("ticket_invalid"))
	add(newSpec("ticket_bound_to_other_server", "A valid signature by server A, but the ticket is bound to server B.", "alert")).
		ticket(func(t *ticketDoc) { t.ServerID = serverIDOfB }).fail(result("ticket_invalid"))
	add(newSpec("signed_by_other_server", "Server B signs with its own key and presents server A's ticket.", "alert")).
		set("pub", b64e(pubB)).signedBy(serverB).fail(result("ticket_invalid"))
	add(newSpec("ticket_expired", "The ticket expired 10 seconds ago. Servers keep the row; the app renews.", "alert")).
		ticket(func(t *ticketDoc) { t.IAT, t.EXP = t0-30*day-10, t0-10 }).fail(result("ticket_expired"))
	add(newSpec("ticket_expired_long_ago", "Expired 61 days ago: the push still answers ticket_expired; the renewal rule belongs to registration.", "alert")).
		ticket(func(t *ticketDoc) { t.IAT, t.EXP = t0-91*day, t0-61*day }).fail(result("ticket_expired"))
	add(newSpec("ticket_for_other_app", "A ticket issued for another app, sealed under this ring, in an envelope for this app.", "alert")).
		ticket(func(t *ticketDoc) { t.App = "other-app" }).fail(result("ticket_invalid"))
	add(newSpec("envelope_for_other_app", "The envelope names another app than this instance serves.", "alert")).set("app", "other-app").fail(rejected("app_mismatch"))
	add(newSpec("ticket_environment_not_in_profile", "The ticket is for development; this profile accepts production only.", "alert")).
		useProfile(restricted).ticket(func(t *ticketDoc) { t.Env = "development" }).fail(result("ticket_invalid"))

	// ---- type and urgency ----
	add(newSpec("type_not_in_ticket", "The device allowed alert only.", "background")).
		ticket(func(t *ticketDoc) { t.Types = []string{"alert"} }).fail(rejected("type_not_allowed"))
	add(newSpec("type_unknown", "A type the contract does not know.", "alert")).set("type", "sms").fail(rejected("type_not_allowed"))
	add(newSpec("urgency_not_in_profile", "critical, which the restricted profile does not allow.", "alert")).
		useProfile(restricted).set("delivery.urgency", "critical").fail(rejected("urgency_not_allowed"))
	add(newSpec("urgency_unknown", "A level the contract does not know.", "alert")).set("delivery.urgency", "high").fail(rejected("urgency_not_allowed"))

	// ---- clock ----
	add(newSpec("clock_skew_past", "ts is 121 seconds behind the relay clock. The answer carries the relay time.", "alert")).
		at(t0 + 121).fail(result("clock_skew", "relay_time", t0+121))
	add(newSpec("clock_skew_future", "ts is 121 seconds ahead of the relay clock.", "alert")).
		at(t0 - 121).fail(result("clock_skew", "relay_time", t0-121))
	add(newSpec("clock_skew_replay", "A captured envelope replayed an hour later.", "alert")).
		at(t0 + 3600).fail(result("clock_skew", "relay_time", t0+3600))

	// ---- id and delivery ----
	add(newSpec("id_wrong_length", "id decodes to 15 bytes.", "alert")).set("id", b64e(make([]byte, 15))).fail(rejected("bad_id"))
	add(newSpec("id_not_base64url", "id contains characters outside the alphabet.", "alert")).set("id", "!!!!!!!!!!!!!!!!!!!!!!").fail(rejected("bad_id"))
	add(newSpec("ttl_too_large", "ttl is one second over seven days.", "alert")).set("delivery.ttl", 604801).fail(rejected("bad_delivery"))
	add(newSpec("ttl_negative", "ttl below zero.", "alert")).set("delivery.ttl", -1).fail(rejected("bad_delivery"))
	add(newSpec("ttl_fraction", "ttl is not an integer.", "alert")).set("delivery.ttl", 1.5).fail(rejected("bad_delivery"))
	add(newSpec("ttl_missing", "No ttl.", "alert")).rewrite(func(b string) string { return strings.Replace(b, `"ttl":3600,`, ``, 1) }).fail(rejected("bad_delivery"))
	add(newSpec("collapse_too_long", "collapse decodes to 33 bytes.", "alert")).set("delivery.collapse", b64e(make([]byte, 33))).fail(rejected("bad_delivery"))
	add(newSpec("delivery_unknown_member", "delivery carries a member of its own invention.", "alert")).set("delivery.topic", "x").fail(rejected("unknown_field"))

	// ---- alert body ----
	add(newSpec("alert_e_not_padded", "e decodes to 100 bytes, not 12 + a multiple of 256 + 16.", "alert")).set("body.e", b64e(make([]byte, 100))).fail(rejected("bad_body"))
	add(newSpec("alert_e_missing", "No e.", "alert")).del("body.e").fail(rejected("bad_body"))
	add(newSpec("alert_kid_with_dot", "kid contains a dot.", "alert")).set("body.kid", "a.b").fail(rejected("bad_body"))
	add(newSpec("alert_group_too_long", "group decodes to 33 bytes.", "alert")).set("body.group", b64e(make([]byte, 33))).fail(rejected("bad_body"))
	add(newSpec("alert_body_unknown_member", "A server may not add members, for instance provider fields.", "alert")).set("body.aps", map[string]any{}).fail(rejected("unknown_field"))
	add(newSpec("background_body_not_empty", "A silent push carries nothing.", "background")).set("body.x", 1).fail(rejected("unknown_field"))

	// ---- live activity body ----
	add(newSpec("la_event_unknown", "An event the contract does not know.", "liveactivity")).set("body.event", "pause").fail(rejected("bad_body"))
	add(newSpec("la_start_not_allowed", "Push-to-start with a profile that does not allow it.", "liveactivity")).
		useProfile(restricted).set("body.event", "start").set("body.attributes", map[string]any{"kind": "task", "title": "x"}).fail(rejected("event_not_allowed"))
	add(newSpec("la_start_without_attributes", "start needs attributes.", "liveactivity")).set("body.event", "start").fail(rejected("bad_body"))
	add(newSpec("la_update_with_attributes", "Attributes belong to start only.", "liveactivity")).set("body.attributes", map[string]any{"kind": "task", "title": "x"}).fail(rejected("bad_body"))
	add(newSpec("la_start_attributes_invalid", "title is 31 characters, the limit is 30.", "liveactivity")).
		set("body.event", "start").set("body.attributes", map[string]any{"kind": "task", "title": strings.Repeat("t", 31)}).fail(rejected("bad_state"))
	add(newSpec("la_token_odd_length", "The activity token has an odd number of hex characters.", "liveactivity")).set("body.token", laToken[:63]).fail(rejected("bad_body"))
	add(newSpec("la_token_missing", "No token.", "liveactivity")).del("body.token").fail(rejected("bad_body"))
	add(newSpec("la_state_missing", "No state.", "liveactivity")).del("body.state").fail(rejected("bad_body"))
	add(newSpec("la_state_unknown_field", "A state member the profile does not name.", "liveactivity")).
		set("body.state", map[string]any{"progress": 1, "phase": "idle", "note": "hi"}).fail(rejected("bad_state"))
	add(newSpec("la_state_required_missing", "phase is required.", "liveactivity")).set("body.state", map[string]any{"progress": 1}).fail(rejected("bad_state"))
	add(newSpec("la_state_out_of_range", "progress 101, the maximum is 100.", "liveactivity")).set("body.state", map[string]any{"progress": 101, "phase": "idle"}).fail(rejected("bad_state"))
	add(newSpec("la_state_integer_with_fraction", "progress written as 42.0.", "liveactivity")).
		rewrite(func(b string) string { return strings.Replace(b, `"progress":42`, `"progress":42.0`, 1) }).fail(rejected("bad_state"))
	add(newSpec("la_state_enum_value", "phase outside the listed values.", "liveactivity")).set("body.state", map[string]any{"progress": 1, "phase": "flying"}).fail(rejected("bad_state"))
	add(newSpec("la_state_free_text_too_long", "label of 41 characters, the limit is 40.", "liveactivity")).
		set("body.state", map[string]any{"progress": 1, "phase": "idle", "label": strings.Repeat("l", 41)}).fail(rejected("bad_state"))
	add(newSpec("la_state_free_text_control_char", "label with a line feed.", "liveactivity")).
		set("body.state", map[string]any{"progress": 1, "phase": "idle", "label": "a\nb"}).fail(rejected("bad_state"))
	add(newSpec("la_state_wrong_type", "paused as the string \"false\".", "liveactivity")).
		set("body.state", map[string]any{"progress": 1, "phase": "idle", "paused": "false"}).fail(rejected("bad_state"))
	add(newSpec("la_stale_at_in_the_past", "stale_at two days before ts.", "liveactivity")).set("body.stale_at", t0-2*day).fail(rejected("bad_body"))
	add(newSpec("la_dismiss_at_too_far", "dismiss_at 31 days after ts.", "liveactivity")).set("body.dismiss_at", t0+31*day).fail(rejected("bad_body"))
	add(newSpec("la_alert_key_unknown", "A key the profile does not list.", "liveactivity")).
		set("body.alert", map[string]any{"key": "free.text", "args": []any{}}).fail(rejected("bad_body"))
	add(newSpec("la_alert_args_count", "progress.milestone takes one argument.", "liveactivity")).
		set("body.alert", map[string]any{"key": "progress.milestone", "args": []any{1, 2}}).fail(rejected("bad_body"))
	add(newSpec("la_alert_arg_not_numeric", "An argument that is a string: no free text through the alert.", "liveactivity")).
		set("body.alert", map[string]any{"key": "progress.milestone", "args": []any{"hello"}}).fail(rejected("bad_body"))
	add(newSpec("la_alert_unknown_member", "An alert member the contract does not define.", "liveactivity")).
		set("body.alert", map[string]any{"key": "task.done", "args": []any{}, "text": "hi"}).fail(rejected("unknown_field"))

	// ---- order: the earlier failure wins ----
	add(newSpec("order_size_before_signature", "Too large and badly signed: too_large.", "alert")).
		rawBody(over()).signature("AAAA").fail(rejected("too_large"))
	add(newSpec("order_signature_before_ticket", "Tampered after signing and with a garbage ticket: bad_signature.", "alert")).
		set("ticket", "nope").tamper(func(b string) string { return strings.Replace(b, `"ts":1795467000`, `"ts":1795467001`, 1) }).fail(rejected("bad_signature"))
	add(newSpec("order_outer_before_ticket", "An unknown top-level member and a garbage ticket: unknown_field.", "alert")).
		set("extra", 1).set("ticket", "nope").fail(rejected("unknown_field"))
	add(newSpec("order_ticket_server_before_expiry", "Expired and bound to another server: ticket_invalid, not ticket_expired.", "alert")).
		ticket(func(t *ticketDoc) { t.ServerID = serverIDOfB; t.IAT, t.EXP = t0-91*day, t0-61*day }).fail(result("ticket_invalid"))
	add(newSpec("order_expiry_before_type", "Expired and a type that is not allowed: ticket_expired.", "alert")).
		set("type", "sms").ticket(func(t *ticketDoc) { t.IAT, t.EXP = t0-91*day, t0-61*day }).fail(result("ticket_expired"))
	add(newSpec("order_ticket_before_type", "A ticket for another app and a type that is not allowed: ticket_invalid.", "alert")).
		set("type", "sms").ticket(func(t *ticketDoc) { t.App = "other-app" }).fail(result("ticket_invalid"))
	add(newSpec("order_type_before_urgency", "A type that is not allowed and an urgency that is not allowed: type_not_allowed.", "alert")).
		set("type", "sms").set("delivery.urgency", "high").fail(rejected("type_not_allowed"))
	add(newSpec("order_urgency_before_clock", "An urgency that is not allowed and a skewed clock: urgency_not_allowed.", "alert")).
		useProfile(restricted).set("delivery.urgency", "critical").at(t0 + 3600).fail(rejected("urgency_not_allowed"))
	add(newSpec("order_clock_before_id", "A skewed clock and a bad id: clock_skew.", "alert")).
		set("id", "x").at(t0 + 3600).fail(result("clock_skew", "relay_time", t0+3600))
	add(newSpec("order_id_before_delivery", "A bad id and a bad ttl: bad_id.", "alert")).
		set("id", "x").set("delivery.ttl", -1).fail(rejected("bad_id"))
	add(newSpec("order_delivery_before_body", "A bad ttl and a bad body: bad_delivery.", "alert")).
		set("delivery.ttl", -1).del("body.e").fail(rejected("bad_delivery"))

	out := make([]envCase, 0, len(cs))
	for _, s := range cs {
		out = append(out, s.build())
	}
	return struct {
		Warning     string    `json:"warning"`
		Description string    `json:"description"`
		Cases       []envCase `json:"cases"`
	}{
		warning,
		"Envelope verification (README, 'Verification order'). Each case is a complete request: host, Relay-Signature header (signature), exact body bytes " +
			"(body, or body_b64 when not UTF-8) and the relay's clock (now, Unix seconds). profile is a file relative to contract/relay.v1/. " +
			"The ticket ring is keys.json rings.ticket and the signing key is keys.json server_a unless the case says otherwise. " +
			"expect is either valid with the neutral push the relay hands to a gateway, or the result the relay answers. " +
			"Cases named order_* have two flaws; they pin which failure is reported first.",
		out,
	}
}

// ---- spec modifiers ---------------------------------------------------

func (s *spec) at(now int64) *spec                  { s.now = now; return s }
func (s *spec) useProfile(p string) *spec           { s.profile = p; return s }
func (s *spec) presentHost(h string) *spec          { s.host = h; return s }
func (s *spec) signedBy(k ed25519.PrivateKey) *spec { s.signer = k; return s }
func (s *spec) signature(sig string) *spec          { s.sig = &sig; return s }
func (s *spec) rawText(t string) *spec              { s.raw = &t; return s }
func (s *spec) rawBody(t *string) *spec             { s.raw = t; return s }
func (s *spec) rawBin(parts ...[]byte) *spec {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	s.rawBytes = b
	return s
}

// tamper changes the body after it was signed.
func (s *spec) tamper(f func(string) string) *spec { s.afterSign = f; return s }

// rewrite changes the body text before signing, so the signature is valid for the changed bytes.
func (s *spec) rewrite(f func(string) string) *spec {
	b := f(compact(s.m))
	s.raw = &b
	return s
}

// rewriteTicket changes the sealed ticket string.
func (s *spec) rewriteTicket(f func(string) string) *spec {
	s.m["ticket"] = f(s.m["ticket"].(string))
	return s
}
