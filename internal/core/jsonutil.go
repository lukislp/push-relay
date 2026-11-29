package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"
)

// This file is the strict JSON layer. encoding/json is lenient in three ways
// that matter when a signed document must mean the same to every parser:
//
//   - it accepts duplicate object keys and keeps the last one;
//   - it matches struct fields case-insensitively;
//   - it replaces invalid UTF-8 with U+FFFD instead of failing.
//
// The edge worker and the relay each verify the same signed bytes and must never
// disagree about what they say. So every document is first screened by
// checkStrictJSON (valid UTF-8, one value, no duplicate keys at any depth) and
// then read through decodeObject (exact-case names, unknown names rejected,
// null rejected). Nothing in the core decodes into a struct directly.

// maxJSONDepth bounds nesting so a hostile document cannot exhaust the stack.
const maxJSONDepth = 16

// maxIntegral is the largest integer magnitude accepted from JSON: 2^53, the
// range in which every double is an exact integer, so a JavaScript peer and a
// Go peer read the same number.
const maxIntegral = 1 << 53

// checkStrictJSON verifies that data is exactly one valid JSON value in UTF-8
// with no duplicate object key at any depth. It returns ReasonMalformed or
// ReasonDuplicateKey.
func checkStrictJSON(data []byte) error {
	if !utf8.Valid(data) || !json.Valid(data) {
		return ReasonMalformed
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSON(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ReasonMalformed
	}
	return nil
}

// walkJSON consumes one value from dec, failing on a repeated key.
func walkJSON(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return ReasonMalformed
	}
	tok, err := dec.Token()
	if err != nil {
		return ReasonMalformed
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]struct{}{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return ReasonMalformed
			}
			key, ok := keyTok.(string)
			if !ok {
				return ReasonMalformed
			}
			if _, dup := seen[key]; dup {
				return ReasonDuplicateKey
			}
			seen[key] = struct{}{}
			if err := walkJSON(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkJSON(dec, depth+1); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // the closing delimiter
		return ReasonMalformed
	}
	return nil
}

// reasonOf returns the Reason carried by err, or ReasonMalformed for any other error.
func reasonOf(err error) Reason {
	var r Reason
	if errors.As(err, &r) {
		return r
	}
	return ReasonMalformed
}

// object is a decoded JSON object whose member names were checked against an
// allowed set. Its values stay raw until a typed accessor reads them.
type object map[string]json.RawMessage

// decodeObject decodes raw, which must be a JSON object that has passed
// checkStrictJSON, into an object. A member whose name is not in allowed
// (compared exactly, case included) yields ReasonUnknownField; a member whose
// value is null yields ReasonMalformed.
func decodeObject(raw []byte, allowed ...string) (object, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return nil, ReasonMalformed
	}
	for name, value := range members {
		known := false
		for _, a := range allowed {
			if name == a {
				known = true
				break
			}
		}
		if !known {
			return nil, ReasonUnknownField
		}
		if string(bytes.TrimSpace(value)) == "null" {
			return nil, ReasonMalformed
		}
	}
	return object(members), nil
}

// str reads member name as a string. present is false when the member is absent;
// ok is false when it is present with another JSON type.
func (o object) str(name string) (value string, present, ok bool) {
	raw, present := o[name]
	if !present {
		return "", false, true
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", true, false
	}
	return value, true, true
}

// integer reads member name as a JSON integer within +-2^53, without fraction
// or exponent.
func (o object) integer(name string) (value int64, present, ok bool) {
	raw, present := o[name]
	if !present {
		return 0, false, true
	}
	value, ok = parseIntegral(raw)
	return value, true, ok
}

// boolean reads member name as a JSON boolean.
func (o object) boolean(name string) (value, present, ok bool) {
	raw, present := o[name]
	if !present {
		return false, false, true
	}
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, true, true
	case "false":
		return false, true, true
	}
	return false, true, false
}

// parseIntegral parses a JSON number token that is an integer in +-2^53.
func parseIntegral(raw []byte) (int64, bool) {
	s := string(bytes.TrimSpace(raw))
	if !isPlainInteger(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > maxIntegral || n < -maxIntegral {
		return 0, false
	}
	return n, true
}

// isPlainInteger reports whether s matches -?(0|[1-9][0-9]*). "-0" is refused:
// it is the one integer with two spellings.
func isPlainInteger(s string) bool {
	if s == "" || s == "-0" {
		return false
	}
	i := 0
	if s[0] == '-' {
		i = 1
	}
	if i >= len(s) {
		return false
	}
	if s[i] == '0' && len(s) > i+1 {
		return false
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseFiniteNumber parses a JSON number token as a finite float64.
func parseFiniteNumber(raw []byte) (float64, bool) {
	f, err := strconv.ParseFloat(string(bytes.TrimSpace(raw)), 64)
	if err != nil || f != f || f > 1.7976931348623157e308 || f < -1.7976931348623157e308 {
		return 0, false
	}
	return f, true
}
