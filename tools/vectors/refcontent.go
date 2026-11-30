package main

// The reference reader of the content plaintext (README, section 9). Like ref.go it uses
// only the standard library and does not import internal/core.
//
// The plaintext is one JSON object with the members
//
//	title  string, optional
//	body   string, optional; at least one of title and body is present
//	id     string, required: the id of the envelope it travels in (22 characters, b64 of 16 bytes)
//
// Members it does not know are ignored. The JSON rules of README section 1 apply: valid
// UTF-8, one value, no duplicate member at any depth, no null member, at most 16 levels.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// refContentReadable reports whether a decrypted, padded plaintext is a content a reader accepts.
func refContentReadable(padded []byte) error {
	if len(padded) == 0 || len(padded) > maxPadded || !utf8.Valid(padded) || !json.Valid(padded) {
		return errors.New("not one JSON document of at most 2560 bytes")
	}
	if err := refStrict(padded, 0); err != nil {
		return err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(padded, &m); err != nil || m == nil {
		return errors.New("not an object")
	}
	var id string
	if raw, ok := m["id"]; !ok || json.Unmarshal(raw, &id) != nil || !validEnvelopeID(id) {
		return errors.New("id missing, not a string or not an envelope id")
	}
	present := 0
	for _, name := range []string{"title", "body"} {
		raw, ok := m[name]
		if !ok {
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return fmt.Errorf("%s is not a string", name)
		}
		present++
	}
	if present == 0 {
		return errors.New("neither title nor body")
	}
	return nil
}

func validEnvelopeID(s string) bool {
	if len(s) != 22 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == 16
}

// refStrict walks one JSON value: a duplicate member name, a null member and nesting beyond
// 16 levels are errors.
func refStrict(raw []byte, depth int) error {
	if depth > 16 {
		return errors.New("nested too deep")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		if d == '{' {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := k.(string)
			if seen[name] {
				return errors.New("duplicate member")
			}
			seen[name] = true
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if d == '{' && string(v) == "null" {
			return errors.New("null member")
		}
		if len(v) > 0 && (v[0] == '{' || v[0] == '[') {
			if err := refStrict(v, depth+1); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // the closing delimiter
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the value")
	}
	return nil
}
