package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

// FieldKind is the type of one field of a FieldSpec.
type FieldKind string

// The field kinds. The set is deliberately small: it is what a Live Activity
// needs, and nothing in it can carry free-form content except free_text, which a
// profile must opt into by name.
const (
	// KindInteger is a JSON integer within [Min, Max].
	KindInteger FieldKind = "integer"
	// KindNumber is a finite JSON number, optionally within [NumMin, NumMax].
	KindNumber FieldKind = "number"
	// KindBoolean is true or false.
	KindBoolean FieldKind = "boolean"
	// KindEnum is a string equal to one of Values.
	KindEnum FieldKind = "enum"
	// KindFreeText is a string of at most MaxLength characters.
	KindFreeText FieldKind = "free_text"
)

// Limits on a field specification, so a profile cannot be turned into a denial of service.
const (
	maxSpecFields     = 32
	maxEnumValues     = 64
	maxEnumValueChars = 64
	maxFreeTextChars  = 256
	maxFieldNameChars = 64
)

// Field describes one member of a Live Activity state or attributes object.
// Only the members that belong to Kind are set.
type Field struct {
	// Name is the member name, matched exactly (case included).
	Name string
	// Kind is the value type.
	Kind FieldKind
	// Required says whether the member must be present.
	Required bool
	// Min and Max bound a KindInteger value, inclusive.
	Min, Max int64
	// NumMin and NumMax optionally bound a KindNumber value, inclusive.
	NumMin, NumMax *float64
	// Values lists the accepted strings of a KindEnum.
	Values []string
	// MaxLength is the longest KindFreeText value in characters (Unicode code points).
	MaxLength int
}

// FieldSpec is an ordered, immutable list of fields: a deliberately small
// replacement for JSON Schema, because the core may use only the standard
// library and the standard library has no schema validator. An object
// satisfies the spec when it has no member the spec does not name, every
// required member is present, and every member's value fits its field.
type FieldSpec struct {
	fields []Field
}

// Fields returns a copy of the fields in order.
func (s FieldSpec) Fields() []Field {
	out := make([]Field, len(s.fields))
	for i, f := range s.fields {
		out[i] = f
		out[i].Values = append([]string(nil), f.Values...)
	}
	return out
}

// Len returns the number of fields.
func (s FieldSpec) Len() int { return len(s.fields) }

func (s FieldSpec) names() []string {
	names := make([]string, len(s.fields))
	for i, f := range s.fields {
		names[i] = f.Name
	}
	return names
}

// Validate checks one JSON object against the spec. raw must already have passed
// checkStrictJSON (the envelope's does); Validate screens it again, so a caller that
// skipped the screening cannot let a duplicate key through. The error is ReasonBadState
// and carries no part of the value.
func (s FieldSpec) Validate(raw []byte) error {
	if checkStrictJSON(raw) != nil {
		return ReasonBadState
	}
	members, err := decodeObject(raw, s.names()...)
	if err != nil {
		return ReasonBadState
	}
	for _, f := range s.fields {
		value, present := members[f.Name]
		if !present {
			if f.Required {
				return ReasonBadState
			}
			continue
		}
		if !f.accepts(value) {
			return ReasonBadState
		}
	}
	return nil
}

// accepts reports whether the raw JSON value fits the field.
func (f Field) accepts(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	switch f.Kind {
	case KindInteger:
		n, ok := parseIntegral(raw)
		return ok && n >= f.Min && n <= f.Max
	case KindNumber:
		n, ok := parseFiniteNumber(raw)
		if !ok || len(raw) == 0 || raw[0] == '"' {
			return false
		}
		return (f.NumMin == nil || n >= *f.NumMin) && (f.NumMax == nil || n <= *f.NumMax)
	case KindBoolean:
		return string(raw) == "true" || string(raw) == "false"
	case KindEnum:
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return false
		}
		for _, v := range f.Values {
			if s == v {
				return true
			}
		}
		return false
	case KindFreeText:
		var s string
		if json.Unmarshal(raw, &s) != nil || utf8.RuneCountInString(s) > f.MaxLength {
			return false
		}
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				return false
			}
		}
		return true
	}
	return false
}

// parseFieldSpec reads a JSON array of field definitions. context names the
// array in error messages ("liveactivity.state"). Messages hold names from the
// profile, which is configuration, never user data.
func parseFieldSpec(raw json.RawMessage, context string) (FieldSpec, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return FieldSpec{}, profileErr("%s must be an array", context)
	}
	if len(items) > maxSpecFields {
		return FieldSpec{}, profileErr("%s has more than %d fields", context, maxSpecFields)
	}
	seen := map[string]bool{}
	spec := FieldSpec{fields: make([]Field, 0, len(items))}
	for i, item := range items {
		f, err := parseField(item)
		if err != nil {
			return FieldSpec{}, profileErr("%s[%d]: %v", context, i, err)
		}
		if seen[f.Name] {
			return FieldSpec{}, profileErr("%s: field %q appears twice", context, f.Name)
		}
		seen[f.Name] = true
		spec.fields = append(spec.fields, f)
	}
	return spec, nil
}

func parseField(raw json.RawMessage) (Field, error) {
	o, err := decodeObject(raw, "name", "kind", "required", "min", "max", "values", "max_length")
	if err != nil {
		return Field{}, fmt.Errorf("not an object with known members (%v)", err)
	}
	var f Field
	name, present, ok := o.str("name")
	if !present || !ok || !isFieldName(name) {
		return Field{}, fmt.Errorf("name missing or invalid")
	}
	f.Name = name
	kind, present, ok := o.str("kind")
	if !present || !ok {
		return Field{}, fmt.Errorf("%q: kind missing", name)
	}
	f.Kind = FieldKind(kind)
	required, _, ok := o.boolean("required")
	if !ok {
		return Field{}, fmt.Errorf("%q: required must be a boolean", name)
	}
	f.Required = required

	// Which members each kind allows. Anything else is a mistake worth failing on.
	allowed := map[FieldKind][]string{
		KindInteger:  {"min", "max"},
		KindNumber:   {"min", "max"},
		KindBoolean:  {},
		KindEnum:     {"values"},
		KindFreeText: {"max_length"},
	}[f.Kind]
	if allowed == nil {
		return Field{}, fmt.Errorf("%q: unknown kind", name)
	}
	for _, m := range []string{"min", "max", "values", "max_length"} {
		if _, has := o[m]; has && !contains(allowed, m) {
			return Field{}, fmt.Errorf("%q: member %s does not apply to kind %s", name, m, f.Kind)
		}
	}

	switch f.Kind {
	case KindInteger:
		lo, hasLo, okLo := o.integer("min")
		hi, hasHi, okHi := o.integer("max")
		if !hasLo || !hasHi || !okLo || !okHi || lo > hi {
			return Field{}, fmt.Errorf("%q: integer needs integer min <= max", name)
		}
		f.Min, f.Max = lo, hi
	case KindNumber:
		for _, b := range []struct {
			name string
			dst  **float64
		}{{"min", &f.NumMin}, {"max", &f.NumMax}} {
			if v, has := o[b.name]; has {
				n, ok := parseFiniteNumber(v)
				if !ok || bytes.HasPrefix(bytes.TrimSpace(v), []byte(`"`)) {
					return Field{}, fmt.Errorf("%q: %s must be a finite number", name, b.name)
				}
				*b.dst = &n
			}
		}
		if f.NumMin != nil && f.NumMax != nil && *f.NumMin > *f.NumMax {
			return Field{}, fmt.Errorf("%q: min is above max", name)
		}
	case KindEnum:
		var values []string
		if json.Unmarshal(o["values"], &values) != nil || len(values) == 0 || len(values) > maxEnumValues {
			return Field{}, fmt.Errorf("%q: enum needs 1..%d values", name, maxEnumValues)
		}
		dup := map[string]bool{}
		for _, v := range values {
			if v == "" || len(v) > maxEnumValueChars || dup[v] || !utf8.ValidString(v) {
				return Field{}, fmt.Errorf("%q: enum values must be unique, non-empty and short", name)
			}
			dup[v] = true
		}
		f.Values = values
	case KindFreeText:
		n, has, ok := o.integer("max_length")
		if !has || !ok || n < 1 || n > maxFreeTextChars {
			return Field{}, fmt.Errorf("%q: free_text needs max_length 1..%d", name, maxFreeTextChars)
		}
		f.MaxLength = int(n)
	}
	return f, nil
}

func isFieldName(s string) bool {
	if len(s) == 0 || len(s) > maxFieldNameChars {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isLetter(c) && (i == 0 || (!isDigit(c) && c != '_')) {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
