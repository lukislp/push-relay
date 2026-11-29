package core

import (
	"errors"
	"strings"
	"testing"
)

func mustSpec(t *testing.T, fields string) FieldSpec {
	t.Helper()
	spec, err := parseFieldSpec([]byte(fields), "test")
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestFieldSpecValidatesEveryKind(t *testing.T) {
	spec := mustSpec(t, `[
	  {"name":"n","kind":"integer","required":true,"min":-5,"max":5},
	  {"name":"x","kind":"number","min":0,"max":1},
	  {"name":"free","kind":"number"},
	  {"name":"b","kind":"boolean"},
	  {"name":"e","kind":"enum","values":["a","b"]},
	  {"name":"t","kind":"free_text","max_length":4}
	]`)
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"required only", `{"n":0}`, true},
		{"all members", `{"n":5,"x":0.5,"free":-1e9,"b":true,"e":"b","t":"abcd"}`, true},
		{"integer at the minimum", `{"n":-5}`, true},
		{"free text of multi-byte characters counts characters", `{"n":0,"t":"äöüß"}`, true},
		{"required missing", `{"b":true}`, false},
		{"duplicate member", `{"n":0,"n":1}`, false},
		{"invalid UTF-8 in free text", "{\"n\":0,\"t\":\"\xff\"}", false},
		{"unknown member", `{"n":0,"z":1}`, false},
		{"member name case", `{"N":0}`, false},
		{"integer above max", `{"n":6}`, false},
		{"integer below min", `{"n":-6}`, false},
		{"integer with fraction", `{"n":1.0}`, false},
		{"integer as string", `{"n":"1"}`, false},
		{"number above max", `{"n":0,"x":1.01}`, false},
		{"number as string", `{"n":0,"x":"0.5"}`, false},
		{"boolean as string", `{"n":0,"b":"true"}`, false},
		{"boolean as number", `{"n":0,"b":1}`, false},
		{"enum outside the list", `{"n":0,"e":"c"}`, false},
		{"enum as number", `{"n":0,"e":1}`, false},
		{"free text too long", `{"n":0,"t":"abcde"}`, false},
		{"free text with a line feed", `{"n":0,"t":"a\nb"}`, false},
		{"free text with DEL", `{"n":0,"t":"a\u007fb"}`, false},
		{"null member", `{"n":null}`, false},
		{"not an object", `[]`, false},
	}
	for _, tt := range tests {
		err := spec.Validate([]byte(tt.in))
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, ok = %v", tt.name, err, tt.ok)
		}
		if err != nil && err != ReasonBadState {
			t.Errorf("%s: a failure must be ReasonBadState and carry no input, got %v", tt.name, err)
		}
	}
}

func TestEmptyFieldSpecAcceptsOnlyTheEmptyObject(t *testing.T) {
	spec := mustSpec(t, `[]`)
	if spec.Validate([]byte(`{}`)) != nil || spec.Validate([]byte(`{"a":1}`)) == nil {
		t.Error("an empty spec admits nothing")
	}
}

func TestParseFieldSpecRejectsBadDefinitions(t *testing.T) {
	tests := map[string]string{
		"not an array":                  `{}`,
		"item not an object":            `[1]`,
		"missing name":                  `[{"kind":"boolean"}]`,
		"name starting with a digit":    `[{"name":"1a","kind":"boolean"}]`,
		"name with a dash":              `[{"name":"a-b","kind":"boolean"}]`,
		"missing kind":                  `[{"name":"a"}]`,
		"unknown kind":                  `[{"name":"a","kind":"object"}]`,
		"duplicate name":                `[{"name":"a","kind":"boolean"},{"name":"a","kind":"boolean"}]`,
		"unknown member":                `[{"name":"a","kind":"boolean","default":true}]`,
		"required not boolean":          `[{"name":"a","kind":"boolean","required":"yes"}]`,
		"integer without bounds":        `[{"name":"a","kind":"integer"}]`,
		"integer min above max":         `[{"name":"a","kind":"integer","min":2,"max":1}]`,
		"integer bound as fraction":     `[{"name":"a","kind":"integer","min":0.5,"max":1}]`,
		"number min above max":          `[{"name":"a","kind":"number","min":2,"max":1}]`,
		"number bound as string":        `[{"name":"a","kind":"number","min":"0"}]`,
		"enum without values":           `[{"name":"a","kind":"enum"}]`,
		"enum empty values":             `[{"name":"a","kind":"enum","values":[]}]`,
		"enum duplicate values":         `[{"name":"a","kind":"enum","values":["x","x"]}]`,
		"enum empty value":              `[{"name":"a","kind":"enum","values":[""]}]`,
		"enum too many values":          `[{"name":"a","kind":"enum","values":[` + strings.TrimSuffix(strings.Repeat(`"v",`, 65), ",") + `]}]`,
		"free_text without max_length":  `[{"name":"a","kind":"free_text"}]`,
		"free_text max_length zero":     `[{"name":"a","kind":"free_text","max_length":0}]`,
		"free_text max_length too long": `[{"name":"a","kind":"free_text","max_length":257}]`,
		"values on an integer":          `[{"name":"a","kind":"integer","min":0,"max":1,"values":["x"]}]`,
		"max_length on a boolean":       `[{"name":"a","kind":"boolean","max_length":3}]`,
		"min on an enum":                `[{"name":"a","kind":"enum","values":["x"],"min":0}]`,
	}
	for name, doc := range tests {
		if _, err := parseFieldSpec([]byte(doc), "test"); !errors.Is(err, ErrProfile) {
			t.Errorf("%s: got %v, want ErrProfile", name, err)
		}
	}
	var many []string
	for i := 0; i <= maxSpecFields; i++ {
		many = append(many, `{"name":"f`+string(rune('a'+i%26))+string(rune('a'+i/26))+`","kind":"boolean"}`)
	}
	if _, err := parseFieldSpec([]byte("["+strings.Join(many, ",")+"]"), "test"); err == nil {
		t.Error("more than the maximum number of fields was accepted")
	}
}
