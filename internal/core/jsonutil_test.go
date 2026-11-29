package core

import (
	"strings"
	"testing"
)

func TestCheckStrictJSON(t *testing.T) {
	deep := strings.Repeat("[", maxJSONDepth+2) + strings.Repeat("]", maxJSONDepth+2)
	tests := []struct {
		name string
		in   string
		want error
	}{
		{"object", `{"a":1,"b":[1,2,{"c":true}]}`, nil},
		{"same key in sibling objects", `{"a":{"x":1},"b":{"x":2}}`, nil},
		{"same key in array elements", `{"a":[{"x":1},{"x":2}]}`, nil},
		{"whitespace around", " \n{\"a\":1}\t ", nil},
		{"duplicate at top level", `{"a":1,"a":2}`, ReasonDuplicateKey},
		{"duplicate in nested object", `{"a":{"x":1,"x":2}}`, ReasonDuplicateKey},
		{"duplicate inside an array", `{"a":[{"x":1,"x":2}]}`, ReasonDuplicateKey},
		{"duplicate written with an escape", `{"a":1,"a":2}`, ReasonDuplicateKey},
		{"duplicate with identical values", `{"a":1,"a":1}`, ReasonDuplicateKey},
		{"empty input", ``, ReasonMalformed},
		{"trailing value", `{} {}`, ReasonMalformed},
		{"trailing garbage", `{}x`, ReasonMalformed},
		{"truncated", `{"a":`, ReasonMalformed},
		{"invalid UTF-8", "{\"a\":\"\xff\"}", ReasonMalformed},
		{"too deep", deep, ReasonMalformed},
		{"single quotes", `{'a':1}`, ReasonMalformed},
	}
	for _, tt := range tests {
		if got := checkStrictJSON([]byte(tt.in)); got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestDecodeObjectIsExactCaseAndRejectsUnknownAndNull(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want error
	}{
		{"known members", `{"a":1,"b":"x"}`, nil},
		{"empty object", `{}`, nil},
		{"unknown member", `{"c":1}`, ReasonUnknownField},
		{"different case", `{"A":1}`, ReasonUnknownField},
		{"null value", `{"a":null}`, ReasonMalformed},
		{"array", `[]`, ReasonMalformed},
		{"null document", `null`, ReasonMalformed},
		{"string", `"a"`, ReasonMalformed},
	}
	for _, tt := range tests {
		_, err := decodeObject([]byte(tt.in), "a", "b")
		if err != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, err, tt.want)
		}
	}
}

func TestObjectAccessorsReportAbsenceAndWrongTypesApart(t *testing.T) {
	o, err := decodeObject([]byte(`{"s":"x","i":5,"b":true,"bad":"1"}`), "s", "i", "b", "bad", "missing")
	if err != nil {
		t.Fatal(err)
	}
	if v, present, ok := o.str("s"); v != "x" || !present || !ok {
		t.Error("str of a string")
	}
	if _, present, ok := o.str("missing"); present || !ok {
		t.Error("str of an absent member must be absent and fine")
	}
	if _, present, ok := o.str("i"); !present || ok {
		t.Error("str of a number must be present and wrong")
	}
	if v, present, ok := o.integer("i"); v != 5 || !present || !ok {
		t.Error("integer of an integer")
	}
	if _, present, ok := o.integer("bad"); !present || ok {
		t.Error("integer of a string must be wrong")
	}
	if v, present, ok := o.boolean("b"); !v || !present || !ok {
		t.Error("boolean of true")
	}
	if _, present, ok := o.boolean("i"); !present || ok {
		t.Error("boolean of a number must be wrong")
	}
}

func TestParseIntegralAcceptsOnlyPlainIntegersInTheExactRange(t *testing.T) {
	tests := []struct {
		in   string
		want int64
		ok   bool
	}{
		{"0", 0, true}, {"7", 7, true}, {"-7", -7, true}, {" 42 ", 42, true},
		{"9007199254740992", 1 << 53, true}, {"-9007199254740992", -(1 << 53), true},
		{"9007199254740993", 0, false}, {"-9007199254740993", 0, false}, {"99999999999999999999", 0, false},
		{"-0", 0, false}, {"01", 0, false}, {"1.0", 0, false}, {"1e2", 0, false}, {"1E2", 0, false},
		{"+1", 0, false}, {"", 0, false}, {"-", 0, false}, {`"1"`, 0, false}, {"true", 0, false}, {"0x10", 0, false},
	}
	for _, tt := range tests {
		got, ok := parseIntegral([]byte(tt.in))
		if ok != tt.ok || (ok && got != tt.want) {
			t.Errorf("parseIntegral(%q) = %d, %v; want %d, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestParseFiniteNumber(t *testing.T) {
	for in, ok := range map[string]bool{
		"1": true, "-1.5": true, "1e3": true, "0": true,
		`"1"`: false, "true": false, "NaN": false, "Infinity": false, "inf": false, "1e999": false, "": false,
	} {
		if _, got := parseFiniteNumber([]byte(in)); got != ok {
			t.Errorf("parseFiniteNumber(%q) ok = %v, want %v", in, got, ok)
		}
	}
}

func TestDecodeB64IsStrictAboutAlphabetPaddingAndTrailingBits(t *testing.T) {
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"valid", "AAAA", true},
		{"url alphabet", "-_-_", true},
		{"padding", "AA==", false},
		{"standard alphabet plus", "++++", false},
		{"standard alphabet slash", "////", false},
		{"embedded line feed", "AA\nAA", false},
		{"embedded carriage return", "AA\rAA", false},
		{"embedded space", "AA AA", false},
		{"non-zero trailing bits", "AB", false},
		{"zero trailing bits", "AA", true},
		{"impossible length", "A", false},
		{"empty", "", false},
		{"over the cap", strings.Repeat("A", 17), false},
	}
	for _, tt := range tests {
		if _, ok := decodeB64(tt.in, 16); ok != tt.ok {
			t.Errorf("%s: decodeB64(%q) ok = %v, want %v", tt.name, tt.in, ok, tt.ok)
		}
	}
}

func TestCanonicalHexTokenLowersCaseAndChecksBounds(t *testing.T) {
	up := strings.ToUpper(testToken)
	if got, ok := canonicalHexToken(up, 32, 200); !ok || got != testToken {
		t.Errorf("upper-case token: %q, %v", got, ok)
	}
	for _, bad := range []string{"", testToken[:31], testToken[:30], "zz" + testToken[2:], testToken + "0", strings.Repeat("a", 202)} {
		if _, ok := canonicalHexToken(bad, 32, 200); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}
