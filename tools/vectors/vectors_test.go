package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const vectorsDir = "../../contract/relay.v1/vectors"

// TestCheckedInVectorsEqualTheGeneratorOutput fails when a vector file was edited
// by hand or the generator changed without regenerating: the files are the
// contract, so they must be exactly what the generator writes.
func TestCheckedInVectorsEqualTheGeneratorOutput(t *testing.T) {
	want := generate()
	for name, data := range want {
		got, err := os.ReadFile(filepath.Join(vectorsDir, name)) //nolint:gosec // fixed directory, names from the generator
		if err != nil {
			t.Fatalf("%s: %v (run: go run ./tools/vectors)", name, err)
		}
		if !bytes.Equal(got, data) {
			t.Errorf("%s differs from the generator output (run: go run ./tools/vectors)", name)
		}
	}
	entries, err := os.ReadDir(vectorsDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := want[e.Name()]; !ok {
			t.Errorf("%s is checked in but the generator does not produce it", e.Name())
		}
	}
}

func TestGeneratorIsDeterministic(t *testing.T) {
	a, b := generate(), generate()
	for name := range a {
		if !bytes.Equal(a[name], b[name]) {
			t.Errorf("%s differs between two runs", name)
		}
	}
}

// TestEveryKeyIsLabelledTestOnly keeps the warning in every vector file, since a
// vector key must never be mistaken for a real one.
func TestEveryKeyIsLabelledTestOnly(t *testing.T) {
	for name, data := range generate() {
		if !strings.Contains(string(data), `"warning": "TEST ONLY.`) {
			t.Errorf("%s lacks the TEST ONLY warning", name)
		}
	}
}

// TestContentVectorsDecryptWithTheReferenceImplementation checks the content
// encryption vectors, which internal/core does not consume because the relay
// never decrypts, against the reference implementation in ref.go.
func TestContentVectorsDecryptWithTheReferenceImplementation(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(vectorsDir, "content.json")) //nolint:gosec // fixed path
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Encrypt []map[string]any `json:"encrypt"`
		Fail    []map[string]any `json:"decrypt_fail"`
		Reject  []map[string]any `json:"reader_reject"`
		Refuse  string           `json:"refuse_plaintext_json"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	str := func(m map[string]any, k string) string { return m[k].(string) }
	for _, c := range raw.Encrypt {
		key, _ := hex.DecodeString(str(c, "key_hex"))
		plain, err := refContentDecrypt(key, str(c, "app_id"), str(c, "type"), str(c, "kid"), str(c, "e"))
		if err != nil {
			t.Errorf("%s: %v", str(c, "name"), err)
			continue
		}
		if int(c["padded_length"].(float64)) != len(plain) || len(plain)%256 != 0 || len(plain) > 2560 {
			t.Errorf("%s: padded length %d is not a multiple of 256 within the limit", str(c, "name"), len(plain))
		}
		if string(bytes.TrimRight(plain, " ")) != str(c, "plaintext_json") {
			t.Errorf("%s: plaintext differs after removing the padding", str(c, "name"))
		}
		var v map[string]any
		if err := json.Unmarshal(plain, &v); err != nil {
			t.Errorf("%s: padded plaintext is not parseable JSON: %v", str(c, "name"), err)
		}
		aad, _ := hex.DecodeString(str(c, "aad_hex"))
		if string(aad) != str(c, "app_id")+"\x00"+str(c, "type")+"\x00"+str(c, "kid") {
			t.Errorf("%s: aad_hex is not app_id 00 type 00 kid", str(c, "name"))
		}
		// Every positive case is a content a reader accepts: id present, title or body present.
		if err := refContentReadable(plain); err != nil {
			t.Errorf("%s: the plaintext breaks the layout: %v", str(c, "name"), err)
		}
	}
	if len(raw.Encrypt) < 7 {
		t.Errorf("%d positive content cases: the layout is not covered", len(raw.Encrypt))
	}
	maxCase := false
	for _, c := range raw.Encrypt {
		if str(c, "name") == "maximum" {
			maxCase = len(str(c, "plaintext_json")) == 2560
		}
	}
	if !maxCase {
		t.Error("the maximum case is not a plaintext of exactly 2560 bytes")
	}
	if len(raw.Reject) < 8 {
		t.Errorf("%d reader_reject cases", len(raw.Reject))
	}
	for _, c := range raw.Reject {
		key, _ := hex.DecodeString(str(c, "key_hex"))
		plain, err := refContentDecrypt(key, str(c, "app_id"), str(c, "type"), str(c, "kid"), str(c, "e"))
		if err != nil {
			t.Errorf("%s: a reader_reject case must authenticate (only its layout is wrong): %v", str(c, "name"), err)
			continue
		}
		if string(bytes.TrimRight(plain, " ")) != str(c, "plaintext_json") {
			t.Errorf("%s: plaintext differs after removing the padding", str(c, "name"))
		}
		if refContentReadable(plain) == nil {
			t.Errorf("%s: the reference reader accepts a plaintext a reader must refuse", str(c, "name"))
		}
	}
	for _, c := range raw.Fail {
		key, _ := hex.DecodeString(str(c, "key_hex"))
		if _, err := refContentDecrypt(key, str(c, "app_id"), str(c, "type"), str(c, "kid"), str(c, "e")); err == nil {
			t.Errorf("%s: decryption succeeded, it must fail", str(c, "name"))
		}
	}
	if _, err := padContent([]byte(raw.Refuse)); err == nil {
		t.Error("the over-limit plaintext was padded; it must be refused")
	}
}

// TestTheReferenceReaderAcceptsAndRefusesWhatTheLayoutSays is the control of the content
// vectors: the reader behind them is neither too lenient nor too strict.
func TestTheReferenceReaderAcceptsAndRefusesWhatTheLayoutSays(t *testing.T) {
	id := `"id":"` + envelopeID + `"`
	accept := []string{
		`{"title":"a",` + id + `}`, `{"body":"b",` + id + `}`, `{"title":"a","body":"b",` + id + `}`,
		`{"body":"b",` + id + `,"extra":{"x":[1,2,{"y":1}]}}`,
		`{"body":"b",` + id + `}   `,
	}
	refuse := map[string]string{
		"no id":                `{"title":"a","body":"b"}`,
		"id number":            `{"title":"a","id":1}`,
		"id short":             `{"title":"a","id":"abc"}`,
		"neither":              `{` + id + `}`,
		"title number":         `{"title":1,` + id + `}`,
		"body array":           `{"body":[],` + id + `}`,
		"null member":          `{"body":"b","title":null,` + id + `}`,
		"duplicate":            `{"body":"b","body":"c",` + id + `}`,
		"nested duplicate":     `{"body":"b",` + id + `,"x":{"a":1,"a":2}}`,
		"not an object":        `["a"]`,
		"two values":           `{"body":"b",` + id + `}{}`,
		"invalid utf8":         "{\"body\":\"\xff\"," + id + `}`,
		"too deep":             `{"body":"b",` + id + `,"x":` + strings.Repeat("[", 17) + strings.Repeat("]", 17) + `}`,
		"over the size limit":  `{"body":"` + strings.Repeat("a", 2560) + `",` + id + `}`,
		"empty":                ``,
		"id with other casing": `{"body":"b","ID":"` + envelopeID + `"}`,
	}
	for _, s := range accept {
		if err := refContentReadable([]byte(s)); err != nil {
			t.Errorf("refused %q: %v", s, err)
		}
	}
	for name, s := range refuse {
		if refContentReadable([]byte(s)) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPaddingIsUnambiguous(t *testing.T) {
	for _, n := range []int{11, 255, 256, 257, 2560} {
		plain := []byte(`{"a":"` + strings.Repeat("x", n-8) + `"}`)
		padded, err := padContent(plain)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if len(padded)%256 != 0 || !bytes.HasPrefix(padded, plain) || len(bytes.TrimRight(padded, " ")) != len(plain) {
			t.Errorf("%d bytes: padding is not trailing spaces up to a multiple of 256", n)
		}
		var v map[string]string
		if err := json.Unmarshal(padded, &v); err != nil {
			t.Errorf("%d bytes: padded text is not parseable: %v", n, err)
		}
	}
	if _, err := padContent([]byte(`{"a":"` + strings.Repeat("x", 2560) + `"}`)); err == nil {
		t.Error("an over-limit plaintext must be refused")
	}
	if _, err := padContent([]byte(`[1]`)); err == nil {
		t.Error("a non-object plaintext must be refused")
	}
}
