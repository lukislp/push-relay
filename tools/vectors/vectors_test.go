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
