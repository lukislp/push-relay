package ssmkeys

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func lit(s string) []byte {
	b, _ := json.Marshal(s)
	return b
}

func TestSymmetricValueIsStandardBase64OfExactly32Bytes(t *testing.T) {
	key, enc := symKey(9)
	zeros := base64.StdEncoding.EncodeToString(make([]byte, 32))
	badPadBits := []byte(zeros)
	badPadBits[42] = 'B' // the last data character carries two bits that must be zero
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"32 bytes", enc, true},
		{"one trailing newline (openssl output)", enc + "\n", true},
		{"one trailing CRLF", enc + "\r\n", true},
		{"two trailing newlines", enc + "\n\n", false},
		{"trailing space", enc + " ", false},
		{"leading newline", "\n" + enc, false},
		{"leading space", " " + enc, false},
		{"interior newline", enc[:20] + "\n" + enc[20:], false},
		{"31 bytes", base64.StdEncoding.EncodeToString(make([]byte, 31)), false},
		{"33 bytes", base64.StdEncoding.EncodeToString(make([]byte, 33)), false},
		{"0 bytes", "", false},
		{"1 byte", "AA==", false},
		{"64 bytes", base64.StdEncoding.EncodeToString(make([]byte, 64)), false},
		{"url-safe alphabet", strings.NewReplacer("+", "-", "/", "_").Replace(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb, 0xff}, 16))), false},
		{"raw url encoding without padding", base64.RawStdEncoding.EncodeToString(key), false},
		{"non-zero padding bits", string(badPadBits), false},
		{"hex instead of base64", strings.Repeat("ab", 32), false},
		{"quoted", `"` + enc + `"`, false},
		{"NUL inside", enc[:10] + "\x00" + enc[11:], false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeValue(lit(tt.in), formatSymmetric)
			if tt.ok {
				if err != nil || !bytes.Equal(got, key) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err == nil || got != nil {
				t.Fatalf("accepted %q", tt.in)
			}
		})
	}
}

func TestSymmetricKeyOf31Or33BytesIsRefusedThroughKeys(t *testing.T) {
	for _, n := range []int{31, 33} {
		f := newFake(t)
		raw := make([]byte, n)
		f.push(page("", secure(pname("ticket", "a"), base64.StdEncoding.EncodeToString(raw))))
		s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
		if _, err := s.Keys(t.Context(), "ticket"); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%d bytes: err = %v", n, err)
		}
	}
}

func TestPEMValueMustBeOnePrivateKeyBlockOfSaneSize(t *testing.T) {
	good := testPEM('A')
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"block with trailing newline", good, true},
		{"surrounding white space", "\n  " + good + "\n\n", true},
		{"CRLF line endings", strings.ReplaceAll(good, "\n", "\r\n"), true},
		{"text before the block", "# my key\n" + good, false},
		{"text after the block", good + "tail", false},
		{"two blocks", good + good, false},
		{"public key block", strings.ReplaceAll(good, "PRIVATE KEY", "PUBLIC KEY"), false},
		{"RSA private key block", strings.ReplaceAll(good, "PRIVATE KEY", "RSA PRIVATE KEY"), false},
		{"EC private key block", strings.ReplaceAll(good, "PRIVATE KEY", "EC PRIVATE KEY"), false},
		{"encrypted key header", strings.Replace(good, "-----BEGIN PRIVATE KEY-----\n", "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n", 1), false},
		{"missing end line", strings.Split(good, "-----END")[0], false},
		{"bad base64 body", strings.Replace(good, "QUFB", "$$$$", 1), false},
		{"too small", "-----BEGIN PRIVATE KEY-----\nQUFB\n-----END PRIVATE KEY-----\n", false},
		{"too big", "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("QUFBQUFB\n", 1200) + "-----END PRIVATE KEY-----\n", false},
		{"empty", "", false},
		{"a base64 symmetric key", base64.StdEncoding.EncodeToString(make([]byte, 32)), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeValue(lit(tt.in), formatPEM)
			if tt.ok {
				if err != nil || string(got) != strings.TrimSpace(tt.in) {
					t.Fatalf("err = %v got %q", err, got)
				}
				return
			}
			if err == nil || got != nil {
				t.Fatalf("accepted")
			}
		})
	}
}

func TestJSONStringEscapesInValuesAreDecoded(t *testing.T) {
	// The service sends the newlines of a PEM as \n escapes; \u escapes of ASCII are legal too.
	got, err := unquoteASCII([]byte(`"a\nb\t\"\\\/A~"`))
	if err != nil || string(got) != "a\nb\t\"\\/A~" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range []string{`"é"`, `"😀"`, `"\x41"`, `"abc\"`, `"\u12"`, `"\u12G4"`, "\"\xc3\xa9\"", "\"a\x01b\"", `abc`, `"`, ``, `null`, `12`} {
		if _, err := unquoteASCII([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSanitizeCode(t *testing.T) {
	for in, want := range map[string]string{
		"AccessDeniedException":                           "AccessDeniedException",
		"com.amazon.coral.service#ThrottlingException":    "ThrottlingException",
		"ThrottlingException:http://internal.amazon.com/": "ThrottlingException",
		"aws.protocoltests#X:http://y":                    "X",
		"":                                                "",
		"Bad Code":                                        "",
		"Evil\nCode":                                      "",
		"a/b":                                             "",
		strings.Repeat("a", 65):                           "",
		strings.Repeat("a", 600):                          "",
		"#":                                               "",
		":x":                                              "",
	} {
		if got := sanitizeCode(in); got != want {
			t.Errorf("sanitizeCode(%q) = %q, want %q", clip(in), got, want)
		}
	}
}

func TestErrorSentinelsMatchByKindOnly(t *testing.T) {
	e := serviceError(400, "ThrottlingException")
	if !errors.Is(e, ErrThrottled) || errors.Is(e, ErrAccessDenied) || errors.Is(e, errors.New("x")) {
		t.Fatal("errors.Is does not match by kind")
	}
	if Retryable(errors.New("plain")) || Retryable(nil) {
		t.Error("a foreign error is retryable")
	}
	for k := KindInvalidConfig; k <= KindInvalidKey; k++ {
		if k.String() == "unknown" {
			t.Errorf("kind %d has no name", k)
		}
	}
}
