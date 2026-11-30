package keys

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

// Every key here is TEST ONLY: a repeated byte.
func key32(b byte) []byte { return bytes.Repeat([]byte{b}, core.KeyLen) }

func text32(b byte) string { return base64.StdEncoding.EncodeToString(key32(b)) }

const pem = "-----BEGIN PRIVATE KEY-----\nTEST-ONLY-NOT-A-KEY\n-----END PRIVATE KEY-----\n"

// nonCanonical returns another spelling of the same 32 bytes: the last data character
// carries four unused bits, which must be zero; this sets one of them.
func nonCanonical(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	i := strings.IndexByte(alphabet, s[42])
	return s[:42] + string(alphabet[i+1]) + s[43:]
}

// source is what both adapters must satisfy; the tests below run against each.
type source interface {
	Keys(ctx context.Context, keyType string) (map[string][]byte, error)
}

var (
	_ ports.KeySource = (*Env)(nil)
	_ ports.KeySource = (*File)(nil)
)

func envSource(vars ...string) source {
	return NewEnv(func() []string { return append([]string{"PATH=/bin", "RELAY_KEY_OTHER=x"}, vars...) })
}

func fileSource(t *testing.T, files map[string]string) source {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := NewFile(root)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// both runs one case against the env and the file adapter, built from the same keys.
func both(t *testing.T, keys map[string]map[string]string, run func(t *testing.T, s source)) {
	t.Helper()
	var vars []string
	files := map[string]string{}
	for typ, kids := range keys {
		for kid, val := range kids {
			vars = append(vars, EnvPrefix+strings.ToUpper(strings.ReplaceAll(typ, "-", "_"))+"__"+kid+"="+val)
			files[typ+"/"+kid] = val
		}
	}
	t.Run("env", func(t *testing.T) { run(t, envSource(vars...)) })
	t.Run("file", func(t *testing.T) { run(t, fileSource(t, files)) })
}

func TestBothSourcesReturnEveryKidOfTheTypeAndNothingElse(t *testing.T) {
	both(t, map[string]map[string]string{
		"ticket":    {"20261201-1": text32(1), "20261201-2": text32(2)},
		"challenge": {"k1": text32(3)},
	}, func(t *testing.T, s source) {
		got, err := s.Keys(context.Background(), "ticket")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || !bytes.Equal(got["20261201-1"], key32(1)) || !bytes.Equal(got["20261201-2"], key32(2)) {
			t.Fatalf("keys of the ticket type wrong: %d entries", len(got))
		}
		got, err = s.Keys(context.Background(), "challenge")
		if err != nil || len(got) != 1 || !bytes.Equal(got["k1"], key32(3)) {
			t.Fatalf("keys of the challenge type wrong: %v", err)
		}
	})
}

func TestBothSourcesNameTheTypeWithAHyphenLikeTheRunbook(t *testing.T) {
	both(t, map[string]map[string]string{"device-ref": {"k1": text32(9)}}, func(t *testing.T, s source) {
		got, err := s.Keys(context.Background(), "device-ref")
		if err != nil || !bytes.Equal(got["k1"], key32(9)) {
			t.Fatalf("device-ref not found: %v", err)
		}
	})
}

func TestBothSourcesHandProviderKeysOverVerbatim(t *testing.T) {
	both(t, map[string]map[string]string{"apns-production": {"ABC123DEFG": pem}}, func(t *testing.T, s source) {
		got, err := s.Keys(context.Background(), "apns-production")
		if err != nil {
			t.Fatal(err)
		}
		want := pem
		if _, isFile := s.(*File); isFile {
			want = strings.TrimSuffix(pem, "\n") // a file's final line feed is tolerated and dropped
		}
		if string(got["ABC123DEFG"]) != want {
			t.Fatalf("provider key changed: %q", got["ABC123DEFG"])
		}
	})
}

func TestBothSourcesRefuseAMalformedSymmetricKeyWithoutQuotingIt(t *testing.T) {
	good := text32(5)
	bad := map[string]string{
		"too short":                 base64.StdEncoding.EncodeToString(key32(5)[:31]),
		"too long":                  base64.StdEncoding.EncodeToString(append(key32(5), 0)),
		"url alphabet":              strings.NewReplacer("+", "-", "/", "_").Replace(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb, 0xff, 0xbf}, 11)[:32])),
		"no padding":                strings.TrimRight(good, "="),
		"raw bytes":                 string(key32(5)),
		"hex":                       strings.Repeat("ab", 32),
		"empty":                     "",
		"surrounding space":         " " + good,
		"embedded line feed":        good[:20] + "\n" + good[20:],
		"non-canonical trailing":    nonCanonical(good),
		"two keys in one":           good + good,
		"trailing text after a key": good + "x",
	}
	for name, val := range bad {
		both(t, map[string]map[string]string{"ticket": {"k1": val}}, func(t *testing.T, s source) {
			_, err := s.Keys(context.Background(), "ticket")
			if err == nil {
				t.Fatalf("%s: accepted", name)
			}
			if !errors.Is(err, ErrBadKey) {
				t.Fatalf("%s: err = %v, want ErrBadKey", name, err)
			}
			for _, leak := range []string{val, good, strings.Repeat("ab", 32)} {
				if leak != "" && strings.Contains(err.Error(), leak) {
					t.Fatalf("%s: the error quotes the value", name)
				}
			}
		})
	}
}

func TestBothSourcesRefuseABadKeyId(t *testing.T) {
	for _, kid := range []string{"a.b", "a b", strings.Repeat("a", 33)} {
		both(t, map[string]map[string]string{"ticket": {kid: text32(1)}}, func(t *testing.T, s source) {
			if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrBadKID) {
				t.Fatalf("kid %q: err = %v, want ErrBadKID", kid, err)
			}
		})
	}
}

func TestBothSourcesSayNoKeysWhenThereAreNone(t *testing.T) {
	both(t, map[string]map[string]string{"challenge": {"k1": text32(1)}}, func(t *testing.T, s source) {
		_, err := s.Keys(context.Background(), "ticket")
		if !errors.Is(err, ports.ErrNoKeys) {
			t.Fatalf("err = %v, want ErrNoKeys", err)
		}
	})
}

func TestBothSourcesRefuseAMalformedKeyType(t *testing.T) {
	both(t, map[string]map[string]string{"ticket": {"k1": text32(1)}}, func(t *testing.T, s source) {
		for _, typ := range []string{"", "Ticket", "../ticket", "ticket/..", "a_b", "-a", "a-", "a--b", strings.Repeat("a", 65), "tick\x00et"} {
			if _, err := s.Keys(context.Background(), typ); !errors.Is(err, ErrBadKeyType) {
				t.Errorf("type %q: err = %v, want ErrBadKeyType", typ, err)
			}
		}
	})
}

func TestEnvDoesNotConfuseTypesWhoseNamesShareAPrefix(t *testing.T) {
	s := envSource(
		EnvPrefix+"DEVICE__k1="+text32(1),
		EnvPrefix+"DEVICE_REF__k1="+text32(2),
		EnvPrefix+"DEVICE_REF__k2="+text32(3),
	)
	got, err := s.Keys(context.Background(), "device-ref")
	if err != nil || len(got) != 2 || !bytes.Equal(got["k1"], key32(2)) {
		t.Fatalf("device-ref keys = %d entries, err %v", len(got), err)
	}
	// "device" is not a symmetric type, so its value is handed over as is.
	got, err = s.Keys(context.Background(), "device")
	if err != nil || len(got) != 1 {
		t.Fatalf("device keys = %d entries, err %v", len(got), err)
	}
}

func TestEnvRefusesTheSameVariableTwice(t *testing.T) {
	s := envSource(EnvPrefix+"TICKET__k1="+text32(1), EnvPrefix+"TICKET__k1="+text32(2))
	if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrBadKID) {
		t.Fatalf("err = %v, want ErrBadKID", err)
	}
}

func TestEnvKeepsTheKidCaseAndIgnoresOtherVariables(t *testing.T) {
	s := envSource(EnvPrefix+"TICKET__Ab_1="+text32(1), "RELAY_KEY_TICKET="+text32(2), "XRELAY_KEY_TICKET__k9="+text32(3))
	got, err := s.Keys(context.Background(), "ticket")
	if err != nil || len(got) != 1 || got["Ab_1"] == nil {
		t.Fatalf("got %d entries, err %v", len(got), err)
	}
}

func TestEnvReturnsCopiesTheCallerMayWipe(t *testing.T) {
	s := envSource(EnvPrefix + "TICKET__k1=" + text32(1))
	a, _ := s.Keys(context.Background(), "ticket")
	for i := range a["k1"] {
		a["k1"][i] = 0
	}
	b, _ := s.Keys(context.Background(), "ticket")
	if !bytes.Equal(b["k1"], key32(1)) {
		t.Fatal("wiping a returned key changed the source")
	}
}

func TestFileToleratesOneFinalLineFeedAndNothingElse(t *testing.T) {
	for name, content := range map[string]string{"lf": text32(1) + "\n", "crlf": text32(1) + "\r\n", "none": text32(1)} {
		s := fileSource(t, map[string]string{"ticket/k1": content})
		if _, err := s.Keys(context.Background(), "ticket"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	s := fileSource(t, map[string]string{"ticket/k1": text32(1) + "\n\n"})
	if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrBadKey) {
		t.Errorf("two line feeds: err = %v, want ErrBadKey", err)
	}
}

func TestFileIgnoresDotEntriesAndRefusesOtherStrays(t *testing.T) {
	s := fileSource(t, map[string]string{"ticket/k1": text32(1), "ticket/..data/k1": "ignored", "ticket/.hidden": "ignored"})
	if got, err := s.Keys(context.Background(), "ticket"); err != nil || len(got) != 1 {
		t.Fatalf("dot entries not ignored: %d entries, %v", len(got), err)
	}
	s = fileSource(t, map[string]string{"ticket/k1": text32(1), "ticket/sub/k2": text32(2)})
	if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrBadKey) {
		t.Fatalf("a directory among the keys: err = %v, want ErrBadKey", err)
	}
}

func TestFileRefusesAKeyFileThatGroupOrOthersCanRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not report POSIX permission bits")
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ticket"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "ticket", "k1")
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o666} {
		if err := os.WriteFile(p, []byte(text32(1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		s, _ := NewFile(root)
		if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrInsecureFile) {
			t.Errorf("mode %o: err = %v, want ErrInsecureFile", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o400, 0o600} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		s, _ := NewFile(root)
		if _, err := s.Keys(context.Background(), "ticket"); err != nil {
			t.Errorf("mode %o refused: %v", mode, err)
		}
	}
}

func TestFileFollowsALinkInsideTheRootAndRefusesOneLeavingIt(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	dir := filepath.Join(root, "ticket")
	if err := os.MkdirAll(filepath.Join(dir, "..data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "..data", "k1"), []byte(text32(1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "k1"), filepath.Join(dir, "k1")); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	s, _ := NewFile(root)
	if got, err := s.Keys(context.Background(), "ticket"); err != nil || len(got) != 1 {
		t.Fatalf("a link inside the root: %d entries, %v", len(got), err)
	}

	if err := os.WriteFile(filepath.Join(outside, "k2"), []byte(text32(2)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "k2"), filepath.Join(dir, "k2")); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	if _, err := s.Keys(context.Background(), "ticket"); err == nil {
		t.Fatal("a link that leaves the key directory was followed")
	}
}

func TestNewFileRefusesAMissingDirectory(t *testing.T) {
	if _, err := NewFile(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("a missing directory was accepted")
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFile(f); err == nil {
		t.Fatal("a plain file was accepted as the key directory")
	}
}

func TestFileSeesAKeyAddedAfterTheFirstRead(t *testing.T) {
	// A rotation adds a file; the source reads the directory on every call.
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ticket"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(kid string, b byte) {
		if err := os.WriteFile(filepath.Join(root, "ticket", kid), []byte(text32(b)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("k1", 1)
	s, _ := NewFile(root)
	if got, _ := s.Keys(context.Background(), "ticket"); len(got) != 1 {
		t.Fatal("first read wrong")
	}
	write("k2", 2)
	if got, _ := s.Keys(context.Background(), "ticket"); len(got) != 2 {
		t.Fatal("a rotation was not seen")
	}
}
