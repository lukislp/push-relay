package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func zipEntries(t *testing.T, file string) map[string]*zip.File {
	t.Helper()
	r, err := zip.OpenReader(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	out := map[string]*zip.File{}
	for _, f := range r.File {
		out[f.Name] = f
	}
	return out
}

func read(t *testing.T, f *zip.File) string {
	t.Helper()
	rc, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	b, _ := io.ReadAll(rc)
	return string(b)
}

func TestTheZipHoldsTheBinaryAsBootstrapAndTheProfileAtTheExpectedPath(t *testing.T) {
	dir := t.TempDir()
	bin := writeFile(t, dir, "relay", "ELF-not-really")
	prof := writeFile(t, dir, "p.json", `{"app_id":"x"}`)
	for _, profilePath := range []string{"profiles/x.json", "/var/task/profiles/x.json"} {
		out := filepath.Join(dir, "relay.zip")
		hash, err := build(bin, prof, profilePath, out)
		if err != nil {
			t.Fatal(err)
		}
		entries := zipEntries(t, out)
		if len(entries) != 2 {
			t.Fatalf("%q: %d entries, want bootstrap and the profile", profilePath, len(entries))
		}
		b, p := entries["bootstrap"], entries["profiles/x.json"]
		if b == nil || p == nil {
			t.Fatalf("%q: entries %v", profilePath, entries)
		}
		if b.Mode().Perm() != 0o755 || read(t, b) != "ELF-not-really" {
			t.Errorf("bootstrap: mode %v", b.Mode())
		}
		if p.Mode().Perm() != 0o644 || read(t, p) != `{"app_id":"x"}` {
			t.Errorf("profile: mode %v", p.Mode())
		}
		raw, _ := os.ReadFile(out) //nolint:gosec // the file written above
		sum := sha256.Sum256(raw)
		if hash != base64.StdEncoding.EncodeToString(sum[:]) {
			t.Error("the hash is not the base64 SHA-256 of the zip")
		}
	}
}

func TestTheSameInputsGiveTheSameBytes(t *testing.T) {
	dir := t.TempDir()
	bin := writeFile(t, dir, "relay", strings.Repeat("binary", 1000))
	prof := writeFile(t, dir, "p.json", `{"app_id":"x"}`)
	h1, err1 := build(bin, prof, "profiles/x.json", filepath.Join(dir, "a.zip"))
	h2, err2 := build(bin, prof, "profiles/x.json", filepath.Join(dir, "b.zip"))
	if err1 != nil || err2 != nil || h1 != h2 {
		t.Fatalf("hashes %q and %q (%v, %v)", h1, h2, err1, err2)
	}
	a, _ := os.ReadFile(filepath.Join(dir, "a.zip")) //nolint:gosec // test files
	b, _ := os.ReadFile(filepath.Join(dir, "b.zip")) //nolint:gosec // test files
	if !bytes.Equal(a, b) {
		t.Error("two builds differ")
	}
}

func TestAProfilePathThatCannotBeInThePackageIsRefused(t *testing.T) {
	dir := t.TempDir()
	bin := writeFile(t, dir, "relay", "b")
	prof := writeFile(t, dir, "p.json", "{}")
	for _, bad := range []string{"", "/etc/profile.json", "../p.json", "profiles/../../p.json", "a//b.json", "./p.json", "bootstrap", "p\\q.json", "/var/task/", "/var/task/../x"} {
		if _, err := build(bin, prof, bad, filepath.Join(dir, "x.zip")); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestAMissingOrEmptyInputIsAnError(t *testing.T) {
	dir := t.TempDir()
	empty := writeFile(t, dir, "empty", "")
	prof := writeFile(t, dir, "p.json", "{}")
	if _, err := build(filepath.Join(dir, "nope"), prof, "p.json", filepath.Join(dir, "x.zip")); err == nil {
		t.Error("a missing binary was accepted")
	}
	if _, err := build(empty, prof, "p.json", filepath.Join(dir, "x.zip")); err == nil {
		t.Error("an empty binary was accepted")
	}
}

// TestTheBuildScriptCrossBuildsTheRelayAndPacksIt runs the script the workflow runs: it
// builds ./cmd/relay for linux/arm64 and the result is a zip with bootstrap and the profile.
func TestTheBuildScriptCrossBuildsTheRelayAndPacksIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the script is for a POSIX shell; CI runs this test on Linux")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	dir := t.TempDir()
	cmd := exec.Command(bash, "../../infra/scripts/build-package.sh", "example-app", "/var/task/profiles/example-app.json", dir) //nolint:gosec // fixed test arguments
	source, err := filepath.Abs("../../contract/relay.v1/example-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	cmd.Env = append(os.Environ(), "PROFILE_SOURCE="+source)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "TF_VAR_package_hash=") {
		t.Fatalf("the script printed no hash:\n%s", out)
	}
	entries := zipEntries(t, filepath.Join(dir, "relay.zip"))
	if entries["bootstrap"] == nil || entries["profiles/example-app.json"] == nil || len(entries) != 2 {
		t.Fatalf("zip entries: %v", entries)
	}
	elf := read(t, entries["bootstrap"])
	if !strings.HasPrefix(elf, "\x7fELF") {
		t.Error("bootstrap is not an ELF binary")
	}
	if elf[18] != 0xb7 { // e_machine 183 = AArch64, little endian
		t.Errorf("bootstrap is not for arm64 (e_machine %#x)", elf[18])
	}
}
