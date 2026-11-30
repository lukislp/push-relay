// Command package writes the deployment zip of a relay function: the relay binary under
// the name "bootstrap" and the profile of the app at the path the function's
// RELAY_PROFILE_PATH names. The zip is reproducible: entries are sorted, carry a fixed time
// and fixed modes, so the same inputs give the same bytes and the same hash.
//
// Usage:
//
//	go run ./tools/package -binary bootstrap -profile profiles/app.json \
//	    -profile-path /var/task/profiles/app.json -out relay.zip
//
// It prints TF_VAR_package_path and TF_VAR_package_hash (base64 SHA-256, the form the
// provider expects) as KEY=VALUE lines, ready to append to the environment of a workflow.
package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// taskRoot is the directory a Lambda function's package is unpacked to; the profile path of a
// function may be written absolute below it.
const taskRoot = "/var/task/"

// maxInput bounds what is read from a file: a binary of a few megabytes and a small profile.
const maxInput = 256 << 20

// zipTime is the fixed modification time of every entry.
var zipTime = time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC)

// entryName turns the value of RELAY_PROFILE_PATH into the name of the zip entry. A path below
// /var/task is written relative to it. Anything else absolute, a path that climbs out with "..",
// an empty path and a path that would replace the binary are refused.
func entryName(profilePath string) (string, error) {
	p := strings.TrimPrefix(profilePath, taskRoot)
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") || strings.ContainsRune(p, 0) {
		return "", errors.New("the profile path must be relative to the package root (or below " + taskRoot + ")")
	}
	clean := path.Clean(p)
	if clean != p || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("the profile path must be a clean relative path without \"..\"")
	}
	if clean == "bootstrap" {
		return "", errors.New("the profile path must not be the name of the binary")
	}
	return clean, nil
}

type entry struct {
	name string
	mode os.FileMode
	data []byte
}

func readBounded(file string) ([]byte, error) {
	f, err := os.Open(file) //nolint:gosec // paths come from the build script, not from input
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInput || len(b) == 0 {
		return nil, fmt.Errorf("%s is empty or larger than %d bytes", filepath.Base(file), maxInput)
	}
	return b, nil
}

// build writes the zip and returns its base64 SHA-256.
func build(binary, profile, profilePath, out string) (string, error) {
	name, err := entryName(profilePath)
	if err != nil {
		return "", err
	}
	bin, err := readBounded(binary)
	if err != nil {
		return "", err
	}
	prof, err := readBounded(profile)
	if err != nil {
		return "", err
	}
	entries := []entry{{"bootstrap", 0o755, bin}, {name, 0o644, prof}}
	if entries[1].name < entries[0].name {
		entries[0], entries[1] = entries[1], entries[0]
	}

	f, err := os.Create(out) //nolint:gosec // the output path comes from the build script
	if err != nil {
		return "", err
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: zipTime}
		h.SetMode(e.mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			_ = f.Close()
			return "", err
		}
		if _, err := w.Write(e.data); err != nil {
			_ = f.Close()
			return "", err
		}
	}
	if err := zw.Close(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	zipped, err := os.ReadFile(out) //nolint:gosec // the file written above
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(zipped)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

func main() {
	binary := flag.String("binary", "", "the relay binary, linux/arm64, to be stored as bootstrap")
	profile := flag.String("profile", "", "the app profile file")
	profilePath := flag.String("profile-path", "", "the value of RELAY_PROFILE_PATH: where the profile lies in the package")
	out := flag.String("out", "", "the zip to write")
	flag.Parse()
	if *binary == "" || *profile == "" || *profilePath == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "package: -binary, -profile, -profile-path and -out are required")
		os.Exit(2)
	}
	hash, err := build(*binary, *profile, *profilePath, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "package:", err)
		os.Exit(1)
	}
	abs, err := filepath.Abs(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "package:", err)
		os.Exit(1)
	}
	fmt.Printf("TF_VAR_package_path=%s\nTF_VAR_package_hash=%s\n", abs, hash)
}
