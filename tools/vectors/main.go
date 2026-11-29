// Command vectors writes the language-neutral test vectors of the relay.v1
// contract into contract/relay.v1/vectors. Run it from the repository root:
//
//	go run ./tools/vectors
//
// The output is deterministic: every key and nonce derives from a fixed label.
// The tests in this package and in internal/core fail when the checked-in files
// differ from what this program writes.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	dir := flag.String("out", filepath.Join("contract", "relay.v1", "vectors"), "directory to write the vector files to")
	flag.Parse()
	if err := os.MkdirAll(*dir, 0o750); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for name, data := range generate() {
		if err := os.WriteFile(filepath.Join(*dir, name), data, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
