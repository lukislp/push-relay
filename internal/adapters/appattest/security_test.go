package appattest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The embedded root.

const (
	// appleRootSource is where the file was downloaded from.
	appleRootSource = "https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem"
	// appleRootFingerprint is the SHA-256 of the certificate's DER encoding.
	appleRootFingerprint = "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932"
	// appleRootFileDigest is the SHA-256 of the file as downloaded.
	appleRootFileDigest = "c778d09ac341f7fd9f8f3b19e2b815af6aed4ad4490e1e92c05cb355212a5013"
)

func TestEmbeddedRootFingerprint(t *testing.T) {
	if got := sha256.Sum256(appleRootPEM); hex.EncodeToString(got[:]) != appleRootFileDigest {
		t.Fatalf("embedded file digest = %x, want %s (source %s)", got, appleRootFileDigest, appleRootSource)
	}
	block, rest := pem.Decode(appleRootPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("the embedded file is not exactly one PEM certificate")
	}
	if got := sha256.Sum256(block.Bytes); hex.EncodeToString(got[:]) != appleRootFingerprint {
		t.Fatalf("embedded certificate fingerprint = %x, want %s", got, appleRootFingerprint)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "Apple App Attestation Root CA" || !cert.IsCA {
		t.Fatalf("unexpected root: %s (CA %v)", cert.Subject, cert.IsCA)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Fatalf("the root is not self-signed: %v", err)
	}
	if !cert.NotAfter.After(time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("root expires %s", cert.NotAfter)
	}
}

func TestProductionVerifierTrustsOnlyTheAppleRoot(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("production")
	raw := a.attestation(t, newAttestSpec(t, prodApp(), h))

	// The same object is valid for the test verifier...
	if _, err := attest(a, raw, h, prodApp()); err != nil {
		t.Fatal(err)
	}
	// ...and untrusted for the production one, with a clock where it is valid.
	v := New(testClock{testNow})
	_, err := v.VerifyAttestation(context.Background(), raw, h, prodApp())
	wantErr(t, err, ErrCertChain)
}

// productionFiles parses the non-test Go files of the package.
func productionFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	paths := must(filepath.Glob("*.go"))
	files := map[string]*ast.File{}
	fset := token.NewFileSet()
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		files[p] = must(parser.ParseFile(fset, p, nil, parser.ParseComments))
	}
	if len(files) < 5 {
		t.Fatalf("found %d production files: the guard would check nothing", len(files))
	}
	return files
}

// TestProductionCodeHasNoPathToAnotherRoot is a lint-style check over the
// syntax tree of every non-test file: the trust anchor is created in one
// place, a Verifier is built in one place, and nothing exported takes a
// certificate or a pool.
func TestProductionCodeHasNoPathToAnotherRoot(t *testing.T) {
	files := productionFiles(t)
	var composite, certPoolCalls, rootsUses []string
	for name, f := range files {
		for _, decl := range f.Decls {
			fn, isFunc := decl.(*ast.FuncDecl)
			// Exported functions and methods never take a certificate or a pool.
			if isFunc && fn.Name.IsExported() && fn.Type.Params != nil {
				for _, p := range fn.Type.Params.List {
					if s := exprString(p.Type); strings.Contains(s, "x509") || strings.Contains(s, "CertPool") {
						t.Errorf("%s: exported %s takes %s", name, fn.Name.Name, s)
					}
				}
			}
			owner := "<package>"
			if isFunc {
				owner = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					if exprString(x.Type) == "Verifier" {
						composite = append(composite, name+":"+owner)
					}
				case *ast.CallExpr:
					if s := exprString(x.Fun); s == "x509.NewCertPool" || s == "x509.SystemCertPool" {
						certPoolCalls = append(certPoolCalls, name+":"+owner+":"+s)
					}
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "AppendCertsFromPEM") {
						t.Errorf("%s: %s appends certificates from PEM", name, owner)
					}
				case *ast.KeyValueExpr:
					if exprString(x.Key) == "Roots" {
						rootsUses = append(rootsUses, name+":"+owner+":"+exprString(x.Value))
					}
				case *ast.AssignStmt:
					for _, l := range x.Lhs {
						if strings.HasSuffix(exprString(l), ".roots") {
							t.Errorf("%s: %s assigns the roots field", name, owner)
						}
					}
				}
				return true
			})
		}
	}
	sort.Strings(composite)
	sort.Strings(certPoolCalls)
	sort.Strings(rootsUses)
	if got, want := strings.Join(composite, ","), "verifier.go:New"; got != want {
		t.Errorf("a Verifier is built in %q, want only %q", got, want)
	}
	if got, want := strings.Join(certPoolCalls, ","), "attestation.go:verifyChain:x509.NewCertPool,root.go:<package>:x509.NewCertPool"; got != want {
		t.Errorf("certificate pools are created in %q, want %q", got, want)
	}
	if got, want := strings.Join(rootsUses, ","), "attestation.go:verifyChain:v.roots"; got != want {
		t.Errorf("VerifyOptions.Roots is set from %q, want %q", got, want)
	}
}

func exprString(e ast.Expr) string {
	switch x := e.(type) {
	case nil:
		return ""
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprString(x.X) + "." + x.Sel.Name
	case *ast.StarExpr:
		return "*" + exprString(x.X)
	case *ast.ArrayType:
		return "[]" + exprString(x.Elt)
	case *ast.CallExpr:
		return exprString(x.Fun) + "()"
	}
	return fmt.Sprintf("%T", e)
}

// TestProductionImportsAreAllowListed keeps the package free of network, disk
// and logging: it may import only these.
func TestProductionImportsAreAllowListed(t *testing.T) {
	allowed := map[string]bool{
		"context": true, "crypto/ecdsa": true, "crypto/elliptic": true, "crypto/sha256": true,
		"crypto/subtle": true, "crypto/x509": true, "embed": true, "encoding/asn1": true,
		"encoding/base64": true, "encoding/binary": true, "errors": true, "encoding/pem": true, "math": true, "sync": true, "time": true,
		"github.com/fxamacker/cbor/v2":                true,
		"github.com/lukislp/push-relay/internal/core": true,
		// The identity type and the proof-failure sentinel of the attestation port.
		"github.com/lukislp/push-relay/internal/ports": true,
	}
	for name, f := range productionFiles(t) {
		for _, imp := range f.Imports {
			p := must(strconv.Unquote(imp.Path.Value))
			if !allowed[p] {
				t.Errorf("%s imports %q: not on the allow list (no network, disk, logging or randomness)", name, p)
			}
		}
	}
}

// Privacy.

// failingInputs returns one input per failure class, valid and broken
// objects of both kinds.
func failingInputs(t *testing.T, a *authority) (att [][]byte, as [][]byte, keys [][]byte) {
	t.Helper()
	h := hashOf("privacy")
	key := mustKey(t)
	pub := publicBytes(t, key)
	other := newAuthority(t)

	s := func(edit func(*attestSpec)) []byte {
		sp := newAttestSpec(t, prodApp(), h)
		sp.key = key
		edit(sp)
		return a.attestation(t, sp)
	}
	att = [][]byte{
		a.attestation(t, &attestSpec{app: prodApp(), hash: h, key: key}),
		s(func(sp *attestSpec) { sp.replaceRoot = other }),
		s(func(sp *attestSpec) { sp.omitNonce = true }),
		s(func(sp *attestSpec) { sp.counter = 9 }),
		s(func(sp *attestSpec) { sp.app = devApp() }),
		s(func(sp *attestSpec) { sp.format = "packed" }),
		s(func(sp *attestSpec) { sp.credentialID = bytes.Repeat([]byte{3}, 32) }),
		s(func(sp *attestSpec) { sp.extensions = []byte{0xff} }),
		s(func(sp *attestSpec) { sp.editAuthData = func(b []byte) []byte { return b[:40] } }),
		bytes.Repeat([]byte{0xa5}, 500),
		bytes.Repeat([]byte{0x00}, MaxAttestationBytes+1),
	}
	keys = append(keys, att...)
	ok := assertion(t, newAssertSpec(prodApp(), h, key))
	as = [][]byte{
		ok,
		assertion(t, newAssertSpec(prodApp(), hashOf("other"), key)),
		assertion(t, newAssertSpec(prodApp(), h, mustKey(t))),
		assertion(t, func() *assertSpec { x := newAssertSpec(prodApp(), h, key); x.counter = 0; return x }()),
		bytes.Repeat([]byte{0xa5}, 100),
		bytes.Repeat([]byte{0x00}, MaxAssertionBytes+1),
	}
	keys = append(keys, as...)
	keys = append(keys, pub)
	return att, as, keys
}

// everything runs every verification on the inputs, valid or not.
func everything(t *testing.T, a *authority) (errs []error, results [][]byte) {
	t.Helper()
	att, as, _ := failingInputs(t, a)
	h := hashOf("privacy")
	pub := publicBytes(t, mustKey(t))
	for _, in := range att {
		k, err := attest(a, in, h, prodApp())
		errs, results = append(errs, err), append(results, k)
	}
	for _, in := range as {
		errs = append(errs, assertWith(a, in, h, pub, prodApp()))
	}
	for _, bad := range [][]byte{nil, pub[:10], bytes.Repeat([]byte{7}, 65)} {
		errs = append(errs, assertWith(a, as[0], h, bad, prodApp()))
	}
	return errs, results
}

func TestErrorsAreTheSentinelsAndNeverContainInput(t *testing.T) {
	a := newAuthority(t)
	_, _, secrets := failingInputs(t, a)
	errs, results := everything(t, a)

	sentinels := map[error]bool{}
	texts := map[string]bool{}
	for _, e := range []error{ErrIdentity, ErrTooLarge, ErrMalformed, ErrFormat, ErrCertChain, ErrCertValidity,
		ErrNonceExtension, ErrNonceMismatch, ErrAuthData, ErrPublicKey, ErrRPID, ErrCounter, ErrEnvironment,
		ErrCredentialID, ErrExtensions, ErrSignature} {
		if sentinels[e] || texts[e.Error()] {
			t.Fatalf("two steps share %q", e)
		}
		sentinels[e], texts[e.Error()] = true, true
		if !strings.HasPrefix(e.Error(), "appattest: ") {
			t.Errorf("unprefixed message %q", e)
		}
	}
	var failures int
	for i, err := range errs {
		if err == nil {
			continue
		}
		failures++
		if !sentinels[err] {
			t.Fatalf("error %d is %v: not one of the step errors (a wrapped or formatted error could carry input)", i, err)
		}
		for _, form := range []string{err.Error(), fmt.Sprintf("%v|%+v|%#v|%s|%q", err, err, err, err, err)} {
			for _, secret := range secrets {
				if len(secret) < 8 {
					continue
				}
				for _, enc := range []string{hex.EncodeToString(secret[:8]), base64.StdEncoding.EncodeToString(secret[:8]), string(secret[:8])} {
					if strings.Contains(form, enc) {
						t.Fatalf("error text %q contains input bytes", form)
					}
				}
			}
		}
	}
	if failures < 15 {
		t.Fatalf("only %d failing inputs: the test would prove little", failures)
	}
	for i, r := range results {
		if r != nil && errs[i] != nil {
			t.Fatalf("result %d: a key came back together with an error", i)
		}
	}
}

// TestNothingIsWrittenWhileVerifying runs every verification, valid and
// failing, with standard output, standard error, the log package and the
// default slog handler redirected, and requires all of them to stay empty.
func TestNothingIsWrittenWhileVerifying(t *testing.T) {
	a := newAuthority(t)
	// Build every input first: only the verification is under observation.
	att, as, _ := failingInputs(t, a)
	h := hashOf("privacy")
	pub := publicBytes(t, mustKey(t))
	v := a.verifier()

	dir := t.TempDir()
	out := must(os.CreateTemp(dir, "stdout"))
	errf := must(os.CreateTemp(dir, "stderr"))
	var logged bytes.Buffer
	oldOut, oldErr, oldLog, oldSlog := os.Stdout, os.Stderr, log.Writer(), slog.Default()
	os.Stdout, os.Stderr = out, errf
	log.SetOutput(&logged)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug - 8})))
	func() {
		defer func() {
			os.Stdout, os.Stderr = oldOut, oldErr
			log.SetOutput(oldLog)
			slog.SetDefault(oldSlog)
		}()
		for _, in := range att {
			_, _ = v.VerifyAttestation(context.Background(), in, h, prodApp())
		}
		for _, in := range as {
			_ = v.VerifyAssertion(context.Background(), in, h, pub, prodApp())
		}
	}()
	for _, f := range []*os.File{out, errf} {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		if b := must(io.ReadAll(f)); len(b) != 0 {
			t.Fatalf("%s received %d bytes", f.Name(), len(b))
		}
		_ = f.Close()
	}
	if logged.Len() != 0 {
		t.Fatalf("the log received %d bytes: %q", logged.Len(), logged.String())
	}
}

func TestErrorsSupportErrorsIs(t *testing.T) {
	err := error(ErrRPID)
	wrapped := fmt.Errorf("register: %w", err)
	if !errors.Is(wrapped, ErrRPID) || errors.Is(wrapped, ErrCounter) {
		t.Fatal("errors.Is does not tell the steps apart")
	}
}
