package ghactions

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lukislp/push-relay/internal/rotation"
)

func TestActionsOutput(t *testing.T) {
	var buf bytes.Buffer
	o := New(&buf, true)
	o.Mask("AKIDEXAMPLE0000000")
	o.Report(rotation.Finding{Severity: rotation.Info, Text: "plan: stage ticket kid 2027030404-1"})
	o.Report(rotation.Finding{Severity: rotation.Warning, Text: "token expires\nsoon 100%"})
	o.Report(rotation.Finding{Severity: rotation.Alert, Text: "edge: hold"})
	want := "::add-mask::AKIDEXAMPLE0000000\n" +
		"[info] plan: stage ticket kid 2027030404-1\n" +
		"::warning::token expires%0Asoon 100%25\n" +
		"::error::edge: hold\n"
	if buf.String() != want {
		t.Fatalf("output:\n%s\nwant:\n%s", buf.String(), want)
	}
	s := o.Summary("Key rotation for app")
	if !strings.HasPrefix(s, "### Key rotation for app\n") || !strings.Contains(s, "- **alert** edge: hold") || strings.Contains(s, "AKIDEXAMPLE") {
		t.Fatalf("summary:\n%s", s)
	}
}

func TestPlainOutputNeverPrintsMaskedValues(t *testing.T) {
	var buf bytes.Buffer
	o := New(&buf, false)
	o.Mask("AKIDEXAMPLE0000000")
	o.Report(rotation.Finding{Severity: rotation.Alert, Text: "x"})
	if strings.Contains(buf.String(), "AKIDEXAMPLE") || buf.String() != "[alert] x\n" {
		t.Fatalf("output: %q", buf.String())
	}
}
